/**
 * The brief read before its plan, through the console: read at once by the
 * table and the approved phrases, or after the model when they leave it
 * unread; shown on the run; changed by the analyst who approves the plan; and
 * acted on by the hunt.
 */

import assert from "node:assert/strict"
import { mkdtempSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { describe, it, test } from "node:test"

import { policyFor } from "../src/access/http-policy.ts"
import { startFrontendServer, type RunningFrontendServer } from "../src/cli/frontend-server.ts"
import type { HuntAction } from "../src/threat-hunting/autonomy/actions.ts"
import { HuntController } from "../src/threat-hunting/autonomy/hunt-controller.ts"
import { DEFAULT_HUNT_BUDGET } from "../src/threat-hunting/hunt-orchestrator.ts"
import type { BriefModel } from "../src/threat-hunting/planning/brief-reader.ts"
import type { BriefReading } from "../src/threat-hunting/planning/brief-reading.ts"
import { FakeKnowledgeProvider } from "./support/fake-knowledge-provider.ts"
import { FakeSplunkProvider } from "./support/fake-splunk-provider.ts"
import { FakeHuntPlanner } from "./support/scripted-planner.ts"
import { ScriptedSplunkProvider } from "./support/scripted-splunk-provider.ts"
import { NEEDS_DATABASE, withTestSchema } from "./support/test-database.ts"
import { WEB_NOW, WEB_SCAN_HYPOTHESIS_ID, WEB_SCAN_THREAT, webEstate, webKnowledge } from "./support/web-estate.ts"

const TOKEN = "test-token-0123456789abcdef"
const UNREAD = { id: "bf-1", kind: "threat-intelligence" as const, title: "IP bruteforce", text: "Máy 203.0.113.9 bruteforce trang đăng nhập, rất nhiều lần." }
const READ = { id: "bf-2", kind: "threat-intelligence" as const, title: "IP brute-force", text: "An external IP brute-forces the login page with many attempts." }

const MODEL_ANSWER = JSON.stringify({
  concepts: [{ value: "authentication", quote: "bruteforce trang đăng nhập" }],
  dimensions: [{ value: "volume", quote: "rất nhiều lần" }],
  scope: null,
  vocabulary: [{ phrase: "rất nhiều lần", kind: "dimension", value: "volume" }],
  unsupported: [],
})

function strongModel(): BriefModel & { readonly asked: string[] } {
  const asked: string[] = []
  return { name: "strong-1", asked, read: async (request) => (asked.push(request.brief), MODEL_ANSWER) }
}

async function withServer<T>(run: (server: RunningFrontendServer) => Promise<T>, options: { model?: BriefModel; env?: Record<string, string> } = {}): Promise<T> {
  const directory = mkdtempSync(join(tmpdir(), "splunkth-brief-test-"))
  const server = await startFrontendServer({
    projectRoot: resolve("."),
    port: 0,
    token: TOKEN,
    env: options.env ?? {},
    proposalsDir: join(directory, "proposals"),
    programStore: join(directory, "program.json"),
    clock: () => new Date("2026-09-01T00:00:00.000Z"),
    dependencies: {
      splunk: new FakeSplunkProvider(),
      knowledge: new FakeKnowledgeProvider(),
      planner: new FakeHuntPlanner([]),
      ...(options.model === undefined ? {} : { briefModel: options.model }),
    },
  })
  try {
    return await run(server)
  } finally {
    await server.close()
  }
}

async function call(base: string, path: string, options: { method?: string; body?: unknown } = {}) {
  const response = await fetch(`${base.replace(/\/+$/, "")}${path}`, {
    method: options.method ?? "GET",
    headers: { "X-SplunkTH-Token": TOKEN, ...(options.body === undefined ? {} : { "Content-Type": "application/json" }) },
    ...(options.body === undefined ? {} : { body: JSON.stringify(options.body) }),
  })
  const text = await response.text()
  return { status: response.status, json: (text === "" ? {} : JSON.parse(text)) as Record<string, unknown>, text }
}

async function submit(base: string, threat: typeof UNREAD): Promise<Record<string, unknown>> {
  const accepted = await call(base, "/api/hunts", { method: "POST", body: { threat } })
  assert.equal(accepted.status, 202, accepted.text)
  return accepted.json["data"] as Record<string, unknown>
}

async function waitForPlan(base: string, runId: string): Promise<Record<string, unknown>> {
  for (let attempt = 0; attempt < 200; attempt += 1) {
    const detail = (await call(base, `/api/hunts/${encodeURIComponent(runId)}`)).json["data"] as Record<string, unknown>
    if (detail["state"] === "awaiting-plan-approval") return detail
    await new Promise((resolveDelay) => setTimeout(resolveDelay, 10))
  }
  assert.fail(`hunt ${runId} never asked for its plan`)
}

const valuesOf = (reading: unknown, key: "concepts" | "dimensions") =>
  ((reading as BriefReading)[key] as readonly { value: string; origin: string }[]).map((item) => [item.value, item.origin])

describe("a brief read before its plan", () => {
  test("the table reads it at once: the plan is asked for in the same request, with the reading on the run", async () => {
    await withServer(async (server) => {
      const run = await submit(server.url, READ)
      assert.equal(run["state"], "awaiting-plan-approval")
      const reading = run["briefReading"] as BriefReading
      assert.deepEqual(valuesOf(reading, "dimensions"), [["volume", "table"]])
      assert.deepEqual(reading.scope, { value: "external", quote: "external ip", origin: "table" })
    })
  })

  test("a brief the table leaves unread waits for the model, which sees it masked", async () => {
    const model = strongModel()
    await withServer(async (server) => {
      const run = await submit(server.url, UNREAD)
      assert.equal(run["state"], "queued")
      assert.match(String(run["status"]), /reading the brief/)
      const planned = await waitForPlan(server.url, String(run["runId"]))
      assert.deepEqual(valuesOf(planned["briefReading"], "dimensions"), [["volume", "model"]])
      assert.equal((planned["briefReading"] as BriefReading).model, "strong-1")
      assert.equal(model.asked.length, 1)
      assert.ok(!model.asked[0]!.includes("203.0.113.9"))
    }, { model })
  })

  test("without a model, an unread brief is read by the table at once and says so on the plan", async () => {
    await withServer(async (server) => {
      const run = await submit(server.url, UNREAD)
      assert.equal(run["state"], "awaiting-plan-approval")
      assert.deepEqual(valuesOf(run["briefReading"], "dimensions"), [])
    })
  })

  test("the analyst who approves the plan may read it differently, from the lists only, and the run keeps that reading", async () => {
    await withServer(async (server) => {
      const run = await submit(server.url, READ)
      const detail = (await call(server.url, `/api/hunts/${encodeURIComponent(String(run["runId"]))}`)).json["data"] as Record<string, unknown>
      const approval = detail["pendingApproval"] as Record<string, unknown>
      const decide = (briefReading: unknown, key: string) =>
        call(server.url, `/api/approvals/${encodeURIComponent(String(approval["approvalId"]))}/decision`, {
          method: "POST",
          body: { expectedRevision: detail["revision"], decision: "allow-once", operatorId: "alice", comment: "Plan reviewed.", idempotencyKey: key, briefReading },
        })
      const refused = await decide({ concepts: ["out of memory"], dimensions: [] }, "bad")
      assert.equal(refused.status, 400)
      assert.match(String(refused.json["error"]), /not a concept: out of memory/)
      assert.equal((await decide({ concepts: "authentication", dimensions: [] }, "bad-shape")).status, 400)

      const decided = await decide({ concepts: ["authentication", "http request"], dimensions: ["volume", "breadth"], scope: null }, "edit")
      assert.equal(decided.status, 200, decided.text)
      const kept = (decided.json["data"] as Record<string, unknown>)["briefReading"] as BriefReading
      assert.deepEqual(valuesOf(kept, "concepts"), [["authentication", "table"], ["http request", "analyst"]])
      assert.deepEqual(valuesOf(kept, "dimensions"), [["volume", "table"], ["breadth", "analyst"]])
      assert.equal(kept.scope, undefined)
      const events = (await call(server.url, `/api/hunts/${encodeURIComponent(String(run["runId"]))}/events`)).json["data"] as { type: string; payload: Record<string, unknown> }[]
      assert.equal(events.find((event) => event.type === "brief.edited")?.payload["operatorId"], "alice")
    })
  })

  test("the vocabulary needs the database; its routes are read with hunt.read and decided with soc.manage", async () => {
    await withServer(async (server) => {
      assert.equal((await call(server.url, "/api/vocabulary")).status, 503)
    })
    assert.deepEqual(policyFor("GET", "/api/vocabulary"), { capability: "hunt.read", resource: "vocabulary" })
    assert.deepEqual(policyFor("GET", "/api/vocabulary/needs"), { capability: "hunt.read", resource: "vocabulary" })
    assert.equal(policyFor("POST", "/api/vocabulary/12/approve")?.capability, "soc.manage")
    assert.equal(policyFor("POST", "/api/vocabulary/12/reject")?.capability, "soc.manage")
  })
})

describe("the brief vocabulary through the console", { skip: NEEDS_DATABASE }, () => {
  test("a phrase the model proposed, once approved, reads the next brief at once with no model call", async () => {
    const model = strongModel()
    await withTestSchema((url) =>
      withServer(async (server) => {
        const first = await submit(server.url, UNREAD)
        await waitForPlan(server.url, String(first["runId"]))
        const listed = await call(server.url, "/api/vocabulary")
        const proposed = (listed.json["data"] as { id: string; phrase: string; state: string }[]).find((entry) => entry.phrase === "rất nhiều lần")
        assert.equal(proposed?.state, "proposed")
        assert.equal(listed.json["readingModel"], true)
        const approved = await call(server.url, `/api/vocabulary/${proposed!.id}/approve`, { method: "POST", body: {} })
        assert.equal(approved.status, 200, approved.text)
        assert.equal((await call(server.url, "/api/vocabulary/999999/reject", { method: "POST", body: {} })).status, 404)

        // A new brief using the approved words: concept from the table, dimension from the vocabulary.
        const second = await submit(server.url, { ...UNREAD, id: "bf-3", title: "Login attack", text: "Có người thử login rất nhiều lần." })
        assert.equal(second["state"], "awaiting-plan-approval")
        assert.deepEqual(valuesOf(second["briefReading"], "dimensions"), [["volume", "vocabulary"]])
        assert.equal(model.asked.length, 1)
      }, { model, env: { SPLUNKTH_DATABASE_URL: url } }),
    )
  })
})

describe("the hunt on an approved reading", () => {
  it("claims what the reading claims, not what the table read", async () => {
    const reading: BriefReading = {
      concepts: [{ value: "http request", quote: "requests", origin: "table" }],
      dimensions: [{ value: "breadth", quote: "", origin: "analyst" }],
      scope: { value: "internal", quote: "", origin: "analyst" },
      uncertainty: [],
      unsupported: [],
    }
    const inconclusive: HuntAction = { type: "CONCLUDE_HUNT", hypothesisId: WEB_SCAN_HYPOTHESIS_ID, conclusion: "inconclusive", reason: "done" }
    const controller = new HuntController({
      knowledge: webKnowledge(),
      splunk: new ScriptedSplunkProvider(webEstate(), []),
      planner: new FakeHuntPlanner([inconclusive]),
      queryBudget: DEFAULT_HUNT_BUDGET,
      now: WEB_NOW,
      briefReading: reading,
    })
    const result = await controller.run(WEB_SCAN_THREAT)
    assert.deepEqual(result.hypotheses[0]?.behavior.claimedDimensions, ["breadth"])
    assert.equal(result.hypotheses[0]?.behavior.claimedSourceScope, "internal")
  })
})
