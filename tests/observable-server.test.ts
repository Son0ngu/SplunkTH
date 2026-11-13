/**
 * Observable sets through the console: a source read once into a proposed
 * set, approved with the observables an analyst keeps, a hunt started from it
 * with its values as seeds, and a person's lab replay recorded.
 */

import assert from "node:assert/strict"
import { mkdtempSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { describe, test } from "node:test"

import { policyFor } from "../src/access/http-policy.ts"
import { startFrontendServer, type RunningFrontendServer } from "../src/cli/frontend-server.ts"
import type { BriefModel } from "../src/threat-hunting/planning/brief-reader.ts"
import { FakeKnowledgeProvider } from "./support/fake-knowledge-provider.ts"
import { FakeSplunkProvider } from "./support/fake-splunk-provider.ts"
import { FakeHuntPlanner } from "./support/scripted-planner.ts"
import { NEEDS_DATABASE, withTestSchema } from "./support/test-database.ts"

const TOKEN = "test-token-0123456789abcdef"
const WRITEUP = [
  "CVE-2015-8562: Joomla stores the User-Agent header in the session unescaped.",
  "Exploit requests to /index.php carry JDatabaseDriverMysqli in the User-Agent.",
  "After success the web server spawns cmd.exe and writes C:\\inetpub\\wwwroot\\shell.php.",
].join("\n")
const ANSWER = JSON.stringify({
  summary: "Joomla deserialises the User-Agent.",
  observables: [
    { stage: "attack", kind: "uri-path", value: "/index.php", quote: "exploit requests to /index.php carry" },
    { stage: "attack", kind: "user-agent", value: "JDatabaseDriverMysqli", quote: "carry jdatabasedrivermysqli in the user-agent" },
    { stage: "post-exploitation", kind: "process-name", value: "cmd.exe", quote: "the web server spawns cmd.exe" },
  ],
})

function strongModel(): BriefModel & { readonly asked: string[] } {
  const asked: string[] = []
  return { name: "strong-1", asked, read: async (request) => (asked.push(request.brief), ANSWER) }
}

async function withServer<T>(run: (server: RunningFrontendServer) => Promise<T>, options: { model?: BriefModel; env?: Record<string, string> } = {}): Promise<T> {
  const directory = mkdtempSync(join(tmpdir(), "splunkth-observable-test-"))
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

describe("observable sets without a database", () => {
  test("answer 503; reading needs intel.read, writing intel.manage, a hunt hunt.start", async () => {
    await withServer(async (server) => {
      assert.equal((await call(server.url, "/api/observables")).status, 503)
    })
    assert.equal(policyFor("GET", "/api/observables")?.capability, "intel.read")
    assert.equal(policyFor("GET", "/api/observables/3")?.capability, "intel.read")
    assert.equal(policyFor("POST", "/api/observables")?.capability, "intel.manage")
    for (const action of ["approve", "reject", "lab"]) assert.equal(policyFor("POST", `/api/observables/3/${action}`)?.capability, "intel.manage")
    assert.equal(policyFor("POST", "/api/observables/3/hunt")?.capability, "hunt.start")
  })
})

describe("observable sets in the console", { skip: NEEDS_DATABASE }, () => {
  test("a source is read once, approved with what the analyst keeps, hunted from, and its lab replay recorded", async () => {
    const model = strongModel()
    await withTestSchema((url) =>
      withServer(async (server) => {
        const refused = await call(server.url, "/api/observables", { method: "POST", body: { title: "t", sourceKind: "exploit-db", text: WRITEUP } })
        assert.equal(refused.status, 400)

        const created = await call(server.url, "/api/observables", { method: "POST", body: { title: "Joomla RCE", sourceKind: "writeup", text: WRITEUP } })
        assert.equal(created.status, 201, created.text)
        const set = created.json["data"] as { id: string; state: string; cveIds: string[]; observables: { position: number; value: string; kept: boolean }[] }
        assert.equal(set.state, "proposed")
        assert.deepEqual(set.cveIds, ["CVE-2015-8562"])
        assert.deepEqual(set.observables.map((observable) => observable.value), ["/index.php", "JDatabaseDriverMysqli", "cmd.exe"])

        // The same text again, spaced differently: the set it made, no second reading.
        const again = await call(server.url, "/api/observables", { method: "POST", body: { title: "other", sourceKind: "writeup", text: `  ${WRITEUP}\n` } })
        assert.equal(again.status, 200)
        assert.equal(again.json["reused"], true)
        assert.equal(model.asked.length, 1)

        const early = await call(server.url, `/api/observables/${set.id}/hunt`, { method: "POST", body: {} })
        assert.equal(early.status, 409)
        assert.equal((await call(server.url, `/api/observables/${set.id}/lab`, { method: "POST", body: { result: "caught" } })).status, 409)

        // The bare path says little: the analyst drops it.
        const approved = await call(server.url, `/api/observables/${set.id}/approve`, { method: "POST", body: { kept: [1, 2], note: "/index.php is every request" } })
        assert.equal(approved.status, 200, approved.text)
        assert.deepEqual((approved.json["data"] as typeof set).observables.map((observable) => observable.kept), [false, true, true])
        assert.equal((await call(server.url, `/api/observables/${set.id}/reject`, { method: "POST", body: {} })).status, 409)

        const hunt = await call(server.url, `/api/observables/${set.id}/hunt`, { method: "POST", body: {} })
        assert.equal(hunt.status, 202, hunt.text)
        const run = hunt.json["data"] as { runId: string; state: string; seeds: { value: string }[]; briefReading: { concepts: { value: string }[]; dimensions: { value: string }[] } }
        assert.equal(run.state, "awaiting-plan-approval")
        assert.deepEqual(run.seeds.map((seed) => seed.value), ["JDatabaseDriverMysqli", "cmd.exe"])
        assert.deepEqual(run.briefReading.concepts.map((item) => item.value), ["http request", "process creation"])
        assert.deepEqual(run.briefReading.dimensions.map((item) => item.value), ["linkage"])

        const lab = await call(server.url, `/api/observables/${set.id}/lab`, { method: "POST", body: { result: "caught", runId: run.runId, note: "replayed in the lab" } })
        assert.equal(lab.status, 200, lab.text)
        const detail = (await call(server.url, `/api/observables/${set.id}`)).json["data"] as { huntRunId: string; lab: { result: string; runId: string }; sourceText: string }
        assert.equal(detail.huntRunId, run.runId)
        assert.deepEqual([detail.lab.result, detail.lab.runId], ["caught", run.runId])
        assert.ok(detail.sourceText.includes("JDatabaseDriverMysqli"))
        assert.equal((await call(server.url, `/api/observables/${set.id}/lab`, { method: "POST", body: { result: "maybe" } })).status, 400)
        assert.equal((await call(server.url, "/api/observables/99999")).status, 404)
        assert.equal((await call(server.url, "/api/observables/x1")).status, 404)
        const listed = await call(server.url, "/api/observables")
        assert.equal((listed.json["data"] as unknown[]).length, 1)
        assert.equal(listed.json["readingModel"], true)
      }, { model, env: { SPLUNKTH_DATABASE_URL: url } }),
    )
  })

  test("without a reading model, a new source is refused with what to configure", async () => {
    await withTestSchema((url) =>
      withServer(async (server) => {
        const refused = await call(server.url, "/api/observables", { method: "POST", body: { title: "t", sourceKind: "poc", text: WRITEUP } })
        assert.equal(refused.status, 503)
        assert.match(String(refused.json["error"]), /STRONG_MODEL_BASE_URL/)
      }, { env: { SPLUNKTH_DATABASE_URL: url } }),
    )
  })
})
