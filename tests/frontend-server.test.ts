/**
 * The local frontend API — REST over loopback, asserted offline.
 *
 * The server is the only new edge: it wraps the SAME functions the CLI calls.
 * These tests drive that edge with the synthetic providers, check the token
 * boundary, the refusal paths, the static assets and the human-decision route.
 * Nothing here contacts a network beyond 127.0.0.1.
 */

import { test, describe } from "node:test"
import assert from "node:assert/strict"
import { mkdtempSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"

import { startFrontendServer, type RunningFrontendServer } from "../src/cli/frontend-server.ts"
import { FakeHuntPlanner, canonicalHuntScript } from "../src/threat-hunting/autonomy/planner.ts"
import { HypothesisBuilder } from "../src/threat-hunting/planning/hypothesis-builder.ts"
import { ThreatInterpreter } from "../src/threat-hunting/planning/threat-interpreter.ts"
import { FakeKnowledgeProvider } from "../src/threat-hunting/knowledge/fake-knowledge-provider.ts"
import type { KnowledgeProvider } from "../src/threat-hunting/knowledge/knowledge-provider.ts"
import { FakeSplunkProvider } from "../src/threat-hunting/splunk/fake-splunk-provider.ts"
import type { ThreatInput } from "../src/threat-hunting/types/threat.ts"

const TOKEN = "test-token"
const NOW = (): Date => new Date("2026-09-01T00:00:00.000Z")

const THREAT: ThreatInput = {
  id: "ui-threat",
  kind: "threat-intelligence",
  title: "Suspicious host process execution",
  text: "powershell.exe executes with a suspicious command line on a host.",
}

const HUMAN_REASON =
  "The rule names one process and the estate has no benign producer that matches it, " +
  "so an exclusion list would suppress nothing this environment runs."

function planner(): FakeHuntPlanner {
  const behavior = new ThreatInterpreter().interpret(THREAT)
  const seeded = new HypothesisBuilder().build(THREAT, behavior)
  return new FakeHuntPlanner(
    canonicalHuntScript(seeded.id).map((action) =>
      action.type === "FORM_HYPOTHESIS" ? { ...action, statement: seeded.statement } : action,
    ),
  )
}

function knowledgeWithoutDetections(): KnowledgeProvider {
  const base = new FakeKnowledgeProvider()
  return {
    sourceId: base.sourceId,
    lookupTelemetry: (concepts) => base.lookupTelemetry(concepts),
    lookupFields: (subject) => base.lookupFields(subject),
    lookupSearchGuidelines: (topic) => base.lookupSearchGuidelines(topic),
    lookupExistingDetections: async () => [],
    lookupDataModels: (subject) => base.lookupDataModels(subject),
  }
}

async function withServer<T>(run: (server: RunningFrontendServer) => Promise<T>): Promise<T> {
  const directory = mkdtempSync(join(tmpdir(), "splunkth-ui-test-"))
  const server = await startFrontendServer({
    projectRoot: resolve("."),
    port: 0,
    token: TOKEN,
    env: {},
    proposalsDir: join(directory, "proposals"),
    programStore: join(directory, "program.json"),
    clock: NOW,
    dependencies: {
      splunk: new FakeSplunkProvider(),
      knowledge: knowledgeWithoutDetections(),
      planner: planner(),
      now: NOW,
    },
  })
  try {
    return await run(server)
  } finally {
    await server.close()
  }
}

async function call(
  base: string,
  path: string,
  options: { token?: string | null; method?: string; body?: unknown } = {},
): Promise<{ status: number; json: Record<string, unknown>; text: string }> {
  const token = options.token === undefined ? TOKEN : options.token
  const response = await fetch(`${base.replace(/\/+$/, "")}${path}`, {
    method: options.method ?? "GET",
    headers: {
      ...(token === null ? {} : { "X-SplunkTH-Token": token }),
      ...(options.body === undefined ? {} : { "Content-Type": "application/json" }),
    },
    ...(options.body === undefined ? {} : { body: JSON.stringify(options.body) }),
  })
  const text = await response.text()
  let json: Record<string, unknown> = {}
  try {
    json = JSON.parse(text) as Record<string, unknown>
  } catch {
    // static assets are not JSON
  }
  return { status: response.status, json, text }
}

describe("frontend server — static shell and token boundary", () => {
  test("serves the shell with the per-run token injected", async () => {
    await withServer(async (server) => {
      const page = await call(server.url, "/", { token: null })
      assert.equal(page.status, 200)
      assert.match(page.text, /<title>SplunkTH<\/title>/)
      assert.match(page.text, new RegExp(`content="${TOKEN}"`))
      const css = await call(server.url, "/styles/tokens.css", { token: null })
      assert.equal(css.status, 200)
      assert.match(css.text, /--bg-canvas/)
    })
  })

  test("refuses an API request without the token", async () => {
    await withServer(async (server) => {
      const response = await call(server.url, "/api/status", { token: null })
      assert.equal(response.status, 401)
      assert.equal(response.json.ok, false)
    })
  })

  test("reports the environment without exposing the endpoint", async () => {
    await withServer(async (server) => {
      const response = await call(server.url, "/api/status")
      assert.equal(response.status, 200)
      assert.equal(response.json.ok, true)
      const data = response.json.data as Record<string, unknown>
      assert.equal(data.environment, "synthetic")
      assert.equal(data.tokenPresent, true)
      assert.equal(JSON.stringify(response.json).includes("SPLUNK_MCP_ENDPOINT"), false)
    })
  })
})

describe("frontend server — data plane and baseline", () => {
  test("data-all returns the synthetic estate's indexes", async () => {
    await withServer(async (server) => {
      const response = await call(server.url, "/api/data/all")
      assert.equal(response.status, 200)
      const lines = response.json.lines as string[]
      assert.ok(lines.some((line) => /^index\s+endpoint/.test(line)), lines.join("\n"))
      assert.ok(lines.some((line) => /^datamodel\s+Endpoint\.Processes/.test(line)))
    })
  })

  test("data-collect finds a field, and refuses a missing one without a fake answer", async () => {
    await withServer(async (server) => {
      const found = await call(server.url, "/api/data/collect?field=process_command_line")
      assert.equal(found.status, 200)
      assert.ok((found.json.lines as string[]).some((line) => /^match\s+index=endpoint/.test(line)))

      const missing = await call(server.url, "/api/data/collect?field=signature_status")
      assert.equal(missing.status, 200)
      assert.equal(missing.json.ok, false)
      assert.ok((missing.json.lines as string[]).some((line) => /^not-found/.test(line)))
    })
  })

  test("baseline profiles the synthetic estate", async () => {
    await withServer(async (server) => {
      const response = await call(server.url, "/api/baselines", {
        method: "POST",
        body: { index: "endpoint", concept: "process creation" },
      })
      assert.equal(response.status, 200)
      assert.equal(response.json.ok, true)
      assert.ok((response.json.lines as string[]).some((line) => /^baseline\s+profiled/.test(line)))
    })
  })
})

describe("frontend server — hunt to proposal to decision", () => {
  test("writes a proposal, lists it, serves it, and records a human approval", async () => {
    await withServer(async (server) => {
      const hunt = await call(server.url, "/api/hunts", {
        method: "POST",
        body: {
          threat: THREAT,
          providerId: "fake",
          noExclusionsJustification: HUMAN_REASON,
        },
      })
      assert.equal(hunt.status, 200)
      assert.equal(hunt.json.ok, true, (hunt.json.lines as string[]).join("\n"))
      const name = (hunt.json.data as Record<string, unknown>).proposal
      assert.equal(typeof name, "string")

      const list = await call(server.url, "/api/proposals")
      assert.equal(list.status, 200)
      const entries = list.json.data as { name: string; status: string }[]
      assert.ok(entries.some((entry) => entry.name === name && entry.status === "awaiting-human"))

      const document = await call(server.url, `/api/proposal?name=${encodeURIComponent(String(name))}`)
      assert.equal(document.status, 200)
      const proposal = (document.json.data as Record<string, unknown>).document as Record<string, unknown>
      assert.equal(proposal.status, "awaiting-human")
      assert.match(String((proposal.ir as Record<string, unknown>).sourceSpl), /index=endpoint/)

      const review = await call(server.url, "/api/reviews", {
        method: "POST",
        body: { name, decision: "approve", reviewer: "alice" },
      })
      assert.equal(review.status, 200)
      const decision = review.json.data as Record<string, unknown>
      assert.equal(decision.kind, "recorded")
      assert.equal(decision.decision, "approved")
      assert.notEqual(decision.approved, undefined)
    })
  })

  test("refuses an invalid threat and a traversal proposal name", async () => {
    await withServer(async (server) => {
      const invalid = await call(server.url, "/api/hunts", {
        method: "POST",
        body: { threat: { id: "x" } },
      })
      assert.equal(invalid.status, 400)

      const traversal = await call(server.url, "/api/proposal?name=../../etc/passwd")
      assert.equal(traversal.status, 404)
    })
  })

  test("refuses a decision without a named reviewer", async () => {
    await withServer(async (server) => {
      const hunt = await call(server.url, "/api/hunts", {
        method: "POST",
        body: { threat: THREAT, providerId: "fake", noExclusionsJustification: HUMAN_REASON },
      })
      const name = (hunt.json.data as Record<string, unknown>).proposal
      const review = await call(server.url, "/api/reviews", {
        method: "POST",
        body: { name, decision: "approve", reviewer: "  " },
      })
      assert.equal(review.status, 400)
      assert.match(String(review.json.error), /reviewer/)
    })
  })
})
