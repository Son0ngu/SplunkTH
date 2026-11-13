/**
 * Observable sets through the console: a source read once into a proposed
 * set, approved with the observables an analyst keeps, a hunt started from it
 * with its values as seeds, and a person's lab replays recorded as runs.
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
      ...(options.model === undefined ? {} : { pocModel: options.model }),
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
    for (const action of ["approve", "reject", "runs", "runs/4"]) assert.equal(policyFor("POST", `/api/observables/3/${action}`)?.capability, "intel.manage")
    assert.equal(policyFor("POST", "/api/observables/3/lab"), undefined)
    assert.equal(policyFor("POST", "/api/observables/3/runs/4/check")?.capability, "hunt.start")
    assert.equal(policyFor("POST", "/api/observables/3/hunt")?.capability, "hunt.start")
  })
})

describe("observable sets in the console", { skip: NEEDS_DATABASE }, () => {
  test("a source is read once, approved with what the analyst keeps, hunted from, and its lab replays recorded", async () => {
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
        assert.equal((await call(server.url, `/api/observables/${set.id}/runs`, { method: "POST", body: {} })).status, 409)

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

        // A run exists before the replay, so that the person has its marker to send.
        const made = await call(server.url, `/api/observables/${set.id}/runs`, { method: "POST", body: { note: "replayed in the lab" } })
        assert.equal(made.status, 201, made.text)
        const labRun = made.json["data"] as { id: string; correlationId: string; marker: string; validation: string }
        assert.equal(labRun.marker, `splunkth-lab-${labRun.correlationId}`)
        assert.equal(labRun.validation, "not-tested")
        const runPath = `/api/observables/${set.id}/runs/${labRun.id}`
        // Nothing to read before the person says when the run was made.
        const unreported = await call(server.url, `${runPath}/check`, { method: "POST", body: {} })
        assert.equal(unreported.status, 409)
        assert.match(String(unreported.json["error"]), /report when the run was made/)
        for (const body of [{ result: "maybe" }, { outcome: "ok" }, { startedAt: "yesterday" }, { huntRunId: "no-such-run" }, { startedAt: "2026-08-31T10:00:00Z", endedAt: "2026-08-31T09:00:00Z" }]) {
          assert.equal((await call(server.url, runPath, { method: "POST", body })).status, 400, JSON.stringify(body))
        }
        const reported = await call(server.url, runPath, {
          method: "POST",
          body: { startedAt: "2026-08-31T10:00:00Z", endedAt: "2026-08-31T10:05:00Z", proofText: `uid=33(www-data) ${labRun.marker}`, result: "caught", huntRunId: run.runId },
        })
        assert.equal(reported.status, 200, reported.text)
        assert.equal((reported.json["data"] as { validation: string }).validation, "verified")
        assert.equal((await call(server.url, `/api/observables/${set.id}/runs/99999`, { method: "POST", body: {} })).status, 404)

        // The check reads the lab index for the run's marker and each kept value, and records what it saw.
        const checked = await call(server.url, `${runPath}/check`, { method: "POST", body: {} })
        assert.equal(checked.status, 200, checked.text)
        const after = checked.json["data"] as { telemetry: string; detection: string; checkedBy: string; evidence: { source: string; position?: number; detail: { spl?: string; searches?: { spl: string }[] } }[] }
        assert.notEqual(after.telemetry, "not-checked")
        assert.notEqual(after.detection, "not-tested")
        const searched = after.evidence.filter((entry) => entry.source === "lab-check")
        assert.deepEqual(searched.map((entry) => entry.position), [undefined, 1, 2])
        assert.ok(searched[0]?.detail.spl?.startsWith("search index=lab ") && searched[0].detail.spl.includes(`"${labRun.marker}"`), searched[0]?.detail.spl)
        assert.ok(searched[1]?.detail.searches?.[0]?.spl.includes('"JDatabaseDriverMysqli"'), JSON.stringify(searched[1]))
        assert.equal((await call(server.url, `/api/observables/${set.id}/runs/99999/check`, { method: "POST", body: {} })).status, 404)
        assert.equal((await call(server.url, `/api/observables/${set.id}/lab`, { method: "POST", body: { result: "caught" } })).status, 404)

        const detail = (await call(server.url, `/api/observables/${set.id}`)).json["data"] as {
          huntRunId: string; sourceText: string
          runs: { startedAt: string; validation: string; analystResult: { result: string; huntRunId: string }; evidence: { source: string; result: string }[] }[]
        }
        assert.equal(detail.huntRunId, run.runId)
        assert.equal(detail.runs.length, 1)
        assert.deepEqual([detail.runs[0]?.startedAt, detail.runs[0]?.validation], ["2026-08-31T10:00:00.000Z", "verified"])
        assert.deepEqual([detail.runs[0]?.analystResult.result, detail.runs[0]?.analystResult.huntRunId], ["caught", run.runId])
        assert.deepEqual(detail.runs[0]?.evidence.filter((entry) => entry.source === "target-proof").map((entry) => entry.result), ["marker-seen"])
        assert.equal(detail.runs[0]?.evidence.length, 4)
        assert.ok(detail.sourceText.includes("JDatabaseDriverMysqli"))
        assert.equal((await call(server.url, "/api/observables/99999")).status, 404)
        assert.equal((await call(server.url, "/api/observables/x1")).status, 404)
        const listed = await call(server.url, "/api/observables")
        assert.equal((listed.json["data"] as unknown[]).length, 1)
        assert.equal((listed.json["data"] as { runs: unknown[] }[])[0]?.runs.length, 1)
        assert.equal(listed.json["readingModel"], true)
      }, { model, env: { SPLUNKTH_DATABASE_URL: url, SPLUNKTH_LAB_INDEX: "lab" } }),
    )
  })

  test("a lab check without a lab index names the setting, and a bad index name stops the start", async () => {
    await withTestSchema(async (url) => {
      await withServer(async (server) => {
        await call(server.url, "/api/observables", { method: "POST", body: { title: "t", sourceKind: "writeup", text: WRITEUP } })
        await call(server.url, "/api/observables/1/approve", { method: "POST", body: {} })
        const made = await call(server.url, "/api/observables/1/runs", { method: "POST", body: {} })
        const refused = await call(server.url, `/api/observables/1/runs/${(made.json["data"] as { id: string }).id}/check`, { method: "POST", body: {} })
        assert.equal(refused.status, 409)
        assert.match(String(refused.json["error"]), /SPLUNKTH_LAB_INDEX/)
      }, { model: strongModel(), env: { SPLUNKTH_DATABASE_URL: url } })
      await assert.rejects(withServer(async () => undefined, { env: { SPLUNKTH_DATABASE_URL: url, SPLUNKTH_LAB_INDEX: "lab | delete" } }), /SPLUNKTH_LAB_INDEX must be one index name/)
    })
  })

  test("without a reading model, a new source is refused with what to configure", async () => {
    await withTestSchema((url) =>
      withServer(async (server) => {
        const refused = await call(server.url, "/api/observables", { method: "POST", body: { title: "t", sourceKind: "poc", text: WRITEUP } })
        assert.equal(refused.status, 503)
        assert.match(String(refused.json["error"]), /POC_MODEL_BASE_URL/)
      }, { env: { SPLUNKTH_DATABASE_URL: url } }),
    )
  })
})
