/**
 * Lab kits through the console: off unless the deployment turns them on,
 * generated in the background and polled, two modes decided by code, read
 * before a decision, downloadable only once approved.
 */

import assert from "node:assert/strict"
import { mkdtempSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { describe, test } from "node:test"

import { policyFor } from "../src/access/http-policy.ts"
import { ConsoleRoleStore } from "../src/access/role-store.ts"
import { ConsoleUserStore } from "../src/access/user-store.ts"
import { openStore } from "../src/storage/database.ts"
import { startFrontendServer, type RunningFrontendServer } from "../src/cli/frontend-server.ts"
import type { BriefModel } from "../src/threat-hunting/planning/brief-reader.ts"
import { FakeKnowledgeProvider } from "./support/fake-knowledge-provider.ts"
import { FakeSplunkProvider } from "./support/fake-splunk-provider.ts"
import { FakeHuntPlanner } from "./support/scripted-planner.ts"
import { NEEDS_DATABASE, withTestSchema } from "./support/test-database.ts"

const TOKEN = "test-token-0123456789abcdef"
const CVE = "CVE-2024-12345"
const MECHANISM = "joins the file parameter to the web root without normalisation"
const TRIGGER = "a request to /download?file=../../etc/hostname returns the file"
const WRITEUP = `${CVE}: Acme Widget ${MECHANISM}.\n${TRIGGER[0]!.toUpperCase()}${TRIGGER.slice(1)}.\nAffected: widget 2.3.0.`
const OBSERVABLES = JSON.stringify({
  summary: "Widget path traversal.",
  observables: [{ stage: "attack", kind: "uri-path", value: "/download", quote: "a request to /download?file" }],
})
const BENIGN = {
  feasibility: "benign-reproducer",
  reason: "the writeup names the parameter",
  evidence: [
    { kind: "vulnerability-mechanism", sourceId: "advisory", quote: MECHANISM },
    { kind: "trigger-condition", sourceId: "advisory", quote: TRIGGER },
    { kind: "affected-version", sourceId: "advisory", quote: "affected: widget 2.3.0" },
  ],
  title: "Widget path traversal",
  form: "http-request",
  steps: [{ method: "GET", path: "/download?file=../../tmp/${MARKER}", headers: [], body: null }],
  proof: "file-marker",
  assumptions: [],
}
const TARGET = { strategy: "image", image: "vulhub/widget:2.3.0", digest: `sha256:${"b".repeat(64)}`, port: 8080, version: "2.3.0" }

function model(labAnswers: string[]): BriefModel {
  return { name: "poc-1", read: async (request) => (request.system.includes("You assess one CVE") ? (labAnswers.shift() ?? "no answer") : OBSERVABLES) }
}

async function withServer<T>(run: (server: RunningFrontendServer) => Promise<T>, options: { env: Record<string, string>; model?: BriefModel; fetch?: typeof fetch }): Promise<T> {
  const directory = mkdtempSync(join(tmpdir(), "splunkth-poc-lab-test-"))
  const server = await startFrontendServer({
    projectRoot: resolve("."),
    port: 0,
    token: TOKEN,
    env: options.env,
    proposalsDir: join(directory, "proposals"),
    programStore: join(directory, "program.json"),
    clock: () => new Date("2026-11-13T00:00:00.000Z"),
    dependencies: {
      splunk: new FakeSplunkProvider(),
      knowledge: new FakeKnowledgeProvider(),
      planner: new FakeHuntPlanner([]),
      ...(options.model === undefined ? {} : { pocModel: options.model }),
      ...(options.fetch === undefined ? {} : { fetch: options.fetch }),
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
  let json: Record<string, unknown> = {}
  try {
    json = text === "" ? {} : (JSON.parse(text) as Record<string, unknown>)
  } catch {
    // A download is not JSON.
  }
  return { status: response.status, json, text, headers: response.headers }
}

async function approvedSet(base: string): Promise<string> {
  const created = await call(base, "/api/observables", { method: "POST", body: { title: "Widget", sourceKind: "writeup", text: WRITEUP } })
  assert.equal(created.status, 201, created.text)
  const id = (created.json["data"] as { id: string }).id
  assert.equal((await call(base, `/api/observables/${id}/approve`, { method: "POST", body: {} })).status, 200)
  return id
}

async function settled(base: string, setId: string, labId: string): Promise<Record<string, unknown>> {
  for (let attempt = 0; attempt < 200; attempt += 1) {
    const lab = (await call(base, `/api/observables/${setId}/labs/${labId}`)).json["data"] as Record<string, unknown>
    if (lab["state"] !== "generating") return lab
    await new Promise((done) => setTimeout(done, 10))
  }
  throw new Error("the lab never left generating")
}

describe("lab kit routes", () => {
  test("need intel.read to read, intel.manage to ask for and read files, lab.approve to decide", () => {
    assert.equal(policyFor("GET", "/api/observables/3/labs")?.capability, "intel.read")
    assert.equal(policyFor("GET", "/api/observables/3/labs/4")?.capability, "intel.read")
    assert.equal(policyFor("POST", "/api/observables/3/labs")?.capability, "intel.manage")
    assert.equal(policyFor("GET", "/api/observables/3/labs/4/source")?.capability, "intel.manage")
    assert.equal(policyFor("GET", "/api/observables/3/labs/4/files/poc.py")?.capability, "intel.manage")
    assert.equal(policyFor("POST", "/api/observables/3/labs/4/approve")?.capability, "lab.approve")
    assert.equal(policyFor("POST", "/api/observables/3/labs/4/reject")?.capability, "lab.approve")
    assert.equal(policyFor("POST", "/api/observables/3/labs/4/files/poc.py"), undefined)
  })

  test("refuse to start with lab kits on and no second person to approve them", async () => {
    await assert.rejects(withServer(async () => undefined, { env: { SPLUNKTH_POC_LAB: "on" } }), /SPLUNKTH_AUTH=local, or SPLUNKTH_LAB_SELF_APPROVE=on/)
    await assert.rejects(withServer(async () => undefined, { env: { SPLUNKTH_POC_LAB: "yes" } }), /SPLUNKTH_POC_LAB must be on or off/)
  })
})

describe("lab kits in the console", { skip: NEEDS_DATABASE }, () => {
  test("answer 403 while the deployment has them off", async () => {
    await withTestSchema((url) =>
      withServer(async (server) => {
        const setId = await approvedSet(server.url)
        assert.equal((await call(server.url, `/api/observables/${setId}/labs`)).status, 403)
        assert.equal((await call(server.url, `/api/observables/${setId}/labs`, { method: "POST", body: { cveId: CVE } })).status, 403)
      }, { env: { SPLUNKTH_DATABASE_URL: url }, model: model([]) }),
    )
  })

  test("generate in the background, decide the mode by code, and download only once approved", async () => {
    const fetched: string[] = []
    const answers = [JSON.stringify(BENIGN), JSON.stringify({ ...BENIGN, evidence: [BENIGN.evidence[1]] }), JSON.stringify({ feasibility: "insufficient-evidence", evidence: [] }), "I will not write that."]
    await withTestSchema((url) =>
      withServer(async (server) => {
        const setId = await approvedSet(server.url)
        const labs = `/api/observables/${setId}/labs`
        for (const body of [{ cveId: "CVE-24-1" }, { cveId: "CVE-2024-99999" }, { cveId: CVE, target: { strategy: "image", image: "x/y:1", port: 80 } }, { cveId: CVE, target: TARGET, sources: "text" }, { cveId: CVE }, { cveId: CVE, target: { strategy: "external" } }]) {
          assert.equal((await call(server.url, labs, { method: "POST", body })).status, 400, JSON.stringify(body))
        }

        const asked = await call(server.url, labs, { method: "POST", body: { cveId: CVE, target: TARGET } })
        assert.equal(asked.status, 202, asked.text)
        assert.equal((asked.json["data"] as { state: string }).state, "generating")
        const benign = await settled(server.url, setId, (asked.json["data"] as { labId: string }).labId)
        assert.equal(benign["state"], "proposed", JSON.stringify(benign))
        assert.equal(benign["mode"], "benign-reproducer")
        assert.equal(benign["selfApproved"], false)
        assert.ok((benign["manifest"] as { path: string }[]).some((file) => file.path === "poc.py"))
        assert.equal(fetched.length, 0, "lookup is off: nothing fetched")

        const labPath = `${labs}/${String(benign["id"])}`
        assert.equal((await call(server.url, `${labPath}/files/poc.py`)).status, 409)
        const source = await call(server.url, `${labPath}/source`)
        assert.equal(source.status, 200)
        assert.match(source.text, /no line of this file was written by a model/)
        assert.equal((await call(server.url, `${labPath}/approve`, { method: "POST", body: { expectedDigest: "0".repeat(64) } })).status, 409)
        const approved = await call(server.url, `${labPath}/approve`, { method: "POST", body: { expectedDigest: benign["artifactDigest"] } })
        assert.equal(approved.status, 200, approved.text)
        assert.equal((approved.json["data"] as { selfApproved: boolean }).selfApproved, true)
        const download = await call(server.url, `${labPath}/files/poc.py`)
        assert.equal(download.status, 200)
        assert.equal(download.headers.get("content-disposition"), 'attachment; filename="poc.py"')
        assert.equal((await call(server.url, `${labPath}/files/missing.py`)).status, 404)

        // A lab run made with the kit names it.
        const run = await call(server.url, `/api/observables/${setId}/runs`, { method: "POST", body: { labId: String(benign["id"]) } })
        assert.equal(run.status, 201, run.text)
        assert.equal((run.json["data"] as { labId: string }).labId, String(benign["id"]))
        assert.equal((await call(server.url, `/api/observables/${setId}/runs`, { method: "POST", body: { labId: "999" } })).status, 404)
        // A proof longer than what is kept is refused, not cut; a malformed escape in a path is a bad request.
        const runPath = `/api/observables/${setId}/runs/${(run.json["data"] as { id: string }).id}`
        assert.equal((await call(server.url, runPath, { method: "POST", body: { proofText: "x".repeat(4_001) } })).status, 400)
        assert.equal((await call(server.url, `/api/observables/${setId}/labs/%E0%A4%A`)).status, 400)
        assert.equal((await call(server.url, "/api/observables", { method: "POST", body: { title: "long", sourceKind: "writeup", text: "x".repeat(40_001) } })).status, 400)

        // Short of a reproducer (only the trigger quoted, no mechanism): no kit, whatever the model claimed.
        const short = await settled(server.url, setId, ((await call(server.url, labs, { method: "POST", body: { cveId: CVE, target: TARGET } })).json["data"] as { labId: string }).labId)
        assert.equal(short["mode"], "insufficient-evidence")
        assert.equal(short["state"], "inconclusive")
        assert.equal(short["generation"], 2)
        assert.deepEqual(short["manifest"], [])
        // A run names only a kit that was approved: no other kit could have been downloaded and run.
        assert.equal((await call(server.url, `/api/observables/${setId}/runs`, { method: "POST", body: { labId: String(short["id"]) } })).status, 409)

        const none = await settled(server.url, setId, ((await call(server.url, labs, { method: "POST", body: { cveId: CVE, target: TARGET } })).json["data"] as { labId: string }).labId)
        assert.equal(none["state"], "inconclusive")
        assert.deepEqual(none["manifest"], [])

        const failed = await settled(server.url, setId, ((await call(server.url, labs, { method: "POST", body: { cveId: CVE, target: TARGET } })).json["data"] as { labId: string }).labId)
        assert.equal(failed["state"], "failed")
        assert.match(String(failed["reason"]), /no usable JSON/)

        const list = await call(server.url, labs)
        assert.equal((list.json["data"] as unknown[]).length, 4)
      }, {
        env: { SPLUNKTH_DATABASE_URL: url, SPLUNKTH_POC_LAB: "on", SPLUNKTH_LAB_SELF_APPROVE: "on" },
        model: model(answers),
        fetch: async (input) => (fetched.push(String(input)), new Response("", { status: 404 })),
      }),
    )
  })

  test("with accounts: an analyst cannot approve, the person who asked cannot approve their own, a second manager can", async () => {
    const PASSWORD = "Lab-password-987!"
    await withTestSchema(async (url) => {
      const store = await openStore(url)
      try {
        const roles = new ConsoleRoleStore(store)
        await roles.ensureBuiltIns()
        const users = new ConsoleUserStore(store)
        await users.upsertUser({ username: "root", displayName: "Admin", password: PASSWORD, roles: ["admin"] })
        // A role an administrator might make: it may decide kits and cannot read their files.
        await roles.save({ id: "lab-approver", label: "Lab approver", capabilities: ["intel.read", "lab.approve"] })
        await users.upsertUser({ username: "quan", displayName: "Quan", password: PASSWORD, roles: ["lab-approver"] })
        await users.upsertUser({ username: "ana", displayName: "Ana", password: PASSWORD, roles: ["intel-analyst"] })
        await users.upsertUser({ username: "minh", displayName: "Minh", password: PASSWORD, roles: ["soc-manager"] })
        await users.upsertUser({ username: "lan", displayName: "Lan", password: PASSWORD, roles: ["soc-manager"] })
      } finally {
        await store.close()
      }
      await withServer(async (server) => {
        const base = server.url.replace(/\/+$/, "")
        const login = async (username: string) => {
          const response = await fetch(`${base}/api/auth/login`, { method: "POST", headers: { "X-SplunkTH-Token": TOKEN, "Content-Type": "application/json" }, body: JSON.stringify({ username, password: PASSWORD }) })
          const session = (await response.json()) as { data: { csrfToken: string } }
          const cookie = response.headers.get("set-cookie")?.split(";", 1)[0] ?? ""
          return async (path: string, body?: unknown) => {
            const answer = await fetch(`${base}${path}`, {
              method: body === undefined ? "GET" : "POST",
              headers: { "X-SplunkTH-Token": TOKEN, Cookie: cookie, "X-SplunkTH-CSRF": session.data.csrfToken, "Content-Type": "application/json" },
              ...(body === undefined ? {} : { body: JSON.stringify(body) }),
            })
            const text = await answer.text()
            return { status: answer.status, data: (text.startsWith("{") ? (JSON.parse(text) as { data?: Record<string, unknown> }).data : undefined) ?? {} }
          }
        }
        const [ana, minh, lan, quan] = [await login("ana"), await login("minh"), await login("lan"), await login("quan")]
        const setId = String((await ana("/api/observables", { title: "Widget", sourceKind: "writeup", text: WRITEUP })).data["id"])
        assert.equal((await ana(`/api/observables/${setId}/approve`, {})).status, 200)
        const labs = `/api/observables/${setId}/labs`
        const proposed = async (as: typeof ana): Promise<Record<string, unknown>> => {
          const asked = await as(labs, { cveId: CVE, target: TARGET })
          assert.equal(asked.status, 202)
          for (let attempt = 0; attempt < 200; attempt += 1) {
            const lab = (await as(`${labs}/${String(asked.data["labId"])}`)).data
            if (lab["state"] !== "generating") return lab
            await new Promise((done) => setTimeout(done, 10))
          }
          throw new Error("the lab never left generating")
        }

        // Asked for by an analyst: she lacks lab.approve; a manager approves, and only then is there a download.
        const hers = await proposed(ana)
        assert.equal(hers["state"], "proposed", JSON.stringify(hers))
        const approve = { expectedDigest: hers["artifactDigest"] }
        assert.equal((await ana(`${labs}/${String(hers["id"])}/approve`, approve)).status, 403)
        assert.equal((await ana(`${labs}/${String(hers["id"])}/files/README.md`)).status, 409)
        // An approval is of files read: holding lab.approve without the right to read them is not enough.
        assert.equal((await quan(`${labs}/${String(hers["id"])}/source`)).status, 403)
        assert.equal((await quan(`${labs}/${String(hers["id"])}/approve`, approve)).status, 403)
        const approved = await minh(`${labs}/${String(hers["id"])}/approve`, approve)
        assert.equal(approved.status, 200)
        assert.equal(approved.data["decidedBy"] === approved.data["createdBy"], false)
        assert.equal(approved.data["selfApproved"], false)
        assert.equal((await ana(`${labs}/${String(hers["id"])}/files/README.md`)).status, 200)

        // Asked for by a manager: not approved by the same manager, approved by another.
        const his = await proposed(minh)
        assert.equal((await minh(`${labs}/${String(his["id"])}/approve`, { expectedDigest: his["artifactDigest"] })).status, 409)
        assert.equal((await lan(`${labs}/${String(his["id"])}/approve`, { expectedDigest: his["artifactDigest"] })).status, 200)
      }, { env: { SPLUNKTH_DATABASE_URL: url, SPLUNKTH_AUTH: "local", SPLUNKTH_POC_LAB: "on" }, model: model([JSON.stringify(BENIGN), JSON.stringify(BENIGN)]) })
    })
  })
})
