/** Known benign entries in PostgreSQL, and the routes that read and decide them. */

import assert from "node:assert/strict"
import { mkdtempSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { describe, test } from "node:test"

import { policyFor } from "../src/access/http-policy.ts"
import { ConsoleRoleStore } from "../src/access/role-store.ts"
import { ConsoleUserStore } from "../src/access/user-store.ts"
import { startFrontendServer } from "../src/cli/frontend-server.ts"
import { openStore } from "../src/storage/database.ts"
import { KNOWN_BENIGN_DAYS, PostgresKnownBenignStore } from "../src/threat-hunting/runtime/known-benign-store.ts"
import { NEEDS_DATABASE, withTestSchema, withTestStore } from "./support/test-database.ts"

const ROUTINE = { source: "web/web:access", field: "src_ip", value: "10.0.0.99", reason: "present every day", medianPerDay: 300, runId: "hunt-a" }

test("reading entries needs hunt.read, deciding them needs soc.manage", () => {
  assert.equal(policyFor("GET", "/api/known-benign")?.capability, "hunt.read")
  assert.equal(policyFor("POST", "/api/known-benign/kb-1/approve")?.capability, "soc.manage")
  assert.equal(policyFor("POST", "/api/known-benign/kb-1/revoke")?.capability, "soc.manage")
})

describe("the known benign store", { skip: NEEDS_DATABASE }, () => {
  test("records a measured routine for 30 days, and a second measurement extends it in place", async () => {
    await withTestStore(async (store) => {
      let now = new Date("2026-11-12T08:00:00.000Z")
      const known = new PostgresKnownBenignStore(async () => store, { now: () => now })
      const id = await known.confirm(ROUTINE)
      const [first] = await known.list()
      assert.equal(first?.origin, "agent")
      assert.equal(first?.state, "proposed")
      assert.equal(first?.expiresAt, new Date(now.getTime() + KNOWN_BENIGN_DAYS * 86_400_000).toISOString())
      now = new Date("2026-11-20T08:00:00.000Z")
      assert.equal(await known.confirm({ ...ROUTINE, medianPerDay: 310, runId: "hunt-b" }), id)
      const [second] = await known.list()
      assert.equal(second?.medianPerDay, 310)
      assert.equal(second?.lastRun, "hunt-b")
      assert.equal(second?.firstRun, "hunt-a")
      assert.equal(second?.expiresAt, "2026-12-20T08:00:00.000Z")
    })
  })

  test("in force means not expired; an expired entry is listed but no hunt applies it", async () => {
    await withTestStore(async (store) => {
      let now = new Date("2026-11-12T08:00:00.000Z")
      const known = new PostgresKnownBenignStore(async () => store, { now: () => now })
      await known.confirm(ROUTINE)
      assert.equal((await known.entries()).length, 1)
      now = new Date("2026-12-13T08:00:00.000Z")
      assert.equal((await known.entries()).length, 0)
      assert.equal((await known.list())[0]?.expired, true)
    })
  })

  test("counts matches, and an analyst approves or revokes; a revoked entry stays revoked while in force", async () => {
    await withTestStore(async (store) => {
      let now = new Date("2026-11-12T08:00:00.000Z")
      const known = new PostgresKnownBenignStore(async () => store, { now: () => now })
      const id = await known.confirm(ROUTINE)
      await known.touch([id, id])
      assert.equal((await known.list())[0]?.hits, 1)
      now = new Date("2026-11-15T08:00:00.000Z")
      const approved = await known.decide(id, { decision: "approved", by: "user-1" })
      // Approval puts the label in force for 30 days from the decision.
      assert.deepEqual([approved.state, approved.expiresAt], ["approved", "2026-12-15T08:00:00.000Z"])
      const revoked = await known.decide(id, { decision: "revoked", by: "user-2", note: "the vault was retired" })
      assert.deepEqual([revoked.state, revoked.decidedBy, revoked.decisionNote], ["revoked", "user-2", "the vault was retired"])
      await known.confirm(ROUTINE)
      assert.equal((await known.list())[0]?.state, "revoked")
      assert.equal((await known.entries())[0]?.state, "revoked")
      await assert.rejects(known.decide("kb-nope", { decision: "approved", by: "user-1" }), /no such entry/)
    })
  })
})

describe("the known benign routes", { skip: NEEDS_DATABASE }, () => {
  test("list entries for a hunt reader, and let only soc.manage decide", async () => {
    await withTestSchema(async (databaseUrl) => {
      const store = await openStore(databaseUrl)
      let id = ""
      try {
        await new ConsoleRoleStore(store).ensureBuiltIns()
        const users = new ConsoleUserStore(store)
        await users.create({ username: "manager", displayName: "Manager", password: "Manager-password-1", roles: ["soc-manager", "admin"] })
        await users.create({ username: "viewer", displayName: "Viewer", password: "Viewer-password-1", roles: ["viewer"] })
        id = await new PostgresKnownBenignStore(async () => store).confirm(ROUTINE)
      } finally {
        await store.close()
      }
      const token = "kb-test-token-0123456789abcdef"
      const directory = mkdtempSync(join(tmpdir(), "splunkth-kb-"))
      const server = await startFrontendServer({ projectRoot: resolve("."), port: 0, token, env: { SPLUNKTH_AUTH: "local", SPLUNKTH_DATABASE_URL: databaseUrl }, proposalsDir: join(directory, "p"), programStore: join(directory, "program.json") })
      const signIn = async (username: string, password: string) => {
        const response = await fetch(`${server.url}api/auth/login`, { method: "POST", headers: { "X-SplunkTH-Token": token, "Content-Type": "application/json" }, body: JSON.stringify({ username, password }) })
        const csrf = ((await response.json()) as { data: { csrfToken: string } }).data.csrfToken
        const cookie = (response.headers.get("set-cookie") ?? "").split(";")[0] ?? ""
        return (path: string, body?: unknown) => fetch(`${server.url}${path.slice(1)}`, { method: body === undefined ? "GET" : "POST", headers: { "X-SplunkTH-Token": token, Cookie: cookie, "X-SplunkTH-CSRF": csrf, ...(body === undefined ? {} : { "Content-Type": "application/json" }) }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) })
      }
      try {
        const viewer = await signIn("viewer", "Viewer-password-1")
        const listed = (await (await viewer("/api/known-benign")).json()) as { data: { id: string; value: string }[] }
        assert.deepEqual(listed.data.map((entry) => entry.value), ["10.0.0.99"])
        assert.equal((await viewer(`/api/known-benign/${id}/revoke`, {})).status, 403)
        const manager = await signIn("manager", "Manager-password-1")
        const revoked = await manager(`/api/known-benign/${id}/revoke`, { note: "not routine any more" })
        assert.equal(revoked.status, 200)
        assert.equal(((await revoked.json()) as { data: { state: string } }).data.state, "revoked")
        assert.equal((await manager("/api/known-benign/kb-nope/approve", {})).status, 404)
      } finally {
        await server.close()
      }
    })
  })
})
