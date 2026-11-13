/** Whitelist rules in PostgreSQL, and the routes that list, propose and decide them. */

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
import { WHITELIST_DAYS } from "../src/threat-hunting/analysis/whitelist.ts"
import { MAX_PROPOSED_RULES, parseRule, PostgresWhitelistStore, WhitelistError } from "../src/threat-hunting/runtime/whitelist-store.ts"
import { NEEDS_DATABASE, withTestSchema, withTestStore } from "./support/test-database.ts"

const LAB = { name: "lab range", reason: "an isolated test network", condition: "isolated", members: ["10.50.0.0/24", "lab-jump01"] } as const
const status = (expected: number) => (error: unknown) => error instanceof WhitelistError && error.status === expected

test("reading rules needs hunt.read, proposing one needs hunt.start, deciding one needs soc.manage", () => {
  assert.equal(policyFor("GET", "/api/whitelist")?.capability, "hunt.read")
  assert.equal(policyFor("POST", "/api/whitelist")?.capability, "hunt.start")
  assert.equal(policyFor("POST", "/api/whitelist/3/approve")?.capability, "soc.manage")
  assert.equal(policyFor("POST", "/api/whitelist/3/revoke")?.capability, "soc.manage")
})

test("a rule as a request gives it: a name, a reason, a condition from the list and one to fifty members", () => {
  assert.deepEqual(parseRule({ ...LAB, name: "  lab   range ", members: ["10.50.0.0/24", " lab-jump01 ", "lab-jump01"] }), { ...LAB, members: ["10.50.0.0/24", "lab-jump01"] })
  assert.equal(parseRule({ name: "n", reason: "r", members: ["a"] }).condition, "none")
  for (const bad of [{ ...LAB, name: "" }, { ...LAB, reason: " " }, { ...LAB, condition: "trusted" }, { ...LAB, members: [] }, { ...LAB, members: ["0.0.0.0/0"] }, { ...LAB, members: Array.from({ length: 51 }, (_, index) => `host-${index}`) }, { ...LAB, members: "10.50.0.1" }]) {
    assert.throws(() => parseRule(bad), status(400), JSON.stringify(bad).slice(0, 80))
  }
})

describe("the whitelist store", { skip: NEEDS_DATABASE }, () => {
  test("keeps a proposed rule out of hunts until it is approved, then in force for ninety days", async () => {
    await withTestStore(async (store) => {
      let now = new Date("2026-11-14T08:00:00.000Z")
      const rules = new PostgresWhitelistStore(async () => store, { now: () => now })
      const proposed = await rules.propose({ ...LAB, by: "ana" })
      assert.equal(proposed.state, "proposed")
      assert.deepEqual(proposed.members, ["10.50.0.0/24", "lab-jump01"])
      assert.deepEqual(await rules.rules(), [])
      const approved = await rules.decide(proposed.id, { decision: "approved", by: "minh", note: "checked with the network team" })
      assert.equal(approved.state, "approved")
      assert.equal(approved.decidedBy, "minh")
      assert.equal(approved.expiresAt, new Date(now.getTime() + WHITELIST_DAYS * 86_400_000).toISOString())
      assert.deepEqual((await rules.rules()).map((rule) => rule.name), ["lab range"])
      // Past its review date the rule is listed and no longer applied.
      now = new Date(now.getTime() + (WHITELIST_DAYS + 1) * 86_400_000)
      assert.deepEqual(await rules.rules(), [])
      assert.equal((await rules.list())[0]?.expired, true)
    })
  })

  test("refuses a name already used, an approval of a rule not proposed, and an unknown rule", async () => {
    await withTestStore(async (store) => {
      const rules = new PostgresWhitelistStore(async () => store, { now: () => new Date("2026-11-14T08:00:00.000Z") })
      const first = await rules.propose({ ...LAB, by: "ana" })
      await assert.rejects(rules.propose({ ...LAB, by: "bao" }), status(409))
      await rules.decide(first.id, { decision: "approved", by: "minh" })
      await assert.rejects(rules.decide(first.id, { decision: "approved", by: "minh" }), status(409))
      const revoked = await rules.decide(first.id, { decision: "revoked", by: "lan" })
      assert.equal(revoked.state, "revoked")
      assert.deepEqual(await rules.rules(), [])
      await assert.rejects(rules.decide(first.id, { decision: "revoked", by: "lan" }), status(409))
      await assert.rejects(rules.decide("999", { decision: "approved", by: "minh" }), status(404))
      await assert.rejects(rules.decide("not-a-number", { decision: "approved", by: "minh" }), status(404))
      // A revoked rule keeps its name: what was decided about it stays readable under it.
      await assert.rejects(rules.propose({ ...LAB, by: "bao" }), (error: unknown) => status(409)(error) && /exists, in force or decided: choose another name/.test((error as Error).message))
    })
  })

  test("bounds the rules that wait for a decision", async () => {
    await withTestStore(async (store) => {
      const rules = new PostgresWhitelistStore(async () => store, { now: () => new Date("2026-11-14T08:00:00.000Z") })
      await store.query(
        `INSERT INTO whitelist_rules (name, reason, condition, members, created_by, created_at)
         SELECT 'waiting ' || n, 'r', 'none', '["10.0.0.1"]', 'ana', '2026-11-14T08:00:00.000Z' FROM generate_series(1, $1::int) AS n`,
        [MAX_PROPOSED_RULES],
      )
      await assert.rejects(rules.propose({ ...LAB, by: "ana" }), (error: unknown) => status(409)(error) && /200 proposed rules await a decision/.test((error as Error).message))
      // Deciding one makes room for the next.
      const [oldest] = (await rules.list()).slice(-1)
      await rules.decide(oldest!.id, { decision: "revoked", by: "minh" })
      assert.equal((await rules.propose({ ...LAB, by: "ana" })).state, "proposed")
    })
  })
})

describe("the whitelist routes", { skip: NEEDS_DATABASE }, () => {
  test("let a hunter propose, a reader list, and only soc.manage decide", async () => {
    await withTestSchema(async (databaseUrl) => {
      const store = await openStore(databaseUrl)
      try {
        await new ConsoleRoleStore(store).ensureBuiltIns()
        const users = new ConsoleUserStore(store)
        await users.create({ username: "manager", displayName: "Manager", password: "Manager-password-1", roles: ["soc-manager"] })
        await users.create({ username: "hunter", displayName: "Hunter", password: "Hunter-password-1", roles: ["hunter"] })
        await users.create({ username: "viewer", displayName: "Viewer", password: "Viewer-password-1", roles: ["viewer"] })
      } finally {
        await store.close()
      }
      const token = "wl-test-token-0123456789abcdef"
      const directory = mkdtempSync(join(tmpdir(), "splunkth-wl-"))
      const server = await startFrontendServer({ projectRoot: resolve("."), port: 0, token, env: { SPLUNKTH_AUTH: "local", SPLUNKTH_DATABASE_URL: databaseUrl }, proposalsDir: join(directory, "p"), programStore: join(directory, "program.json") })
      const signIn = async (username: string, password: string) => {
        const response = await fetch(`${server.url}api/auth/login`, { method: "POST", headers: { "X-SplunkTH-Token": token, "Content-Type": "application/json" }, body: JSON.stringify({ username, password }) })
        const csrf = ((await response.json()) as { data: { csrfToken: string } }).data.csrfToken
        const cookie = (response.headers.get("set-cookie") ?? "").split(";")[0] ?? ""
        return (path: string, body?: unknown) => fetch(`${server.url}${path.slice(1)}`, { method: body === undefined ? "GET" : "POST", headers: { "X-SplunkTH-Token": token, Cookie: cookie, "X-SplunkTH-CSRF": csrf, ...(body === undefined ? {} : { "Content-Type": "application/json" }) }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) })
      }
      try {
        const viewer = await signIn("viewer", "Viewer-password-1")
        const hunter = await signIn("hunter", "Hunter-password-1")
        const manager = await signIn("manager", "Manager-password-1")
        assert.equal((await viewer("/api/whitelist", LAB)).status, 403)
        assert.equal((await hunter("/api/whitelist", { ...LAB, members: ["0.0.0.0/0"] })).status, 400)
        const created = await hunter("/api/whitelist", LAB)
        assert.equal(created.status, 201)
        const rule = ((await created.json()) as { data: { id: string; state: string; createdBy: string } }).data
        assert.equal(rule.state, "proposed")
        assert.equal((await hunter("/api/whitelist", LAB)).status, 409)
        assert.equal((await hunter(`/api/whitelist/${rule.id}/approve`, {})).status, 403)
        const approved = await manager(`/api/whitelist/${rule.id}/approve`, { note: "isolated, checked" })
        assert.equal(approved.status, 200)
        assert.equal(((await approved.json()) as { data: { state: string } }).data.state, "approved")
        const listed = (await (await viewer("/api/whitelist")).json()) as { data: { name: string; state: string; members: string[] }[] }
        assert.deepEqual(listed.data.map((entry) => [entry.name, entry.state, entry.members.length]), [["lab range", "approved", 2]])
        assert.equal((await manager("/api/whitelist/999/revoke", {})).status, 404)
        assert.equal((await manager(`/api/whitelist/${rule.id}/revoke`, {})).status, 200)
      } finally {
        await server.close()
      }
    })
  })

  test("answer 503 without a database", async () => {
    const directory = mkdtempSync(join(tmpdir(), "splunkth-wl-"))
    const token = "wl-test-token-0123456789abcdef"
    const server = await startFrontendServer({ projectRoot: resolve("."), port: 0, token, env: {}, proposalsDir: join(directory, "p"), programStore: join(directory, "program.json") })
    try {
      const response = await fetch(`${server.url}api/whitelist`, { headers: { "X-SplunkTH-Token": token } })
      assert.equal(response.status, 503)
    } finally {
      await server.close()
    }
  })
})
