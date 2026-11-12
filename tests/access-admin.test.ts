/**
 * Account and role administration: an administrator creates accounts, gives
 * them roles, and defines roles from the closed set of capabilities.
 */

import assert from "node:assert/strict"
import { mkdtempSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { describe, test } from "node:test"

import { policyFor } from "../src/access/http-policy.ts"
import { authorize, capabilitiesOf } from "../src/access/principal.ts"
import { AccessError, ConsoleRoleStore, capabilityList } from "../src/access/role-store.ts"
import { CAPABILITIES, CAPABILITY_INFO, ROLES } from "../src/access/roles.ts"
import { ConsoleUserStore } from "../src/access/user-store.ts"
import { startFrontendServer } from "../src/cli/frontend-server.ts"
import { openStore, type Store } from "../src/storage/database.ts"
import { NEEDS_DATABASE, withTestSchema, withTestStore } from "./support/test-database.ts"

const TOKEN = "admin-test-token-0123456789abcdef"
const NOW = (): Date => new Date("2026-11-12T08:00:00.000Z")
const ADMIN_PASSWORD = "Admin-password-987!"

describe("access vocabulary", () => {
  test("every capability has an area and a description, and every route that changes access needs admin.platform", () => {
    for (const capability of CAPABILITIES) assert.ok(CAPABILITY_INFO[capability].label.length > 0, capability)
    for (const [method, path] of [["GET", "/api/admin/users"], ["POST", "/api/admin/users"], ["POST", "/api/admin/users/user-1"], ["GET", "/api/admin/roles"], ["POST", "/api/admin/roles"], ["POST", "/api/admin/roles/triage/delete"]] as const) {
      assert.equal(policyFor(method, path)?.capability, "admin.platform", `${method} ${path}`)
    }
  })

  test("capabilities are read in the vocabulary's order, once, and an unknown one is refused", () => {
    assert.deepEqual(capabilityList(["case.read", "hunt.read", "case.read"]), ["hunt.read", "case.read"])
    assert.throws(() => capabilityList(["hunt.read", "root"]), (error) => error instanceof AccessError && /unknown capability "root"/.test(error.message))
  })

  test("a principal's grants decide, and a role it holds that grants nothing allows nothing", () => {
    const principal = { id: "u-1", kind: "user" as const, displayName: "Triage", roles: ["triage", "gone"], grants: { triage: ["case.read" as const, "case.dispose" as const] } }
    assert.deepEqual(capabilitiesOf(principal), ["case.read", "case.dispose"])
    assert.equal(authorize(principal, "case.dispose", "case:1").kind, "allow")
    assert.match(authorize(principal, "case.dispose", "case:1").reason, /role triage/)
    assert.equal(authorize(principal, "hunt.start", "hunt:new").kind, "deny")
  })
})

async function seeded(store: Store): Promise<{ users: ConsoleUserStore; roles: ConsoleRoleStore; adminId: string }> {
  const roles = new ConsoleRoleStore(store, { now: NOW })
  await roles.ensureBuiltIns()
  const users = new ConsoleUserStore(store, { now: NOW })
  const admin = await users.create({ username: "admin", displayName: "SOC Administrator", password: ADMIN_PASSWORD, roles: ["admin", "soc-manager"] })
  return { users, roles, adminId: admin.id }
}

describe("the access stores", { skip: NEEDS_DATABASE }, () => {
  test("writes the built-in roles from code, read-only, and lists who holds each", async () => {
    await withTestStore(async (store) => {
      const { roles } = await seeded(store)
      const listed = await roles.list()
      assert.deepEqual(listed.filter((role) => role.builtIn).map((role) => role.id).sort(), [...ROLES].sort())
      assert.equal(listed.find((role) => role.id === "admin")?.holders, 1)
      await assert.rejects(roles.save({ id: "viewer", label: "Viewer", capabilities: ["hunt.read", "hunt.start"] }), /built-in role and cannot be changed/)
      await assert.rejects(roles.remove("viewer"), /built-in role and cannot be deleted/)
    })
  })

  test("an added role grants exactly its capabilities, and an edit applies to its holders", async () => {
    await withTestStore(async (store) => {
      const { users, roles } = await seeded(store)
      await roles.save({ id: "triage", label: "Triage desk", description: "First look at alerts", capabilities: ["case.read", "case.dispose"] })
      await users.create({ username: "ana", displayName: "Ana", password: "Ana-password-987!", roles: ["triage"] })
      const first = await users.login("ana", "Ana-password-987!")
      assert.equal(first.kind, "authenticated")
      if (first.kind !== "authenticated") return
      assert.deepEqual(capabilitiesOf(first.session.principal), ["case.read", "case.dispose"])
      await roles.save({ id: "triage", label: "Triage desk", capabilities: ["case.read", "case.dispose", "case.escalate"] })
      const again = await users.session(first.sessionToken)
      assert.deepEqual(again === undefined ? [] : capabilitiesOf(again.principal), ["case.read", "case.dispose", "case.escalate"])
    })
  })

  test("refuses a duplicate username, an unknown role, an empty role list and a short password", async () => {
    await withTestStore(async (store) => {
      const { users } = await seeded(store)
      await assert.rejects(users.create({ username: "admin", displayName: "Again", password: "Another-password-1", roles: ["viewer"] }), (error) => error instanceof AccessError && error.status === 409)
      await assert.rejects(users.create({ username: "bo", displayName: "Bo", password: "Bo-password-987!", roles: ["viewer"] }), /username/)
      await assert.rejects(users.create({ username: "bob", displayName: "Bob", password: "Bob-password-987!", roles: ["nope"] }), /unknown role\(s\): nope/)
      await assert.rejects(users.create({ username: "bob", displayName: "Bob", password: "Bob-password-987!", roles: [] }), /at least one role/)
      await assert.rejects(users.create({ username: "bob", displayName: "Bob", password: "short", roles: ["viewer"] }), /10 to 128 characters/)
    })
  })

  test("disabling an account or setting its password signs it out everywhere", async () => {
    await withTestStore(async (store) => {
      const { users } = await seeded(store)
      const bob = await users.create({ username: "bob", displayName: "Bob", password: "Bob-password-987!", roles: ["viewer"] })
      const signedIn = await users.login("bob", "Bob-password-987!")
      assert.equal(signedIn.kind, "authenticated")
      if (signedIn.kind !== "authenticated") return
      await users.update(bob.id, { password: "Bob-new-password-1" })
      assert.equal(await users.session(signedIn.sessionToken), undefined)
      assert.equal((await users.login("bob", "Bob-password-987!")).kind, "invalid")
      const back = await users.login("bob", "Bob-new-password-1")
      assert.equal(back.kind, "authenticated")
      if (back.kind !== "authenticated") return
      assert.equal((await users.update(bob.id, { state: "disabled" })).state, "disabled")
      assert.equal(await users.session(back.sessionToken), undefined)
      assert.equal((await users.login("bob", "Bob-new-password-1")).kind, "invalid")
    })
  })

  test("never leaves the platform without an active account that can manage access", async () => {
    await withTestStore(async (store) => {
      const { users, roles, adminId } = await seeded(store)
      const lockout = (error: unknown) => error instanceof AccessError && error.status === 409 && /no active account that can manage access/.test(error.message)
      await assert.rejects(users.update(adminId, { state: "disabled" }), lockout)
      await assert.rejects(users.update(adminId, { roles: ["soc-manager"] }), lockout)
      // An added role that grants it lets the built-in one go.
      await roles.save({ id: "access-admin", label: "Access administrator", capabilities: ["admin.platform", "audit.read"] })
      await users.update(adminId, { roles: ["access-admin"] })
      await assert.rejects(roles.save({ id: "access-admin", label: "Access administrator", capabilities: ["audit.read"] }), lockout)
      await assert.rejects(roles.remove("access-admin"), /held by admin/)
      // Every refused change left the account as it was.
      assert.deepEqual((await users.list()).find((user) => user.id === adminId)?.roles, ["access-admin"])
    })
  })

  test("deletes an added role nobody holds", async () => {
    await withTestStore(async (store) => {
      const { roles } = await seeded(store)
      await roles.save({ id: "night-shift", label: "Night shift", capabilities: ["hunt.read"] })
      await roles.remove("night-shift")
      assert.equal((await roles.list()).some((role) => role.id === "night-shift"), false)
      await assert.rejects(roles.remove("night-shift"), (error) => error instanceof AccessError && error.status === 404)
    })
  })
})

describe("the access routes", { skip: NEEDS_DATABASE }, () => {
  test("an administrator creates a role and an account through the API; the account gets exactly that role's pages", async () => {
    await withTestSchema(async (databaseUrl) => {
      const store = await openStore(databaseUrl)
      try {
        await seeded(store)
      } finally {
        await store.close()
      }
      const directory = mkdtempSync(join(tmpdir(), "splunkth-admin-test-"))
      const server = await startFrontendServer({
        projectRoot: resolve("."), port: 0, token: TOKEN, clock: NOW,
        env: { SPLUNKTH_AUTH: "local", SPLUNKTH_DATABASE_URL: databaseUrl },
        proposalsDir: join(directory, "proposals"), programStore: join(directory, "program.json"),
      })
      const signIn = async (username: string, password: string) => {
        const response = await fetch(`${server.url}api/auth/login`, { method: "POST", headers: { "X-SplunkTH-Token": TOKEN, "Content-Type": "application/json" }, body: JSON.stringify({ username, password }) })
        assert.equal(response.status, 200, username)
        const body = (await response.json()) as { data: { csrfToken: string } }
        const cookie = (response.headers.get("set-cookie") ?? "").split(";")[0] ?? ""
        return (path: string, payload?: unknown) => fetch(`${server.url}${path.replace(/^\//, "")}`, {
          method: payload === undefined ? "GET" : "POST",
          headers: { "X-SplunkTH-Token": TOKEN, Cookie: cookie, "X-SplunkTH-CSRF": body.data.csrfToken, ...(payload === undefined ? {} : { "Content-Type": "application/json" }) },
          ...(payload === undefined ? {} : { body: JSON.stringify(payload) }),
        })
      }
      try {
        const admin = await signIn("admin", ADMIN_PASSWORD)
        const listed = (await (await admin("/api/admin/users")).json()) as { data: { users: unknown[]; roles: { id: string }[]; capabilities: { id: string; area: string }[] } }
        assert.equal(listed.data.users.length, 1)
        assert.equal(listed.data.capabilities.length, CAPABILITIES.length)

        const role = await admin("/api/admin/roles", { id: "estate-reader", label: "Estate reader", capabilities: ["data.read", "hunt.read"] })
        assert.equal(role.status, 200)
        assert.equal((await admin("/api/admin/roles", { id: "Bad Id", label: "x", capabilities: ["hunt.read"] })).status, 400)
        assert.equal((await admin("/api/admin/roles", { id: "x-role", label: "x", capabilities: ["root"] })).status, 400)

        const created = await admin("/api/admin/users", { username: "eve", displayName: "Eve", password: "Eve-password-987!", roles: ["estate-reader"] })
        assert.equal(created.status, 201)
        assert.equal((await admin("/api/admin/users", { username: "eve", displayName: "Eve", password: "Eve-password-987!", roles: ["viewer"] })).status, 409)

        const eve = await signIn("eve", "Eve-password-987!")
        assert.equal((await eve("/api/hunts")).status, 200)
        assert.equal((await eve("/api/admin/users")).status, 403)
        assert.equal((await eve("/api/hunts", { threat: {} })).status, 403)

        const eveId = ((await created.json()) as { data: { id: string } }).data.id
        assert.equal((await admin(`/api/admin/users/${eveId}`, { roles: ["viewer", "hunter"] })).status, 200)
        // The new roles apply on Eve's next request, without signing in again.
        assert.notEqual((await eve("/api/hunts", { threat: {} })).status, 403)
        assert.equal((await admin(`/api/admin/users/${eveId}`, { state: "paused" })).status, 400)
        assert.equal((await admin("/api/admin/users/user-nobody", { displayName: "x" })).status, 404)
        assert.equal((await admin("/api/admin/roles/estate-reader/delete", {})).status, 200)
      } finally {
        await server.close()
      }
    })
  })

  test("accounts are not managed without local authentication", async () => {
    const directory = mkdtempSync(join(tmpdir(), "splunkth-admin-off-"))
    const server = await startFrontendServer({ projectRoot: resolve("."), port: 0, token: TOKEN, env: {}, proposalsDir: join(directory, "p"), programStore: join(directory, "program.json") })
    try {
      const response = await fetch(`${server.url}api/admin/users`, { headers: { "X-SplunkTH-Token": TOKEN } })
      assert.equal(response.status, 409)
    } finally {
      await server.close()
    }
  })
})
