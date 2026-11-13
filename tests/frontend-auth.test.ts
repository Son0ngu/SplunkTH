import assert from "node:assert/strict"
import { mkdtempSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { describe, test } from "node:test"

import { ConsoleRoleStore } from "../src/access/role-store.ts"
import { ConsoleUserStore } from "../src/access/user-store.ts"
import { startFrontendServer } from "../src/cli/frontend-server.ts"
import { openStore } from "../src/storage/database.ts"
import { NEEDS_DATABASE, withTestSchema } from "./support/test-database.ts"

const TOKEN = "auth-test-token-0123456789abcdef"
const NOW = (): Date => new Date("2026-11-12T08:00:00.000Z")

interface SessionBody {
  readonly data: {
    readonly authenticated: boolean
    readonly csrfToken: string
    readonly user: { readonly roles: readonly string[] }
    readonly capabilities: readonly string[]
  }
}

interface ErrorBody {
  readonly capability?: string
}

describe("local console authentication", () => {
  test("requires PostgreSQL when local authentication is enabled", async () => {
    await assert.rejects(
      () => startFrontendServer({ projectRoot: resolve("."), port: 0, token: TOKEN, env: { SPLUNKTH_AUTH: "local" } }),
      /SPLUNKTH_DATABASE_URL/,
    )
  })

  describe("with PostgreSQL", { skip: NEEDS_DATABASE }, () => {
    test("signs in, applies RBAC and revokes the session on logout", async () => {
      await withTestSchema(async (databaseUrl) => {
        const store = await openStore(databaseUrl)
        try {
          await new ConsoleRoleStore(store, { now: NOW }).ensureBuiltIns()
          const users = new ConsoleUserStore(store, { now: NOW })
          await users.upsertUser({ username: "admin", displayName: "SOC Administrator", password: "Test-password-987!", roles: ["soc-manager", "admin"] })
          await users.upsertUser({ username: "viewer", displayName: "Read only", password: "Viewer-password-987!", roles: ["viewer"] })
          await users.upsertUser({ username: "intel", displayName: "Intel analyst", password: "Intel-password-987!", roles: ["intel-analyst"] })
        } finally {
          await store.close()
        }

        const directory = mkdtempSync(join(tmpdir(), "splunkth-auth-test-"))
        const server = await startFrontendServer({
          projectRoot: resolve("."),
          port: 0,
          token: TOKEN,
          env: { SPLUNKTH_AUTH: "local", SPLUNKTH_DATABASE_URL: databaseUrl },
          proposalsDir: join(directory, "proposals"),
          programStore: join(directory, "program.json"),
          clock: NOW,
        })
        const request = (path: string, init: RequestInit = {}): Promise<Response> => fetch(`${server.url}${path.replace(/^\//, "")}`, {
          ...init,
          headers: { "X-SplunkTH-Token": TOKEN, ...(init.headers ?? {}) },
        })
        try {
          const anonymous = await request("/api/auth/session")
          assert.equal(anonymous.status, 200)
          assert.equal(((await anonymous.json()) as SessionBody).data.authenticated, false)
          assert.equal((await request("/api/status")).status, 401)

          const wrong = await request("/api/auth/login", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username: "admin", password: "wrong-password" }),
          })
          assert.equal(wrong.status, 401)

          const login = await request("/api/auth/login", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username: "admin", password: "Test-password-987!" }),
          })
          assert.equal(login.status, 200)
          const loginBody = (await login.json()) as SessionBody
          const cookie = login.headers.get("set-cookie")?.split(";", 1)[0]
          assert.ok(cookie?.startsWith("splunkth_session="))
          assert.deepEqual(loginBody.data.user.roles, ["soc-manager", "admin"])
          assert.ok(loginBody.data.capabilities.includes("admin.platform"))
          assert.ok(loginBody.data.capabilities.includes("data.unmask"))

          const noCsrf = await request("/api/hunts", { method: "POST", headers: { Cookie: cookie! }, body: "{}" })
          assert.equal(noCsrf.status, 403)
          const withCsrf = await request("/api/hunts", {
            method: "POST",
            headers: { Cookie: cookie!, "Content-Type": "application/json", "X-SplunkTH-CSRF": loginBody.data.csrfToken },
            body: "{}",
          })
          assert.equal(withCsrf.status, 400)

          const viewerLogin = await request("/api/auth/login", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username: "viewer", password: "Viewer-password-987!" }),
          })
          const viewerBody = (await viewerLogin.json()) as SessionBody
          const viewerCookie = viewerLogin.headers.get("set-cookie")?.split(";", 1)[0]
          const forbidden = await request("/api/hunts", {
            method: "POST",
            headers: { Cookie: viewerCookie!, "Content-Type": "application/json", "X-SplunkTH-CSRF": viewerBody.data.csrfToken },
            body: "{}",
          })
          assert.equal(forbidden.status, 403)
          assert.equal(((await forbidden.json()) as ErrorBody).capability, "hunt.start")

          // Starting searches is not reading the estate's values: an ordered investigation returns them, so it needs both.
          const intelLogin = await request("/api/auth/login", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username: "intel", password: "Intel-password-987!" }),
          })
          const intelBody = (await intelLogin.json()) as SessionBody
          assert.ok(intelBody.data.capabilities.includes("hunt.start") && !intelBody.data.capabilities.includes("data.unmask"))
          const intelCookie = intelLogin.headers.get("set-cookie")?.split(";", 1)[0]
          const investigate = (cookieOf: string, csrf: string): Promise<Response> =>
            request("/api/hunts/no-such-run/investigate", {
              method: "POST",
              headers: { Cookie: cookieOf, "Content-Type": "application/json", "X-SplunkTH-CSRF": csrf },
              body: JSON.stringify({ entityId: "src_ip:10.0.0.5" }),
            })
          const masked = await investigate(intelCookie!, intelBody.data.csrfToken)
          assert.equal(masked.status, 403)
          assert.equal(((await masked.json()) as ErrorBody).capability, "data.unmask")
          // With both capabilities the request reaches the handler, which then says the run is unknown.
          assert.equal((await investigate(cookie!, loginBody.data.csrfToken)).status, 404)

          const logout = await request("/api/auth/logout", {
            method: "POST",
            headers: { Cookie: cookie!, "Content-Type": "application/json", "X-SplunkTH-CSRF": loginBody.data.csrfToken },
            body: "{}",
          })
          assert.equal(logout.status, 200)
          assert.equal((await request("/api/status", { headers: { Cookie: cookie! } })).status, 401)
        } finally {
          await server.close()
        }
      })
    })
  })
})
