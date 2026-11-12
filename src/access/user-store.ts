/** PostgreSQL-backed local users and revocable browser sessions. */

import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto"

import type { Store } from "../storage/database.ts"
import type { Principal } from "./principal.ts"
import { hashPassword, verifyPassword } from "./password.ts"
import { AccessError, assertAnAdministratorRemains, grantsFor } from "./role-store.ts"
import { textArray } from "../storage/postgres.ts"

const SESSION_MS = 8 * 60 * 60 * 1000
const LOCK_AFTER = 5
const LOCK_MS = 15 * 60 * 1000
const DUMMY_PASSWORD = "invalid-account-password"

export interface ConsoleUser {
  readonly id: string
  readonly username: string
  readonly displayName: string
  readonly roles: readonly string[]
  readonly state: "active" | "disabled"
  readonly lastLoginAt?: string
  readonly createdAt: string
  readonly updatedAt: string
}

export interface AuthenticatedSession {
  readonly principal: Principal
  readonly username: string
  readonly tokenHash: string
  readonly csrfHash: string
  readonly expiresAt: string
}

export type LoginResult =
  | { readonly kind: "authenticated"; readonly sessionToken: string; readonly csrfToken: string; readonly session: AuthenticatedSession }
  | { readonly kind: "invalid" }

function sha256(value: string): string {
  return createHash("sha256").update(value).digest("hex")
}

function normalizeUsername(value: string): string | undefined {
  const normalized = value.trim().toLocaleLowerCase()
  return /^[a-z0-9][a-z0-9._-]{2,63}$/.test(normalized) ? normalized : undefined
}

function rolesOf(value: unknown): readonly string[] {
  let parsed: unknown
  try {
    parsed = JSON.parse(String(value))
  } catch {
    throw new Error("a console user's roles are not valid JSON")
  }
  if (!Array.isArray(parsed)) throw new Error("a console user's roles are not an array")
  return [...new Set(parsed.filter((entry): entry is string => typeof entry === "string"))]
}

/** Role ids, each once, every one of them a role that exists. */
async function knownRoles(sql: { query: Store["query"] }, value: unknown): Promise<string[]> {
  if (!Array.isArray(value) || value.some((entry) => typeof entry !== "string")) throw new AccessError("roles must be an array of role ids")
  const roles = [...new Set(value as string[])]
  if (roles.length === 0) throw new AccessError("an account needs at least one role")
  const found = await sql.query("SELECT role_id FROM console_roles WHERE role_id = ANY($1::text[])", [
    textArray(roles),
  ])
  const missing = roles.filter((role) => !found.some((row) => row["role_id"] === role))
  if (missing.length > 0) throw new AccessError(`unknown role(s): ${missing.join(", ")}`)
  return roles
}

function checkPassword(password: unknown): string {
  if (typeof password !== "string" || password.length < 10 || password.length > 128) {
    throw new AccessError("a password is 10 to 128 characters")
  }
  return password
}

function userOf(row: Record<string, unknown>): ConsoleUser {
  const lastLoginAt = row["last_login_at"] === null ? undefined : String(row["last_login_at"])
  return {
    id: String(row["user_id"]),
    username: String(row["username"]),
    displayName: String(row["display_name"]),
    roles: rolesOf(row["roles"]),
    state: row["state"] === "disabled" ? "disabled" : "active",
    ...(lastLoginAt === undefined ? {} : { lastLoginAt }),
    createdAt: String(row["created_at"]),
    updatedAt: String(row["updated_at"]),
  }
}

function principalOf(user: ConsoleUser, grants: Principal["grants"]): Principal {
  return { id: user.id, kind: "user", displayName: user.displayName, roles: user.roles, ...(grants === undefined ? {} : { grants }) }
}

export class ConsoleUserStore {
  readonly #store: Store
  readonly #now: () => Date

  constructor(store: Store, options: { readonly now?: () => Date } = {}) {
    this.#store = store
    this.#now = options.now ?? (() => new Date())
  }

  async upsertUser(input: {
    readonly username: string
    readonly displayName: string
    readonly password: string
    readonly roles: readonly string[]
  }): Promise<ConsoleUser> {
    const username = normalizeUsername(input.username)
    if (username === undefined) throw new Error("username must contain 3 to 64 lower-case letters, digits, dots, dashes or underscores")
    const displayName = input.displayName.trim()
    if (displayName === "" || displayName.length > 120) throw new Error("display name must contain 1 to 120 characters")
    const roles = await knownRoles(this.#store, input.roles)
    const passwordDigest = await hashPassword(input.password)
    const at = this.#now().toISOString()
    const [row] = await this.#store.query(
      `INSERT INTO console_users
         (user_id, username, display_name, password_digest, roles, state, created_at, updated_at)
       VALUES ($1, $2, $3, $4, $5, 'active', $6, $6)
       ON CONFLICT (username) DO UPDATE SET
         display_name = EXCLUDED.display_name,
         password_digest = EXCLUDED.password_digest,
         roles = EXCLUDED.roles,
         state = 'active',
         failed_attempts = 0,
         locked_until = NULL,
         updated_at = EXCLUDED.updated_at
       RETURNING *`,
      [`user-${randomUUID()}`, username, displayName, passwordDigest, JSON.stringify(roles), at],
    )
    if (row === undefined) throw new Error("the database did not return the console user it wrote")
    return userOf(row)
  }

  async login(usernameInput: string, password: string): Promise<LoginResult> {
    const username = normalizeUsername(usernameInput)
    const [row] = username === undefined
      ? []
      : await this.#store.query("SELECT * FROM console_users WHERE username = $1", [username])
    if (row === undefined) {
      await hashPassword(DUMMY_PASSWORD)
      return { kind: "invalid" }
    }
    const user = userOf(row)
    const now = this.#now()
    const lockedUntil = row["locked_until"] === null ? undefined : String(row["locked_until"])
    const valid = user.state === "active" &&
      (lockedUntil === undefined || lockedUntil <= now.toISOString()) &&
      await verifyPassword(password, String(row["password_digest"]))
    if (!valid) {
      const failed = Number(row["failed_attempts"] ?? 0) + 1
      const nextLock = failed >= LOCK_AFTER ? new Date(now.getTime() + LOCK_MS).toISOString() : null
      await this.#store.query(
        "UPDATE console_users SET failed_attempts = $2, locked_until = $3, updated_at = $4 WHERE user_id = $1",
        [user.id, failed, nextLock, now.toISOString()],
      )
      return { kind: "invalid" }
    }

    const sessionToken = randomBytes(32).toString("base64url")
    const csrfToken = randomBytes(24).toString("base64url")
    const tokenHash = sha256(sessionToken)
    const csrfHash = sha256(csrfToken)
    const at = now.toISOString()
    const expiresAt = new Date(now.getTime() + SESSION_MS).toISOString()
    await this.#store.transaction(async (tx) => {
      await tx.query(
        "UPDATE console_users SET failed_attempts = 0, locked_until = NULL, last_login_at = $2, updated_at = $2 WHERE user_id = $1",
        [user.id, at],
      )
      await tx.query(
        `INSERT INTO console_sessions
           (token_hash, user_id, csrf_hash, created_at, last_seen_at, expires_at)
         VALUES ($1, $2, $3, $4, $4, $5)`,
        [tokenHash, user.id, csrfHash, at, expiresAt],
      )
    })
    return {
      kind: "authenticated",
      sessionToken,
      csrfToken,
      session: { principal: principalOf(user, await grantsFor(this.#store, user.roles)), username: user.username, tokenHash, csrfHash, expiresAt },
    }
  }

  async session(sessionToken: string): Promise<AuthenticatedSession | undefined> {
    if (sessionToken === "") return undefined
    const tokenHash = sha256(sessionToken)
    const [row] = await this.#store.query(
      `SELECT s.token_hash, s.csrf_hash, s.expires_at,
              u.user_id, u.username, u.display_name, u.roles, u.state,
              u.last_login_at, u.created_at, u.updated_at
         FROM console_sessions s
         JOIN console_users u ON u.user_id = s.user_id
        WHERE s.token_hash = $1 AND s.revoked_at IS NULL`,
      [tokenHash],
    )
    if (row === undefined || row["state"] !== "active" || String(row["expires_at"]) <= this.#now().toISOString()) return undefined
    const user = userOf(row)
    await this.#store.query("UPDATE console_sessions SET last_seen_at = $2 WHERE token_hash = $1", [tokenHash, this.#now().toISOString()])
    // Grants are read on every request, so a change to a role or an account
    // takes effect on the next request and needs no sign-out.
    return {
      principal: principalOf(user, await grantsFor(this.#store, user.roles)),
      username: user.username,
      tokenHash,
      csrfHash: String(row["csrf_hash"]),
      expiresAt: String(row["expires_at"]),
    }
  }

  async rotateCsrf(session: AuthenticatedSession): Promise<string> {
    const csrfToken = randomBytes(24).toString("base64url")
    const csrfHash = sha256(csrfToken)
    await this.#store.query("UPDATE console_sessions SET csrf_hash = $2 WHERE token_hash = $1 AND revoked_at IS NULL", [session.tokenHash, csrfHash])
    return csrfToken
  }

  csrfMatches(session: AuthenticatedSession, provided: string | undefined): boolean {
    if (provided === undefined) return false
    const left = Buffer.from(sha256(provided))
    const right = Buffer.from(session.csrfHash)
    return left.length === right.length && timingSafeEqual(left, right)
  }

  async logout(session: AuthenticatedSession): Promise<void> {
    await this.#store.query("UPDATE console_sessions SET revoked_at = $2 WHERE token_hash = $1 AND revoked_at IS NULL", [session.tokenHash, this.#now().toISOString()])
  }

  async changePassword(session: AuthenticatedSession, currentPassword: string, newPassword: string): Promise<boolean> {
    const [row] = await this.#store.query("SELECT password_digest FROM console_users WHERE user_id = $1 AND state = 'active'", [session.principal.id])
    if (row === undefined || !(await verifyPassword(currentPassword, String(row["password_digest"])))) return false
    const digest = await hashPassword(newPassword)
    const at = this.#now().toISOString()
    await this.#store.transaction(async (tx) => {
      await tx.query("UPDATE console_users SET password_digest = $2, updated_at = $3 WHERE user_id = $1", [session.principal.id, digest, at])
      await tx.query("UPDATE console_sessions SET revoked_at = $3 WHERE user_id = $1 AND token_hash <> $2 AND revoked_at IS NULL", [session.principal.id, session.tokenHash, at])
    })
    return true
  }

  // ── administration ─────────────────────────────────────────────────────────

  async list(): Promise<ConsoleUser[]> {
    const rows = await this.#store.query("SELECT * FROM console_users ORDER BY username")
    return rows.map(userOf)
  }

  /** Creates an account. An existing username is refused, never overwritten. */
  async create(input: { readonly username: unknown; readonly displayName: unknown; readonly password: unknown; readonly roles: unknown }): Promise<ConsoleUser> {
    const username = typeof input.username === "string" ? normalizeUsername(input.username) : undefined
    if (username === undefined) throw new AccessError("username must contain 3 to 64 lower-case letters, digits, dots, dashes or underscores")
    const displayName = typeof input.displayName === "string" ? input.displayName.trim() : ""
    if (displayName === "" || displayName.length > 120) throw new AccessError("display name must contain 1 to 120 characters")
    const password = checkPassword(input.password)
    const roles = await knownRoles(this.#store, input.roles)
    const digest = await hashPassword(password)
    const at = this.#now().toISOString()
    const [row] = await this.#store.query(
      `INSERT INTO console_users (user_id, username, display_name, password_digest, roles, state, created_at, updated_at)
       VALUES ($1, $2, $3, $4, $5, 'active', $6, $6)
       ON CONFLICT (username) DO NOTHING
       RETURNING *`,
      [`user-${randomUUID()}`, username, displayName, digest, JSON.stringify(roles), at],
    )
    if (row === undefined) throw new AccessError(`an account named ${username} already exists`, 409)
    return userOf(row)
  }

  /**
   * Changes an account's name, roles, state or password. Disabling an account
   * or setting its password signs it out everywhere. A change that would leave
   * no active account able to manage access is refused.
   */
  async update(
    userId: string,
    input: { readonly displayName?: unknown; readonly roles?: unknown; readonly state?: unknown; readonly password?: unknown },
  ): Promise<ConsoleUser> {
    const displayName = input.displayName === undefined ? undefined : typeof input.displayName === "string" ? input.displayName.trim() : ""
    if (displayName !== undefined && (displayName === "" || displayName.length > 120)) throw new AccessError("display name must contain 1 to 120 characters")
    if (input.state !== undefined && input.state !== "active" && input.state !== "disabled") throw new AccessError("state is active or disabled")
    const roles = input.roles === undefined ? undefined : await knownRoles(this.#store, input.roles)
    const digest = input.password === undefined ? undefined : await hashPassword(checkPassword(input.password))
    const at = this.#now().toISOString()
    return await this.#store.transaction(async (tx) => {
      const [current] = await tx.query("SELECT * FROM console_users WHERE user_id = $1 FOR UPDATE", [userId])
      if (current === undefined) throw new AccessError("no such account", 404)
      const [row] = await tx.query(
        `UPDATE console_users SET
           display_name = COALESCE($2, display_name),
           roles = COALESCE($3, roles),
           state = COALESCE($4, state),
           password_digest = COALESCE($5, password_digest),
           failed_attempts = CASE WHEN $5::text IS NULL THEN failed_attempts ELSE 0 END,
           locked_until = CASE WHEN $5::text IS NULL THEN locked_until ELSE NULL END,
           updated_at = $6
         WHERE user_id = $1
         RETURNING *`,
        [userId, displayName ?? null, roles === undefined ? null : JSON.stringify(roles), (input.state as string | undefined) ?? null, digest ?? null, at],
      )
      if (input.state === "disabled" || digest !== undefined) {
        await tx.query("UPDATE console_sessions SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL", [userId, at])
      }
      if (roles !== undefined || input.state === "disabled") await assertAnAdministratorRemains(tx)
      if (row === undefined) throw new Error("the database did not return the account it wrote")
      return userOf(row)
    })
  }
}
