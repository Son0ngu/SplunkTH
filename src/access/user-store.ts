/** PostgreSQL-backed local users and revocable browser sessions. */

import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto"

import type { Store } from "../storage/database.ts"
import type { Principal } from "./principal.ts"
import { hashPassword, verifyPassword } from "./password.ts"
import { parseRole, type Role } from "./roles.ts"

const SESSION_MS = 8 * 60 * 60 * 1000
const LOCK_AFTER = 5
const LOCK_MS = 15 * 60 * 1000
const DUMMY_PASSWORD = "invalid-account-password"

export interface ConsoleUser {
  readonly id: string
  readonly username: string
  readonly displayName: string
  readonly roles: readonly Role[]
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

function rolesOf(value: unknown): readonly Role[] {
  let parsed: unknown
  try {
    parsed = JSON.parse(String(value))
  } catch {
    throw new Error("a console user's roles are not valid JSON")
  }
  if (!Array.isArray(parsed)) throw new Error("a console user's roles are not an array")
  const roles: Role[] = []
  for (const entry of parsed) {
    const role = typeof entry === "string" ? parseRole(entry) : undefined
    if (role === undefined) throw new Error("a console user carries an unknown role")
    if (!roles.includes(role)) roles.push(role)
  }
  return roles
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

function principalOf(user: ConsoleUser): Principal {
  return { id: user.id, kind: "user", displayName: user.displayName, roles: user.roles }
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
    readonly roles: readonly Role[]
  }): Promise<ConsoleUser> {
    const username = normalizeUsername(input.username)
    if (username === undefined) throw new Error("username must contain 3 to 64 lower-case letters, digits, dots, dashes or underscores")
    const displayName = input.displayName.trim()
    if (displayName === "" || displayName.length > 120) throw new Error("display name must contain 1 to 120 characters")
    if (input.roles.length === 0) throw new Error("a console user needs at least one role")
    const roles = [...new Set(input.roles)]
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
      session: { principal: principalOf(user), username: user.username, tokenHash, csrfHash, expiresAt },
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
    return {
      principal: principalOf(user),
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
}
