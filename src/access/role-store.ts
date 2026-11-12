/**
 * Roles as data: the built-in roles, and the ones an administrator adds.
 *
 * A role is a name for a set of capabilities. The capabilities themselves are
 * a closed set owned by code (`CAPABILITIES`): every one is checked by a route,
 * so a role can only bundle what exists. Built-in roles are rewritten from code
 * at start and cannot be edited or deleted; added roles can, unless a person
 * still holds one.
 */

import type { Sql, Store } from "../storage/database.ts"
import { textArray } from "../storage/postgres.ts"
import {
  BUILT_IN_ROLE_LABELS,
  CAPABILITIES,
  ROLE_CAPABILITIES,
  ROLES,
  parseCapability,
  type Capability,
} from "./roles.ts"

export interface ConsoleRole {
  readonly id: string
  readonly label: string
  readonly description: string
  readonly capabilities: readonly Capability[]
  readonly builtIn: boolean
  /** How many accounts hold the role. */
  readonly holders: number
}

/** A refusal the caller can show as it is: bad input, a conflict, or a lockout. */
export class AccessError extends Error {
  readonly status: 400 | 404 | 409
  constructor(message: string, status: 400 | 404 | 409 = 400) {
    super(message)
    this.name = "AccessError"
    this.status = status
  }
}

const ROLE_ID = /^[a-z][a-z0-9-]{1,39}$/

/** Capabilities in the vocabulary's order, each once; anything unknown is refused. */
export function capabilityList(values: readonly unknown[]): Capability[] {
  const held = new Set<Capability>()
  for (const value of values) {
    const capability = typeof value === "string" ? parseCapability(value) : undefined
    if (capability === undefined) throw new AccessError(`unknown capability ${JSON.stringify(value)}`)
    held.add(capability)
  }
  return CAPABILITIES.filter((capability) => held.has(capability))
}

function capabilitiesOfRow(value: unknown): Capability[] {
  try {
    const parsed: unknown = JSON.parse(String(value))
    // A capability the code no longer has grants nothing; it is dropped, not fatal.
    return Array.isArray(parsed) ? CAPABILITIES.filter((capability) => parsed.includes(capability)) : []
  } catch {
    return []
  }
}

/** The capabilities each named role grants. A role that does not exist grants nothing. */
export async function grantsFor(sql: Sql, roles: readonly string[]): Promise<Record<string, Capability[]>> {
  if (roles.length === 0) return {}
  const rows = await sql.query("SELECT role_id, capabilities FROM console_roles WHERE role_id = ANY($1::text[])", [
    textArray(roles),
  ])
  return Object.fromEntries(rows.map((row) => [String(row["role_id"]), capabilitiesOfRow(row["capabilities"])]))
}

export class ConsoleRoleStore {
  readonly #store: Store
  readonly #now: () => Date

  constructor(store: Store, options: { readonly now?: () => Date } = {}) {
    this.#store = store
    this.#now = options.now ?? (() => new Date())
  }

  /** Writes the built-in roles as the code defines them. Run once at start. */
  async ensureBuiltIns(): Promise<void> {
    const at = this.#now().toISOString()
    await this.#store.transaction(async (tx) => {
      for (const role of ROLES) {
        await tx.query(
          `INSERT INTO console_roles (role_id, label, description, capabilities, built_in, created_at, updated_at)
           VALUES ($1, $2, '', $3, TRUE, $4, $4)
           ON CONFLICT (role_id) DO UPDATE SET
             label = EXCLUDED.label, capabilities = EXCLUDED.capabilities, built_in = TRUE, updated_at = EXCLUDED.updated_at`,
          [role, BUILT_IN_ROLE_LABELS[role], JSON.stringify(ROLE_CAPABILITIES[role]), at],
        )
      }
    })
  }

  async list(): Promise<ConsoleRole[]> {
    const roles = await this.#store.query("SELECT * FROM console_roles ORDER BY built_in DESC, role_id")
    const users = await this.#store.query("SELECT roles FROM console_users")
    const holders = new Map<string, number>()
    for (const row of users) {
      let held: unknown
      try {
        held = JSON.parse(String(row["roles"]))
      } catch {
        held = []
      }
      for (const role of Array.isArray(held) ? held : []) holders.set(String(role), (holders.get(String(role)) ?? 0) + 1)
    }
    return roles.map((row) => ({
      id: String(row["role_id"]),
      label: String(row["label"]),
      description: String(row["description"] ?? ""),
      capabilities: capabilitiesOfRow(row["capabilities"]),
      builtIn: row["built_in"] === true,
      holders: holders.get(String(row["role_id"])) ?? 0,
    }))
  }

  /** Creates an added role, or replaces one. A built-in role is refused. */
  async save(input: { readonly id: unknown; readonly label: unknown; readonly description?: unknown; readonly capabilities: unknown }): Promise<ConsoleRole> {
    const id = typeof input.id === "string" ? input.id.trim() : ""
    if (!ROLE_ID.test(id)) throw new AccessError("a role id is 2 to 40 lower-case letters, digits or dashes, starting with a letter")
    const label = typeof input.label === "string" ? input.label.trim() : ""
    if (label === "" || label.length > 80) throw new AccessError("a role label is 1 to 80 characters")
    const description = typeof input.description === "string" ? input.description.trim() : ""
    if (description.length > 300) throw new AccessError("a role description is at most 300 characters")
    if (!Array.isArray(input.capabilities)) throw new AccessError("capabilities must be an array")
    const capabilities = capabilityList(input.capabilities)
    if (capabilities.length === 0) throw new AccessError("a role grants at least one capability")
    const at = this.#now().toISOString()
    await this.#store.transaction(async (tx) => {
      const [existing] = await tx.query("SELECT built_in FROM console_roles WHERE role_id = $1 FOR UPDATE", [id])
      if (existing?.["built_in"] === true) throw new AccessError(`${id} is a built-in role and cannot be changed`, 409)
      await tx.query(
        `INSERT INTO console_roles (role_id, label, description, capabilities, built_in, created_at, updated_at)
         VALUES ($1, $2, $3, $4, FALSE, $5, $5)
         ON CONFLICT (role_id) DO UPDATE SET
           label = EXCLUDED.label, description = EXCLUDED.description, capabilities = EXCLUDED.capabilities, updated_at = EXCLUDED.updated_at`,
        [id, label, description, JSON.stringify(capabilities), at],
      )
      // Taking platform administration out of a role must leave someone who has it.
      if (!capabilities.includes("admin.platform")) await assertAnAdministratorRemains(tx)
    })
    const saved = (await this.list()).find((role) => role.id === id)
    if (saved === undefined) throw new Error("the database did not return the role it wrote")
    return saved
  }

  /** Deletes an added role that nobody holds. */
  async remove(id: string): Promise<void> {
    await this.#store.transaction(async (tx) => {
      const [row] = await tx.query("SELECT built_in FROM console_roles WHERE role_id = $1 FOR UPDATE", [id])
      if (row === undefined) throw new AccessError(`no role ${id}`, 404)
      if (row["built_in"] === true) throw new AccessError(`${id} is a built-in role and cannot be deleted`, 409)
      const holders = await tx.query("SELECT username FROM console_users WHERE roles::jsonb ? $1", [id])
      if (holders.length > 0) {
        throw new AccessError(`${id} is held by ${holders.map((holder) => holder["username"]).join(", ")}; take it from them first`, 409)
      }
      await tx.query("DELETE FROM console_roles WHERE role_id = $1", [id])
    })
  }
}

/**
 * Refuses a change that would leave no active account able to manage access.
 * Called inside the transaction that made the change, after it.
 */
export async function assertAnAdministratorRemains(tx: Sql): Promise<void> {
  const [row] = await tx.query(
    `SELECT COUNT(*) AS n
       FROM console_users u
      WHERE u.state = 'active'
        AND EXISTS (
          SELECT 1 FROM console_roles r
           WHERE u.roles::jsonb ? r.role_id AND r.capabilities::jsonb ? 'admin.platform')`,
  )
  if (Number(row?.["n"] ?? 0) === 0) {
    throw new AccessError("this would leave no active account that can manage access", 409)
  }
}
