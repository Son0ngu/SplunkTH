/**
 * Whitelist rules in PostgreSQL (migration 12, `whitelist_rules`).
 *
 * A rule is `proposed` until someone who manages the SOC approves it; an
 * approved rule applies for 90 days and is then listed without applying, so a
 * rule nobody looks at again does not label entities for ever. A rule's
 * members are fixed when it is written: to change them, revoke it and propose
 * another. Hunts read only the rules in force (`rules()`).
 */

import type { Store } from "../../storage/database.ts"
import { textArray } from "../../storage/postgres.ts"
import {
  MAX_WHITELIST_MEMBERS,
  parseMember,
  WHITELIST_CONDITIONS,
  WHITELIST_DAYS,
  type WhitelistCondition,
  type WhitelistRegistry,
  type WhitelistRule,
  type WhitelistState,
} from "../analysis/whitelist.ts"

export class WhitelistError extends Error {
  readonly status: 400 | 404 | 409
  constructor(message: string, status: 400 | 404 | 409) {
    super(message)
    this.status = status
  }
}

export interface WhitelistRecord extends WhitelistRule {
  /** Approved and past its review date: listed, not applied. */
  readonly expired: boolean
}

function text(value: unknown): string | undefined {
  return value === null || value === undefined ? undefined : String(value)
}

function idOf(id: string): number {
  if (!/^\d{1,15}$/.test(id)) throw new WhitelistError("no such rule", 404)
  return Number(id)
}

/** A rule as a request gives it, or why it cannot be written. */
export function parseRule(raw: Readonly<Record<string, unknown>>): { readonly name: string; readonly reason: string; readonly condition: WhitelistCondition; readonly members: readonly string[] } {
  const name = typeof raw["name"] === "string" ? raw["name"].replace(/\s+/g, " ").trim() : ""
  if (name === "" || name.length > 80) throw new WhitelistError("`name` is 1 to 80 characters", 400)
  const reason = typeof raw["reason"] === "string" ? raw["reason"].replace(/\s+/g, " ").trim() : ""
  if (reason === "" || reason.length > 300) throw new WhitelistError("`reason` says why these values are trusted, in 1 to 300 characters", 400)
  const condition = raw["condition"] ?? "none"
  if (!(WHITELIST_CONDITIONS as readonly unknown[]).includes(condition)) throw new WhitelistError(`\`condition\` is one of ${WHITELIST_CONDITIONS.join(", ")}`, 400)
  const list = raw["members"]
  if (!Array.isArray(list) || list.length === 0 || list.length > MAX_WHITELIST_MEMBERS) throw new WhitelistError(`\`members\` is 1 to ${MAX_WHITELIST_MEMBERS} addresses, ranges or exact values`, 400)
  const members: string[] = []
  for (const entry of list) {
    const parsed = parseMember(entry)
    if (!parsed.ok) throw new WhitelistError(`\`members\`: ${parsed.reason}`, 400)
    if (!members.includes(parsed.member)) members.push(parsed.member)
  }
  return { name, reason, condition: condition as WhitelistCondition, members }
}

/** How many rules may wait for a decision at once, and how many the list returns. */
export const MAX_PROPOSED_RULES = 200
const MAX_LISTED_RULES = 500

export class PostgresWhitelistStore implements WhitelistRegistry {
  readonly #store: () => Promise<Store>
  readonly #now: () => Date

  /** `store` is asked for on each call, so a database that comes up later is used. */
  constructor(store: () => Promise<Store>, options: { readonly now?: () => Date } = {}) {
    this.#store = store
    this.#now = options.now ?? (() => new Date())
  }

  #record(row: Record<string, unknown>): WhitelistRecord {
    let members: unknown
    try {
      members = JSON.parse(String(row["members"]))
    } catch {
      members = []
    }
    const expiresAt = text(row["expires_at"])
    const state = String(row["state"]) as WhitelistState
    return {
      id: String(row["id"]),
      name: String(row["name"]),
      reason: String(row["reason"]),
      condition: String(row["condition"]) as WhitelistCondition,
      members: Array.isArray(members) ? members.filter((member): member is string => typeof member === "string") : [],
      state,
      createdBy: String(row["created_by"]),
      createdAt: String(row["created_at"]),
      ...(text(row["decided_by"]) === undefined ? {} : { decidedBy: text(row["decided_by"])! }),
      ...(text(row["decided_at"]) === undefined ? {} : { decidedAt: text(row["decided_at"])! }),
      ...(expiresAt === undefined ? {} : { expiresAt }),
      ...(text(row["note"]) === undefined ? {} : { note: text(row["note"])! }),
      expired: state === "approved" && expiresAt !== undefined && expiresAt <= this.#now().toISOString(),
    }
  }

  /** The rules, newest first, at most `MAX_LISTED_RULES`. */
  async list(): Promise<WhitelistRecord[]> {
    return (await (await this.#store()).query(`SELECT * FROM whitelist_rules ORDER BY created_at DESC, id DESC LIMIT ${MAX_LISTED_RULES}`)).map((row) => this.#record(row))
  }

  /** The rules a hunt applies: approved and not past their review date. */
  async rules(): Promise<WhitelistRecord[]> {
    const rows = await (await this.#store()).query("SELECT * FROM whitelist_rules WHERE state = 'approved' AND expires_at > $1 ORDER BY id", [this.#now().toISOString()])
    return rows.map((row) => this.#record(row))
  }

  /**
   * A new rule, `proposed`. A name already used is refused, by a rule revoked
   * too: a rule is not edited, and its name stays with what was decided about
   * it. Anyone who may hunt may propose, so the rules awaiting a decision are
   * bounded: past that, someone decides before more are written.
   */
  async propose(input: { readonly name: string; readonly reason: string; readonly condition: WhitelistCondition; readonly members: readonly string[]; readonly by: string }): Promise<WhitelistRecord> {
    const [waiting] = await (await this.#store()).query("SELECT count(*) AS waiting FROM whitelist_rules WHERE state = 'proposed'")
    if (Number(waiting?.["waiting"] ?? 0) >= MAX_PROPOSED_RULES) {
      throw new WhitelistError(`${MAX_PROPOSED_RULES} proposed rules await a decision: approve or revoke some before proposing another`, 409)
    }
    const [row] = await (await this.#store()).query(
      `INSERT INTO whitelist_rules (name, reason, condition, members, created_by, created_at)
       VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (name) DO NOTHING RETURNING *`,
      [input.name, input.reason, input.condition, JSON.stringify(input.members), input.by, this.#now().toISOString()],
    )
    if (row === undefined) throw new WhitelistError(`a rule named ${JSON.stringify(input.name)} exists, in force or decided: choose another name`, 409)
    return this.#record(row)
  }

  /** Approve puts a proposed rule in force for 90 days; revoke takes a proposed or approved rule out of every hunt. */
  async decide(id: string, input: { readonly decision: "approved" | "revoked"; readonly by: string; readonly note?: string }): Promise<WhitelistRecord> {
    const now = this.#now()
    const expires = new Date(now.getTime() + WHITELIST_DAYS * 86_400_000).toISOString()
    const from = input.decision === "approved" ? ["proposed"] : ["proposed", "approved"]
    const [row] = await (await this.#store()).query(
      `UPDATE whitelist_rules SET state = $2, decided_by = $3, decided_at = $4, note = $5,
              expires_at = CASE WHEN $2 = 'approved' THEN $6 ELSE expires_at END
        WHERE id = $1 AND state = ANY($7::text[]) RETURNING *`,
      [idOf(id), input.decision, input.by, now.toISOString(), input.note ?? null, expires, textArray(from)],
    )
    if (row !== undefined) return this.#record(row)
    const [existing] = await (await this.#store()).query("SELECT state FROM whitelist_rules WHERE id = $1", [idOf(id)])
    if (existing === undefined) throw new WhitelistError("no such rule", 404)
    throw new WhitelistError(`the rule is ${String(existing["state"])}: it cannot be ${input.decision}`, 409)
  }
}
