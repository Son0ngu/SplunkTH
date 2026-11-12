/**
 * Known benign, kept in PostgreSQL: routine behaviour a check measured on an
 * analyst's order.
 *
 * A measured routine is `proposed`. Only an analyst's approval puts it in
 * force, and then hunts show it as a label on the entity, never hide it. An
 * entry lasts 30 days from its last measurement or approval. A revoked entry
 * stays revoked until it expires, whatever a later check measures.
 */

import { randomUUID } from "node:crypto"

import type { Store } from "../../storage/database.ts"
import type { KnownBenignEntry, KnownBenignRegistry } from "../analysis/recurrence.ts"

/** How long a measured routine stays in force without being measured again. */
export const KNOWN_BENIGN_DAYS = 30

export interface KnownBenignRecord extends KnownBenignEntry {
  readonly hits: number
  readonly firstRun?: string
  readonly lastRun?: string
  readonly lastMatchedAt?: string
  readonly decidedBy?: string
  readonly decidedAt?: string
  readonly decisionNote?: string
  readonly createdAt: string
  readonly confirmedAt: string
  readonly expired: boolean
}

export class KnownBenignDecisionError extends Error {
  readonly status: 404 | 409
  constructor(message: string, status: 404 | 409) {
    super(message)
    this.status = status
  }
}

function text(value: unknown): string | undefined {
  return value === null || value === undefined ? undefined : String(value)
}

export class PostgresKnownBenignStore implements KnownBenignRegistry {
  readonly #store: () => Promise<Store>
  readonly #now: () => Date

  /** `store` is asked for on each call, so a database that comes up later is used. */
  constructor(store: () => Promise<Store>, options: { readonly now?: () => Date } = {}) {
    this.#store = store
    this.#now = options.now ?? (() => new Date())
  }

  #record(row: Record<string, unknown>): KnownBenignRecord {
    const median = row["median_per_day"]
    return {
      id: String(row["entry_id"]),
      source: String(row["source"]),
      field: String(row["field"]),
      value: String(row["value"]),
      reason: String(row["reason"]),
      origin: row["origin"] === "analyst" ? "analyst" : "agent",
      state: row["state"] === "approved" ? "approved" : row["state"] === "revoked" ? "revoked" : "proposed",
      ...(median === null || median === undefined ? {} : { medianPerDay: Number(median) }),
      expiresAt: String(row["expires_at"]),
      hits: Number(row["hits"] ?? 0),
      ...(text(row["first_run"]) === undefined ? {} : { firstRun: text(row["first_run"])! }),
      ...(text(row["last_run"]) === undefined ? {} : { lastRun: text(row["last_run"])! }),
      ...(text(row["last_matched_at"]) === undefined ? {} : { lastMatchedAt: text(row["last_matched_at"])! }),
      ...(text(row["decided_by"]) === undefined ? {} : { decidedBy: text(row["decided_by"])! }),
      ...(text(row["decided_at"]) === undefined ? {} : { decidedAt: text(row["decided_at"])! }),
      ...(text(row["decision_note"]) === undefined ? {} : { decisionNote: text(row["decision_note"])! }),
      createdAt: String(row["created_at"]),
      confirmedAt: String(row["confirmed_at"]),
      expired: String(row["expires_at"]) <= this.#now().toISOString(),
    }
  }

  /** Every entry, newest confirmation first, expired ones included. */
  async list(): Promise<KnownBenignRecord[]> {
    const rows = await (await this.#store()).query("SELECT * FROM known_benign ORDER BY confirmed_at DESC, entry_id")
    return rows.map((row) => this.#record(row))
  }

  async entries(): Promise<readonly KnownBenignEntry[]> {
    const rows = await (await this.#store()).query("SELECT * FROM known_benign WHERE expires_at > $1", [this.#now().toISOString()])
    return rows.map((row) => this.#record(row))
  }

  async confirm(input: Parameters<KnownBenignRegistry["confirm"]>[0]): Promise<string> {
    const now = this.#now()
    const at = now.toISOString()
    const expires = new Date(now.getTime() + KNOWN_BENIGN_DAYS * 86_400_000).toISOString()
    const [row] = await (await this.#store()).query(
      `INSERT INTO known_benign
         (entry_id, source, field, value, reason, origin, state, median_per_day, first_run, last_run, created_at, confirmed_at, expires_at)
       VALUES ($1, $2, $3, $4, $5, 'agent', 'proposed', $6, $7, $7, $8, $8, $9)
       ON CONFLICT (source, field, value) DO UPDATE SET
         reason = EXCLUDED.reason,
         median_per_day = EXCLUDED.median_per_day,
         last_run = EXCLUDED.last_run,
         confirmed_at = EXCLUDED.confirmed_at,
         expires_at = EXCLUDED.expires_at,
         -- A revoked entry stays revoked while it is in force; an expired one starts again.
         state = CASE WHEN known_benign.state = 'revoked' AND known_benign.expires_at > EXCLUDED.confirmed_at THEN 'revoked'
                      WHEN known_benign.state = 'revoked' THEN 'proposed'
                      ELSE known_benign.state END
       RETURNING entry_id`,
      [`kb-${randomUUID()}`, input.source, input.field, input.value, input.reason, input.medianPerDay, input.runId, at, expires],
    )
    if (row === undefined) throw new Error("the database did not return the entry it wrote")
    return String(row["entry_id"])
  }

  async touch(ids: readonly string[]): Promise<void> {
    if (ids.length === 0) return
    const store = await this.#store()
    const at = this.#now().toISOString()
    for (const id of new Set(ids)) {
      await store.query("UPDATE known_benign SET hits = hits + 1, last_matched_at = $2 WHERE entry_id = $1", [id, at])
    }
  }

  /** An analyst's answer: approve puts the label in force for 30 days, revoke keeps it out of every hunt. */
  async decide(id: string, input: { readonly decision: "approved" | "revoked"; readonly by: string; readonly note?: string }): Promise<KnownBenignRecord> {
    const now = this.#now()
    const at = now.toISOString()
    const expires = new Date(now.getTime() + KNOWN_BENIGN_DAYS * 86_400_000).toISOString()
    const [row] = await (await this.#store()).query(
      `UPDATE known_benign SET state = $2, decided_by = $3, decided_at = $4, decision_note = $5,
              expires_at = CASE WHEN $2 = 'approved' THEN $6 ELSE expires_at END
        WHERE entry_id = $1 RETURNING *`,
      [id, input.decision, input.by, at, input.note ?? null, expires],
    )
    if (row === undefined) throw new KnownBenignDecisionError("no such entry", 404)
    return this.#record(row)
  }
}
