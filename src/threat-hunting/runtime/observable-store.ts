/**
 * Observable sets in PostgreSQL (migration 9, `exploit_observables`): what an
 * advisory, writeup, report, patch or PoC says exploitation leaves in logs.
 *
 * One set per source (by digest): the same text read again returns the set it
 * already made. A set is proposed until an analyst approves it, keeping or
 * dropping each observable; only an approved set may start a hunt. The source
 * is kept masked and is never run; a lab replay is a person's, recorded here.
 */

import type { Store } from "../../storage/database.ts"
import { isObservableKind, type Observable, type ObservableStage, type SourceKind } from "../planning/exploit-observables.ts"

export interface StoredObservable extends Observable {
  readonly position: number
  readonly kept: boolean
}

export interface ObservableSet {
  readonly id: string
  readonly title: string
  readonly sourceKind: SourceKind
  readonly cveIds: readonly string[]
  readonly summary: string
  readonly model: string
  readonly state: "proposed" | "approved" | "rejected"
  readonly createdBy: string
  readonly createdAt: string
  readonly decidedBy?: string
  readonly decidedAt?: string
  readonly note?: string
  readonly huntRunId?: string
  readonly lab?: { readonly result: "caught" | "missed"; readonly runId?: string; readonly by: string; readonly at: string; readonly note?: string }
  readonly observables: readonly StoredObservable[]
  /** The masked source; only on a set read by id. */
  readonly sourceText?: string
}

export class ObservableSetError extends Error {
  readonly status: 404 | 409
  constructor(message: string, status: 404 | 409) {
    super(message)
    this.status = status
  }
}

function text(value: unknown): string | undefined {
  return value === null || value === undefined ? undefined : String(value)
}

function idOf(id: string): number {
  if (!/^\d{1,15}$/.test(id)) throw new ObservableSetError("no such observable set", 404)
  return Number(id)
}

export class PostgresObservableStore {
  readonly #store: () => Promise<Store>
  readonly #now: () => Date

  /** `store` is asked for on each call, so a database that comes up later is used. */
  constructor(store: () => Promise<Store>, options: { readonly now?: () => Date } = {}) {
    this.#store = store
    this.#now = options.now ?? (() => new Date())
  }

  #set(row: Record<string, unknown>, observables: readonly StoredObservable[], withSource: boolean): ObservableSet {
    const labResult = text(row["lab_result"])
    return {
      id: String(row["id"]),
      title: String(row["title"]),
      sourceKind: String(row["source_kind"]) as SourceKind,
      cveIds: JSON.parse(String(row["cve_ids"])) as string[],
      summary: String(row["summary"]),
      model: String(row["model"]),
      state: row["state"] === "approved" ? "approved" : row["state"] === "rejected" ? "rejected" : "proposed",
      createdBy: String(row["created_by"]),
      createdAt: String(row["created_at"]),
      ...(text(row["decided_by"]) === undefined ? {} : { decidedBy: text(row["decided_by"])! }),
      ...(text(row["decided_at"]) === undefined ? {} : { decidedAt: text(row["decided_at"])! }),
      ...(text(row["note"]) === undefined ? {} : { note: text(row["note"])! }),
      ...(text(row["hunt_run_id"]) === undefined ? {} : { huntRunId: text(row["hunt_run_id"])! }),
      ...(labResult === "caught" || labResult === "missed"
        ? {
            lab: {
              result: labResult,
              ...(text(row["lab_run_id"]) === undefined ? {} : { runId: text(row["lab_run_id"])! }),
              by: String(row["lab_by"]),
              at: String(row["lab_at"]),
              ...(text(row["lab_note"]) === undefined ? {} : { note: text(row["lab_note"])! }),
            },
          }
        : {}),
      observables,
      ...(withSource ? { sourceText: String(row["source_text"]) } : {}),
    }
  }

  async #observables(store: Store, ids: readonly number[]): Promise<Map<string, StoredObservable[]>> {
    const byId = new Map<string, StoredObservable[]>()
    if (ids.length === 0) return byId
    const rows = await store.query(
      `SELECT * FROM observables WHERE set_id IN (${ids.map((_, index) => `$${index + 1}`).join(", ")}) ORDER BY set_id, position`,
      [...ids],
    )
    for (const row of rows) {
      const kind = row["kind"]
      if (!isObservableKind(kind)) continue
      const list = byId.get(String(row["set_id"])) ?? []
      list.push({
        position: Number(row["position"]),
        stage: String(row["stage"]) as ObservableStage,
        kind,
        value: String(row["value"]),
        quote: String(row["quote"]),
        kept: Number(row["kept"]) === 1,
      })
      byId.set(String(row["set_id"]), list)
    }
    return byId
  }

  /** Every set, newest first, without its source text. */
  async list(): Promise<ObservableSet[]> {
    const store = await this.#store()
    const rows = await store.query("SELECT * FROM observable_sets ORDER BY created_at DESC, id DESC")
    const observables = await this.#observables(store, rows.map((row) => Number(row["id"])))
    return rows.map((row) => this.#set(row, observables.get(String(row["id"])) ?? [], false))
  }

  async get(id: string): Promise<ObservableSet> {
    const store = await this.#store()
    const [row] = await store.query("SELECT * FROM observable_sets WHERE id = $1", [idOf(id)])
    if (row === undefined) throw new ObservableSetError("no such observable set", 404)
    const observables = await this.#observables(store, [Number(row["id"])])
    return this.#set(row, observables.get(String(row["id"])) ?? [], true)
  }

  /** The set already made from this source, if any. */
  async bySource(digest: string): Promise<ObservableSet | undefined> {
    const [row] = await (await this.#store()).query("SELECT id FROM observable_sets WHERE source_digest = $1", [digest])
    return row === undefined ? undefined : await this.get(String(row["id"]))
  }

  async create(input: {
    readonly title: string
    readonly sourceKind: SourceKind
    readonly sourceDigest: string
    readonly maskedSource: string
    readonly cveIds: readonly string[]
    readonly summary: string
    readonly model: string
    readonly observables: readonly Observable[]
    readonly createdBy: string
  }): Promise<ObservableSet> {
    const store = await this.#store()
    const id = await store.transaction(async (tx) => {
      const [row] = await tx.query(
        `INSERT INTO observable_sets (title, source_kind, source_digest, source_text, cve_ids, summary, model, state, created_by, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'proposed', $8, $9) RETURNING id`,
        [input.title, input.sourceKind, input.sourceDigest, input.maskedSource, JSON.stringify(input.cveIds), input.summary, input.model, input.createdBy, this.#now().toISOString()],
      )
      if (row === undefined) throw new Error("the database did not return the set it wrote")
      for (const [position, observable] of input.observables.entries()) {
        await tx.query(
          "INSERT INTO observables (set_id, position, stage, kind, value, quote, kept) VALUES ($1, $2, $3, $4, $5, $6, 1)",
          [Number(row["id"]), position, observable.stage, observable.kind, observable.value, observable.quote],
        )
      }
      return String(row["id"])
    })
    return await this.get(id)
  }

  /** An analyst's answer: approve with the observables kept (by position), or reject. */
  async decide(id: string, input: { readonly decision: "approved" | "rejected"; readonly by: string; readonly kept?: readonly number[]; readonly note?: string }): Promise<ObservableSet> {
    const current = await this.get(id)
    if (current.state !== "proposed") throw new ObservableSetError(`the set is already ${current.state}`, 409)
    const kept = new Set(input.kept ?? current.observables.map((observable) => observable.position))
    if (input.decision === "approved" && !current.observables.some((observable) => kept.has(observable.position))) {
      throw new ObservableSetError("an approved set keeps at least one observable", 409)
    }
    const store = await this.#store()
    await store.transaction(async (tx) => {
      await tx.query("UPDATE observable_sets SET state = $2, decided_by = $3, decided_at = $4, note = $5 WHERE id = $1", [
        idOf(id), input.decision, input.by, this.#now().toISOString(), input.note ?? null,
      ])
      for (const observable of current.observables) {
        await tx.query("UPDATE observables SET kept = $3 WHERE set_id = $1 AND position = $2", [idOf(id), observable.position, kept.has(observable.position) ? 1 : 0])
      }
    })
    return await this.get(id)
  }

  async recordHunt(id: string, runId: string): Promise<void> {
    await (await this.#store()).query("UPDATE observable_sets SET hunt_run_id = $2 WHERE id = $1", [idOf(id), runId])
  }

  /** A person's lab replay: whether the hunt caught the PoC they ran in a lab. */
  async recordLab(id: string, input: { readonly result: "caught" | "missed"; readonly by: string; readonly runId?: string; readonly note?: string }): Promise<ObservableSet> {
    const current = await this.get(id)
    if (current.state !== "approved") throw new ObservableSetError("only an approved set is replayed in a lab", 409)
    await (await this.#store()).query(
      "UPDATE observable_sets SET lab_result = $2, lab_run_id = $3, lab_by = $4, lab_at = $5, lab_note = $6 WHERE id = $1",
      [idOf(id), input.result, input.runId ?? null, input.by, this.#now().toISOString(), input.note ?? null],
    )
    return await this.get(id)
  }
}
