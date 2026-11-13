/**
 * The hunt list, paged by PostgreSQL (migration 7, `hunt_runs`).
 *
 * The run files stay the record. This table follows them: each write the run
 * store makes is queued here, in order, and a sync at start rebuilds the table
 * from the files. A write that fails leaves the index unready, and the list is
 * read from the files until the next sync succeeds.
 */

import type { Store } from "../../storage/database.ts"
import type { HuntRunRecord } from "./types.ts"

export interface HuntRunPage {
  readonly runs: readonly HuntRunRecord[]
  readonly number: number
  readonly size: number
  readonly total: number
  readonly pages: number
}

/** The run as the list shows it: without its trace lines. */
function listed(run: HuntRunRecord): HuntRunRecord {
  const { lines: _lines, ...rest } = run
  return rest
}

export class PostgresHuntRunIndex {
  readonly #store: () => Promise<Store>
  #queue: Promise<void> = Promise.resolve()
  #ready = false
  #syncing: Promise<void> | undefined

  /** `store` is asked for on each call, so a database that comes up later is used. */
  constructor(store: () => Promise<Store>) {
    this.#store = store
  }

  get ready(): boolean {
    return this.#ready
  }

  #enqueue(work: () => Promise<void>): Promise<void> {
    const next = this.#queue.then(work).catch(() => {
      this.#ready = false
    })
    this.#queue = next
    return next
  }

  /** Follows one change of the run store: the new record, or undefined when the run was removed. */
  follow(runId: string, run: HuntRunRecord | undefined): void {
    void this.#enqueue(async () => {
      const store = await this.#store()
      if (run === undefined) await store.query("DELETE FROM hunt_runs WHERE run_id = $1", [runId])
      else await upsert(store, run)
    })
  }

  /** Makes the table match the files: changed runs written, removed runs deleted. Ready once it succeeds. */
  sync(runs: readonly HuntRunRecord[]): Promise<void> {
    // Asked again while one runs (each list request of an unready index asks), the running one answers.
    if (this.#syncing !== undefined) return this.#syncing
    const syncing = this.#enqueue(async () => {
      const store = await this.#store()
      const indexed = new Map((await store.query("SELECT run_id, revision FROM hunt_runs")).map((row) => [String(row["run_id"]), Number(row["revision"])]))
      for (const run of runs) {
        if (indexed.get(run.runId) !== run.revision) await upsert(store, run)
        indexed.delete(run.runId)
      }
      const gone = [...indexed.keys()]
      if (gone.length > 0) await store.query(`DELETE FROM hunt_runs WHERE run_id IN (${gone.map((_, index) => `$${index + 1}`).join(", ")})`, gone)
      this.#ready = true
    })
    this.#syncing = syncing.finally(() => {
      this.#syncing = undefined
    })
    return this.#syncing
  }

  /** Resolves once every queued write has been tried. */
  settled(): Promise<void> {
    return this.#queue
  }

  /** One page, newest first, after every queued write; undefined while the index is not ready. */
  async page(requested: number, size: number): Promise<HuntRunPage | undefined> {
    await this.#queue
    if (!this.#ready) return undefined
    try {
      const store = await this.#store()
      const [counted] = await store.query("SELECT count(*) AS total FROM hunt_runs")
      const total = Number(counted?.["total"] ?? 0)
      const pages = Math.max(1, Math.ceil(total / size))
      const number = Math.min(pages, Math.max(1, requested))
      const rows = await store.query("SELECT record FROM hunt_runs ORDER BY started_at DESC, run_id LIMIT $1 OFFSET $2", [size, (number - 1) * size])
      return { runs: rows.map((row) => JSON.parse(String(row["record"])) as HuntRunRecord), number, size, total, pages }
    } catch {
      this.#ready = false
      return undefined
    }
  }
}

async function upsert(store: Store, run: HuntRunRecord): Promise<void> {
  await store.query(
    `INSERT INTO hunt_runs (run_id, revision, started_at, record) VALUES ($1, $2, $3, $4)
     ON CONFLICT (run_id) DO UPDATE SET revision = EXCLUDED.revision, started_at = EXCLUDED.started_at, record = EXCLUDED.record`,
    [run.runId, run.revision, run.startedAt, JSON.stringify(listed(run))],
  )
}
