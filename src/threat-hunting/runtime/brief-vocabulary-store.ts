/**
 * How briefs are read, kept in PostgreSQL (migration 8, `brief_vocabulary`).
 *
 * - `brief_vocabulary`: phrases that mean one member of a closed list. A model
 *   proposes them; only an analyst's approval applies them; a rejected phrase
 *   stays rejected, so the model cannot propose it again.
 * - `brief_readings`: what each hunt was told its brief means, so the same
 *   brief is not sent to the model twice, and an analyst's edit is reused.
 * - `unsupported_needs`: what briefs needed that no concept covers.
 *
 * The run file keeps its own reading; a database that cannot answer leaves the
 * brief read by the table alone, never no hunt.
 */

import type { Store } from "../../storage/database.ts"
import type { BriefMemory } from "../planning/brief-reader.ts"
import { onList, type BriefReading, type ProposedPhrase, type VocabularyEntry, type VocabularyKind } from "../planning/brief-reading.ts"

export interface VocabularyRecord extends VocabularyEntry {
  readonly id: string
  readonly state: "proposed" | "approved" | "rejected"
  readonly proposedBy: string
  readonly exampleRun?: string
  readonly exampleQuote: string
  readonly hits: number
  readonly decidedBy?: string
  readonly decidedAt?: string
  readonly note?: string
  readonly createdAt: string
  readonly lastSeenAt: string
}

export interface UnsupportedNeed {
  readonly need: string
  readonly count: number
  readonly lastQuote: string
  readonly lastRun: string
  readonly lastAt: string
}

export class VocabularyDecisionError extends Error {
  readonly status: 404
  constructor(message: string) {
    super(message)
    this.status = 404
  }
}

function text(value: unknown): string | undefined {
  return value === null || value === undefined ? undefined : String(value)
}

/** A kept reading read back; undefined when the row is not one. */
function readingOf(raw: string): BriefReading | undefined {
  try {
    const value = JSON.parse(raw) as Partial<BriefReading> | null
    if (value === null || !Array.isArray(value.concepts) || !Array.isArray(value.dimensions) || !Array.isArray(value.uncertainty) || !Array.isArray(value.unsupported)) {
      return undefined
    }
    return value as BriefReading
  } catch {
    return undefined
  }
}

export class PostgresBriefVocabulary implements BriefMemory {
  readonly #store: () => Promise<Store>
  readonly #now: () => Date

  /** `store` is asked for on each call, so a database that comes up later is used. */
  constructor(store: () => Promise<Store>, options: { readonly now?: () => Date } = {}) {
    this.#store = store
    this.#now = options.now ?? (() => new Date())
  }

  #record(row: Record<string, unknown>): VocabularyRecord {
    return {
      id: String(row["id"]),
      phrase: String(row["phrase"]),
      kind: String(row["kind"]) as VocabularyKind,
      value: String(row["value"]),
      state: row["state"] === "approved" ? "approved" : row["state"] === "rejected" ? "rejected" : "proposed",
      proposedBy: String(row["proposed_by"]),
      ...(text(row["example_run"]) === undefined ? {} : { exampleRun: text(row["example_run"])! }),
      exampleQuote: String(row["example_quote"]),
      hits: Number(row["hits"] ?? 0),
      ...(text(row["decided_by"]) === undefined ? {} : { decidedBy: text(row["decided_by"])! }),
      ...(text(row["decided_at"]) === undefined ? {} : { decidedAt: text(row["decided_at"])! }),
      ...(text(row["note"]) === undefined ? {} : { note: text(row["note"])! }),
      createdAt: String(row["created_at"]),
      lastSeenAt: String(row["last_seen_at"]),
    }
  }

  /** Every phrase: proposed first, then approved, then rejected; the most recently seen first within each. */
  async list(): Promise<VocabularyRecord[]> {
    const rows = await (await this.#store()).query(
      `SELECT * FROM brief_vocabulary
        ORDER BY CASE state WHEN 'proposed' THEN 0 WHEN 'approved' THEN 1 ELSE 2 END, last_seen_at DESC, id`,
    )
    return rows.map((row) => this.#record(row))
  }

  async approved(): Promise<readonly VocabularyEntry[]> {
    const rows = await (await this.#store()).query("SELECT phrase, kind, value FROM brief_vocabulary WHERE state = 'approved' ORDER BY id")
    return rows
      .map((row) => ({ phrase: String(row["phrase"]), kind: String(row["kind"]) as VocabularyKind, value: String(row["value"]) }))
      .filter((entry) => onList(entry.kind, entry.value))
  }

  /** New phrases as proposed; a phrase already known keeps its state, and is marked seen. */
  async propose(phrases: readonly ProposedPhrase[], proposedBy: string, runId: string): Promise<void> {
    if (phrases.length === 0) return
    const store = await this.#store()
    const at = this.#now().toISOString()
    for (const phrase of phrases) {
      await store.query(
        `INSERT INTO brief_vocabulary (phrase, kind, value, state, proposed_by, example_run, example_quote, created_at, last_seen_at)
         VALUES ($1, $2, $3, 'proposed', $4, $5, $6, $7, $7)
         ON CONFLICT (phrase, kind, value) DO UPDATE SET last_seen_at = EXCLUDED.last_seen_at`,
        [phrase.phrase, phrase.kind, phrase.value, proposedBy, runId, phrase.quote, at],
      )
    }
  }

  /** Approved phrases that read a brief: counted, and marked seen. */
  async used(entries: readonly VocabularyEntry[]): Promise<void> {
    const store = await this.#store()
    const at = this.#now().toISOString()
    for (const entry of entries) {
      await store.query(
        "UPDATE brief_vocabulary SET hits = hits + 1, last_seen_at = $4 WHERE phrase = $1 AND kind = $2 AND value = $3 AND state = 'approved'",
        [entry.phrase, entry.kind, entry.value, at],
      )
    }
  }

  /** An analyst's answer: approve applies the phrase to every later brief, reject keeps it out for good. */
  async decide(id: string, input: { readonly decision: "approved" | "rejected"; readonly by: string; readonly note?: string }): Promise<VocabularyRecord> {
    if (!/^\d+$/.test(id)) throw new VocabularyDecisionError("no such phrase")
    const [row] = await (await this.#store()).query(
      "UPDATE brief_vocabulary SET state = $2, decided_by = $3, decided_at = $4, note = $5 WHERE id = $1 RETURNING *",
      [Number(id), input.decision, input.by, this.#now().toISOString(), input.note ?? null],
    )
    if (row === undefined) throw new VocabularyDecisionError("no such phrase")
    return this.#record(row)
  }

  /** The reading last kept for this brief, whoever made it. */
  async cached(digest: string): Promise<BriefReading | undefined> {
    const [row] = await (await this.#store()).query(
      "SELECT reading FROM brief_readings WHERE brief_digest = $1 ORDER BY created_at DESC LIMIT 1",
      [digest],
    )
    return row === undefined ? undefined : readingOf(String(row["reading"]))
  }

  async recordReading(runId: string, digest: string, reading: BriefReading): Promise<void> {
    await (await this.#store()).query(
      `INSERT INTO brief_readings (run_id, brief_digest, reading, model, created_at) VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (run_id) DO UPDATE SET reading = EXCLUDED.reading, model = EXCLUDED.model`,
      [runId, digest, JSON.stringify(reading), reading.model ?? null, this.#now().toISOString()],
    )
  }

  /** An analyst's edit at plan approval replaces the run's reading, and is what the same brief gets next time. */
  async recordEdit(runId: string, digest: string, reading: BriefReading, by: string): Promise<void> {
    await (await this.#store()).query(
      `INSERT INTO brief_readings (run_id, brief_digest, reading, model, edited_by, created_at) VALUES ($1, $2, $3, $4, $5, $6)
       ON CONFLICT (run_id) DO UPDATE SET reading = EXCLUDED.reading, edited_by = EXCLUDED.edited_by, created_at = EXCLUDED.created_at`,
      [runId, digest, JSON.stringify(reading), reading.model ?? null, by, this.#now().toISOString()],
    )
  }

  async recordNeeds(runId: string, needs: BriefReading["unsupported"]): Promise<void> {
    const store = await this.#store()
    const at = this.#now().toISOString()
    for (const need of needs) {
      await store.query("INSERT INTO unsupported_needs (need, quote, run_id, created_at) VALUES ($1, $2, $3, $4)", [need.need, need.quote, runId, at])
    }
  }

  /** What briefs needed that no concept covers, most asked first. */
  async needs(): Promise<UnsupportedNeed[]> {
    const rows = await (await this.#store()).query(
      `SELECT need, count(*) AS count,
              (array_agg(quote ORDER BY created_at DESC))[1] AS last_quote,
              (array_agg(run_id ORDER BY created_at DESC))[1] AS last_run,
              max(created_at) AS last_at
         FROM unsupported_needs GROUP BY need ORDER BY count(*) DESC, max(created_at) DESC`,
    )
    return rows.map((row) => ({
      need: String(row["need"]),
      count: Number(row["count"]),
      lastQuote: String(row["last_quote"]),
      lastRun: String(row["last_run"]),
      lastAt: String(row["last_at"]),
    }))
  }
}
