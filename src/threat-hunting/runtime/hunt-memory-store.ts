/**
 * What later hunts recall, kept in PostgreSQL (migration 6, `hunt_memory`).
 *
 * - `analyst_verdicts`: each answer an analyst gave to a finding. A later hunt
 *   that meets the same entity shows it as a label.
 * - `telemetry_catalogue`: each sourcetype's field profile, reused for a day
 *   instead of profiling the estate again.
 * - The other hunts that met an entity come from the cross-hunt graph index
 *   (`graph_links`, `graph_runs`), which already holds them.
 *
 * Every read here is a convenience: a database that cannot answer leaves a hunt
 * without recall, never without a hunt.
 */

import type { Store } from "../../storage/database.ts"
import { MAX_LESSONS, type HuntLesson } from "../analysis/hunt-lessons.ts"
import type { EntityHistory, EntityRecall } from "../autonomy/entity-history.ts"
import type { FieldCatalogue } from "../splunk/cached-provider.ts"
import type { FieldProfile } from "../types/telemetry.ts"

/** How long a stored field profile is trusted before the estate is profiled again. */
export const CATALOGUE_MAX_AGE_MS = 24 * 60 * 60 * 1000
/** How many of an entity's other hunts are read back, newest first. */
const RECALLED_HUNTS = 3

export interface AnalystVerdictInput {
  readonly runId: string
  readonly field: string
  readonly value: string
  readonly decision: "confirmed" | "rejected"
  readonly conclusion: string
  readonly huntTitle: string
  readonly decidedBy: string
  readonly decidedAt: string
  readonly note?: string
}

/** The graph index's id for an entity node. */
function entityNode(entityId: string): string {
  const separator = entityId.indexOf(":")
  return `ent:${entityId.slice(0, separator)}=${entityId.slice(separator + 1)}`
}

export class PostgresHuntMemory implements FieldCatalogue {
  readonly #store: () => Promise<Store>
  readonly #now: () => Date

  /** `store` is asked for on each call, so a database that comes up later is used. */
  constructor(store: () => Promise<Store>, options: { readonly now?: () => Date } = {}) {
    this.#store = store
    this.#now = options.now ?? (() => new Date())
  }

  /** Keeps an analyst's answer. Written again with the same run and entity, it is replaced. */
  async recordVerdict(input: AnalystVerdictInput): Promise<void> {
    await (await this.#store()).query(
      `INSERT INTO analyst_verdicts (run_id, entity_field, entity_value, decision, conclusion, hunt_title, decided_by, decided_at, note)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
       ON CONFLICT (run_id, entity_field, entity_value) DO UPDATE SET
         decision = EXCLUDED.decision, conclusion = EXCLUDED.conclusion, hunt_title = EXCLUDED.hunt_title,
         decided_by = EXCLUDED.decided_by, decided_at = EXCLUDED.decided_at, note = EXCLUDED.note`,
      [input.runId, input.field, input.value, input.decision, input.conclusion, input.huntTitle, input.decidedBy, input.decidedAt, input.note ?? null],
    )
  }

  /** Keeps what a hunt did to reach a finding an analyst confirmed. Written again for the same run and field, it is replaced. */
  async recordLesson(input: { readonly signature: string } & HuntLesson): Promise<void> {
    await (await this.#store()).query(
      `INSERT INTO hunt_lessons (signature, run_id, title, entity_field, steps, decided_by, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       ON CONFLICT (run_id, entity_field) DO UPDATE SET
         signature = EXCLUDED.signature, title = EXCLUDED.title, steps = EXCLUDED.steps, decided_by = EXCLUDED.decided_by, created_at = EXCLUDED.created_at`,
      [input.signature, input.runId, input.title.slice(0, 200), input.entityField, JSON.stringify(input.steps), input.decidedBy, input.at],
    )
  }

  /** The newest lessons of hunts whose brief was read the same way, never the asking hunt's own. */
  async lessons(signature: string, excludeRunId?: string): Promise<HuntLesson[]> {
    const rows = await (await this.#store()).query(
      "SELECT * FROM hunt_lessons WHERE signature = $1 AND run_id <> $2 ORDER BY created_at DESC, id DESC LIMIT $3",
      [signature, excludeRunId ?? "", MAX_LESSONS],
    )
    return rows.map((row) => {
      let steps: unknown
      try {
        steps = JSON.parse(String(row["steps"]))
      } catch {
        steps = []
      }
      return {
        runId: String(row["run_id"]),
        title: String(row["title"]),
        entityField: String(row["entity_field"]),
        steps: (Array.isArray(steps) ? steps : []).flatMap((step) =>
          step !== null && typeof step === "object" && typeof (step as { source?: unknown }).source === "string" && typeof (step as { question?: unknown }).question === "string"
            ? [{ source: (step as { source: string }).source, question: (step as { question: string }).question }]
            : [],
        ),
        decidedBy: String(row["decided_by"]),
        at: String(row["created_at"]),
      }
    })
  }

  /** The history a running hunt sees: everything but itself. */
  forRun(runId: string): EntityHistory {
    return { history: (entityIds) => this.history(entityIds, runId) }
  }

  async history(entityIds: readonly string[], excludeRunId?: string): Promise<ReadonlyMap<string, EntityRecall>> {
    const ids = [...new Set(entityIds.filter((id) => id.indexOf(":") > 0))]
    const recalled = new Map<string, { verdicts: EntityRecall["verdicts"][number][]; hunts: EntityRecall["hunts"][number][]; huntCount: number }>()
    if (ids.length === 0) return recalled
    const store = await this.#store()
    const entry = (id: string) => {
      let known = recalled.get(id)
      if (known === undefined) recalled.set(id, (known = { verdicts: [], hunts: [], huntCount: 0 }))
      return known
    }
    const exclude = excludeRunId ?? ""

    const pairs = ids.map((id) => [id.slice(0, id.indexOf(":")), id.slice(id.indexOf(":") + 1)] as const)
    const verdictRows = await store.query(
      `SELECT * FROM analyst_verdicts
        WHERE run_id <> $1 AND (${pairs.map((_, index) => `(entity_field = $${index * 2 + 2} AND entity_value = $${index * 2 + 3})`).join(" OR ")})
        ORDER BY decided_at DESC`,
      [exclude, ...pairs.flat()],
    )
    for (const row of verdictRows) {
      const note = row["note"]
      entry(`${String(row["entity_field"])}:${String(row["entity_value"])}`).verdicts.push({
        decision: row["decision"] === "confirmed" ? "confirmed" : "rejected",
        conclusion: String(row["conclusion"]),
        huntTitle: String(row["hunt_title"]),
        decidedBy: String(row["decided_by"]),
        decidedAt: String(row["decided_at"]),
        ...(note === null || note === undefined ? {} : { note: String(note) }),
      })
    }

    const nodes = new Map(ids.map((id) => [entityNode(id), id]))
    const huntRows = await store.query(
      `SELECT l.node_id, l.state, r.title, r.verdict, r.started_at
         FROM graph_links l JOIN graph_runs r ON r.run_id = l.run_id
        WHERE l.run_id <> $1 AND l.node_id IN (${[...nodes.keys()].map((_, index) => `$${index + 2}`).join(", ")})
        ORDER BY r.started_at DESC`,
      [exclude, ...nodes.keys()],
    )
    for (const row of huntRows) {
      const id = nodes.get(String(row["node_id"]))
      if (id === undefined) continue
      const known = entry(id)
      known.huntCount += 1
      if (known.hunts.length >= RECALLED_HUNTS) continue
      const verdict = row["verdict"]
      known.hunts.push({
        title: String(row["title"]),
        startedAt: String(row["started_at"]),
        state: String(row["state"]),
        ...(verdict === null || verdict === undefined ? {} : { verdict: String(verdict) }),
      })
    }
    return recalled
  }

  async read(index: string, sourcetype: string): Promise<readonly FieldProfile[] | undefined> {
    const [row] = await (await this.#store()).query("SELECT fields, profiled_at FROM telemetry_catalogue WHERE index_name = $1 AND sourcetype = $2", [index, sourcetype])
    if (row === undefined) return undefined
    if (this.#now().getTime() - Date.parse(String(row["profiled_at"])) > CATALOGUE_MAX_AGE_MS) return undefined
    const fields: unknown = JSON.parse(String(row["fields"]))
    return Array.isArray(fields) ? (fields as FieldProfile[]) : undefined
  }

  async write(index: string, sourcetype: string, fields: readonly FieldProfile[]): Promise<void> {
    await (await this.#store()).query(
      `INSERT INTO telemetry_catalogue (index_name, sourcetype, fields, profiled_at) VALUES ($1, $2, $3, $4)
       ON CONFLICT (index_name, sourcetype) DO UPDATE SET fields = EXCLUDED.fields, profiled_at = EXCLUDED.profiled_at`,
      [index, sourcetype, JSON.stringify(fields), this.#now().toISOString()],
    )
  }
}
