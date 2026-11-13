/**
 * Lab runs in PostgreSQL (migration 10, `lab_runs`): every replay of an
 * approved observable set that a person ran in a lab.
 *
 * A run is created first, because the person needs its correlation id before
 * they send anything. They then report when it ran and what the target
 * showed; code reads the reproduction's state from that. A lab check
 * (`lab-checker.ts`) records what its searches saw. Nothing here runs anything.
 */

import { randomUUID } from "node:crypto"

import type { Sql, Store } from "../../storage/database.ts"
import { labMarker, validationOf, type DetectionState, type TelemetryState, type ValidationState } from "../analysis/lab-coverage.ts"
import { ObservableSetError } from "./observable-store.ts"

export const MAX_PROOF_CHARS = 4_000

export interface LabEvidence {
  readonly source: "target-proof" | "lab-check"
  /** The observable a lab-check search was about; absent for the run's own telemetry and for a proof. */
  readonly position?: number
  readonly result: string
  readonly detail: Readonly<Record<string, unknown>>
}

export interface LabRun {
  readonly id: string
  readonly setId: string
  readonly labId?: string
  readonly correlationId: string
  /** What the person puts into what they send, and what the target should show. */
  readonly marker: string
  readonly startedAt?: string
  readonly endedAt?: string
  readonly note?: string
  readonly createdBy: string
  readonly createdAt: string
  readonly validation: ValidationState
  readonly telemetry: TelemetryState
  readonly detection: DetectionState
  readonly checkedBy?: string
  readonly checkedAt?: string
  /** A person's reading of a hunt of this run. */
  readonly analystResult?: { readonly result: "caught" | "missed"; readonly huntRunId?: string; readonly by: string; readonly at: string }
  readonly evidence: readonly LabEvidence[]
}

export interface LabRunReport {
  readonly by: string
  readonly startedAt?: string
  readonly endedAt?: string
  readonly outcome?: "failed"
  readonly proofText?: string
  readonly result?: "caught" | "missed"
  readonly huntRunId?: string
  readonly note?: string
}

function text(value: unknown): string | undefined {
  return value === null || value === undefined ? undefined : String(value)
}

function idOf(id: string, what: string): number {
  if (!/^\d{1,15}$/.test(id)) throw new ObservableSetError(`no such ${what}`, 404)
  return Number(id)
}

function evidenceOf(row: Record<string, unknown>): LabEvidence {
  return {
    source: row["source"] === "target-proof" ? "target-proof" : "lab-check",
    ...(row["position"] === null || row["position"] === undefined ? {} : { position: Number(row["position"]) }),
    result: String(row["result"]),
    detail: JSON.parse(String(row["detail"])) as Record<string, unknown>,
  }
}

function runOf(row: Record<string, unknown>, evidence: readonly LabEvidence[]): LabRun {
  const result = text(row["analyst_result"])
  const optional = (key: string, column: string) => (text(row[column]) === undefined ? {} : { [key]: text(row[column])! })
  return {
    id: String(row["id"]),
    setId: String(row["set_id"]),
    ...optional("labId", "lab_id"),
    correlationId: String(row["correlation_id"]),
    marker: labMarker(String(row["correlation_id"])),
    ...optional("startedAt", "started_at"),
    ...optional("endedAt", "ended_at"),
    ...optional("note", "note"),
    createdBy: String(row["created_by"]),
    createdAt: String(row["created_at"]),
    validation: String(row["validation_status"]) as ValidationState,
    telemetry: String(row["telemetry_status"]) as TelemetryState,
    detection: String(row["detection_status"]) as DetectionState,
    ...optional("checkedBy", "checked_by"),
    ...optional("checkedAt", "checked_at"),
    ...(result === "caught" || result === "missed"
      ? { analystResult: { result, ...optional("huntRunId", "hunt_run_id"), by: String(row["result_by"]), at: String(row["result_at"]) } }
      : {}),
    evidence,
  } as LabRun
}

export class PostgresLabRunStore {
  readonly #store: () => Promise<Store>
  readonly #now: () => Date
  readonly #newId: () => string

  constructor(store: () => Promise<Store>, options: { readonly now?: () => Date; readonly newId?: () => string } = {}) {
    this.#store = store
    this.#now = options.now ?? (() => new Date())
    this.#newId = options.newId ?? randomUUID
  }

  async #runs(sql: Sql, where: string, params: readonly (string | number)[]): Promise<LabRun[]> {
    const rows = await sql.query(`SELECT * FROM lab_runs ${where} ORDER BY created_at DESC, id DESC`, [...params])
    if (rows.length === 0) return []
    const evidence = await sql.query(
      `SELECT * FROM lab_evidence WHERE run_id IN (${rows.map((_, index) => `$${index + 1}`).join(", ")}) ORDER BY id`,
      rows.map((row) => Number(row["id"])),
    )
    return rows.map((row) => runOf(row, evidence.filter((entry) => String(entry["run_id"]) === String(row["id"])).map(evidenceOf)))
  }

  /** Every run of every set, newest first. */
  async all(): Promise<LabRun[]> {
    return await this.#runs(await this.#store(), "", [])
  }

  async list(setId: string): Promise<LabRun[]> {
    return await this.#runs(await this.#store(), "WHERE set_id = $1", [idOf(setId, "observable set")])
  }

  async get(setId: string, runId: string): Promise<LabRun> {
    const [run] = await this.#runs(await this.#store(), "WHERE set_id = $1 AND id = $2", [idOf(setId, "observable set"), idOf(runId, "lab run")])
    if (run === undefined) throw new ObservableSetError("no such lab run", 404)
    return run
  }

  /** A run a person is about to make: it exists so that they have its correlation id to send. */
  async create(setId: string, input: { readonly by: string; readonly labId?: string; readonly note?: string }): Promise<LabRun> {
    const store = await this.#store()
    const [set] = await store.query("SELECT state FROM observable_sets WHERE id = $1", [idOf(setId, "observable set")])
    if (set === undefined) throw new ObservableSetError("no such observable set", 404)
    if (set["state"] !== "approved") throw new ObservableSetError("only an approved set is replayed in a lab", 409)
    const [row] = await store.query(
      "INSERT INTO lab_runs (set_id, lab_id, correlation_id, note, created_by, created_at) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
      [idOf(setId, "observable set"), input.labId === undefined ? null : idOf(input.labId, "lab"), this.#newId(), input.note ?? null, input.by, this.#now().toISOString()],
    )
    if (row === undefined) throw new Error("the database did not return the run it wrote")
    return await this.get(setId, String(row["id"]))
  }

  /** What a person reports of a run: when it ran, what the target showed, and their reading of a hunt of it. */
  async report(setId: string, runId: string, input: LabRunReport): Promise<LabRun> {
    const store = await this.#store()
    await store.transaction(async (tx) => {
      // Locked: the state read here decides what is written.
      const [row] = await tx.query("SELECT * FROM lab_runs WHERE set_id = $1 AND id = $2 FOR UPDATE", [idOf(setId, "observable set"), idOf(runId, "lab run")])
      if (row === undefined) throw new ObservableSetError("no such lab run", 404)
      const startedAt = input.startedAt ?? text(row["started_at"])
      const endedAt = input.endedAt ?? text(row["ended_at"])
      if (startedAt !== undefined && endedAt !== undefined && endedAt < startedAt) throw new ObservableSetError("a run ends after it starts", 409)
      const marker = labMarker(String(row["correlation_id"]))
      const validation = validationOf({
        marker,
        ...(input.outcome === undefined ? {} : { outcome: input.outcome }),
        ...(input.proofText === undefined ? {} : { proofText: input.proofText }),
        started: startedAt !== undefined,
        current: String(row["validation_status"]) as ValidationState,
      })
      const at = this.#now().toISOString()
      await tx.query(
        `UPDATE lab_runs SET started_at = $2, ended_at = $3, note = COALESCE($4, note), validation_status = COALESCE($5, validation_status),
           analyst_result = COALESCE($6, analyst_result), hunt_run_id = CASE WHEN $6::text IS NULL THEN hunt_run_id ELSE $7 END,
           result_by = CASE WHEN $6::text IS NULL THEN result_by ELSE $8 END, result_at = CASE WHEN $6::text IS NULL THEN result_at ELSE $9 END
         WHERE id = $1`,
        [Number(row["id"]), startedAt ?? null, endedAt ?? null, input.note ?? null, validation ?? null, input.result ?? null, input.huntRunId ?? null, input.by, at],
      )
      if (input.proofText !== undefined) {
        await tx.query("DELETE FROM lab_evidence WHERE run_id = $1 AND source = 'target-proof'", [Number(row["id"])])
        await tx.query("INSERT INTO lab_evidence (run_id, source, result, detail) VALUES ($1, 'target-proof', $2, $3)", [
          Number(row["id"]),
          input.proofText.includes(marker) ? "marker-seen" : "marker-not-seen",
          JSON.stringify({ text: input.proofText.slice(0, MAX_PROOF_CHARS), by: input.by, at }),
        ])
      }
    })
    return await this.get(setId, runId)
  }

  /** What a lab check's searches saw: replaces the check before it. */
  async recordCheck(
    setId: string,
    runId: string,
    input: { readonly by: string; readonly telemetry: TelemetryState; readonly detection: DetectionState; readonly evidence: readonly LabEvidence[] },
  ): Promise<LabRun> {
    const store = await this.#store()
    const run = await this.get(setId, runId)
    await store.transaction(async (tx) => {
      await tx.query("UPDATE lab_runs SET telemetry_status = $2, detection_status = $3, checked_by = $4, checked_at = $5 WHERE id = $1", [
        Number(run.id), input.telemetry, input.detection, input.by, this.#now().toISOString(),
      ])
      await tx.query("DELETE FROM lab_evidence WHERE run_id = $1 AND source = 'lab-check'", [Number(run.id)])
      for (const entry of input.evidence) {
        await tx.query("INSERT INTO lab_evidence (run_id, source, position, result, detail) VALUES ($1, 'lab-check', $2, $3, $4)", [
          Number(run.id), entry.position ?? null, entry.result, JSON.stringify(entry.detail),
        ])
      }
    })
    return await this.get(setId, runId)
  }
}
