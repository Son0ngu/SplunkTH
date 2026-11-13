/**
 * Lab kits in PostgreSQL (migration 11, `poc_labs`, `poc_lab_files`).
 *
 * A kit is a numbered generation per set and CVE: begun as `generating`, then
 * finished with what `planning/poc-lab.ts` decided, or `failed`. Its files are
 * written once with the outcome and have no update path; an approval names
 * their digest, so what was approved is what is downloaded. Approving is a
 * second person's act unless the deployment allows self-approval, which is
 * then recorded on the row. An approval can be withdrawn: the kit is rejected
 * and its files are no longer downloaded.
 */

import type { Sql, Store } from "../../storage/database.ts"
import { artifactDigest, sha256, type LabFile, type LabMode, type LabState, type LabTarget } from "../planning/poc-lab.ts"
import { ObservableSetError } from "./observable-store.ts"

export interface LabManifestEntry {
  readonly path: string
  readonly sha256: string
}

export interface PocLab {
  readonly id: string
  readonly setId: string
  readonly cveId: string
  readonly generation: number
  readonly state: LabState
  readonly mode?: LabMode
  readonly target?: LabTarget
  readonly title: string
  readonly reason: string
  readonly model: string
  readonly artifactDigest?: string
  readonly createdBy: string
  readonly createdAt: string
  readonly decidedBy?: string
  readonly decidedAt?: string
  readonly selfApproved: boolean
  readonly note?: string
  readonly manifest: readonly LabManifestEntry[]
  /** Only on a lab read by id. */
  readonly research?: Readonly<Record<string, unknown>>
  readonly assessment?: Readonly<Record<string, unknown>>
  readonly safety?: Readonly<Record<string, unknown>>
}

export interface LabFinish {
  readonly state: "proposed" | "blocked" | "inconclusive"
  readonly mode: LabMode
  readonly title: string
  readonly reason: string
  readonly research: unknown
  readonly assessment: unknown
  readonly safety: unknown
  readonly pocSource: string
  readonly files: readonly LabFile[]
}

/** What a restart leaves of a generation that was running. */
export const INTERRUPTED_REASON = "server restarted; create a new generation"
const MAX_POC_SOURCE_CHARS = 60_000

function text(value: unknown): string | undefined {
  return value === null || value === undefined ? undefined : String(value)
}

function idOf(id: string, what: string): number {
  if (!/^\d{1,15}$/.test(id)) throw new ObservableSetError(`no such ${what}`, 404)
  return Number(id)
}

function parsed(value: unknown): Record<string, unknown> {
  try {
    const result = JSON.parse(String(value ?? "{}")) as unknown
    return result !== null && typeof result === "object" && !Array.isArray(result) ? (result as Record<string, unknown>) : {}
  } catch {
    return {}
  }
}

function labOf(row: Record<string, unknown>, manifest: readonly LabManifestEntry[], full: boolean): PocLab {
  const optional = (key: string, column: string) => (text(row[column]) === undefined ? {} : { [key]: text(row[column])! })
  const target = parsed(row["target"])
  return {
    id: String(row["id"]),
    setId: String(row["set_id"]),
    cveId: String(row["cve_id"]),
    generation: Number(row["generation"]),
    state: String(row["state"]) as LabState,
    ...optional("mode", "mode"),
    ...(Object.keys(target).length === 0 ? {} : { target: target as unknown as LabTarget }),
    title: String(row["title"]),
    reason: String(row["reason"]),
    model: String(row["model"]),
    ...optional("artifactDigest", "artifact_digest"),
    createdBy: String(row["created_by"]),
    createdAt: String(row["created_at"]),
    ...optional("decidedBy", "decided_by"),
    ...optional("decidedAt", "decided_at"),
    selfApproved: Number(row["self_approved"]) === 1,
    ...optional("note", "note"),
    manifest,
    ...(full ? { research: parsed(row["research"]), assessment: parsed(row["assessment"]), safety: parsed(row["safety"]) } : {}),
  } as PocLab
}

export class PostgresPocLabStore {
  readonly #store: () => Promise<Store>
  readonly #now: () => Date

  constructor(store: () => Promise<Store>, options: { readonly now?: () => Date } = {}) {
    this.#store = store
    this.#now = options.now ?? (() => new Date())
  }

  async #labs(sql: Sql, where: string, params: readonly (string | number)[], full: boolean): Promise<PocLab[]> {
    const rows = await sql.query(`SELECT * FROM poc_labs ${where} ORDER BY created_at DESC, id DESC`, [...params])
    if (rows.length === 0) return []
    const files = await sql.query(
      `SELECT lab_id, path, sha256 FROM poc_lab_files WHERE lab_id IN (${rows.map((_, index) => `$${index + 1}`).join(", ")}) ORDER BY lab_id, path`,
      rows.map((row) => Number(row["id"])),
    )
    return rows.map((row) =>
      labOf(row, files.filter((file) => String(file["lab_id"]) === String(row["id"])).map((file) => ({ path: String(file["path"]), sha256: String(file["sha256"]) })), full),
    )
  }

  /** Every kit of a set, newest first, without research, assessment or files. */
  async list(setId: string): Promise<PocLab[]> {
    return await this.#labs(await this.#store(), "WHERE set_id = $1", [idOf(setId, "observable set")], false)
  }

  async get(setId: string, labId: string): Promise<PocLab> {
    const [lab] = await this.#labs(await this.#store(), "WHERE set_id = $1 AND id = $2", [idOf(setId, "observable set"), idOf(labId, "lab")], true)
    if (lab === undefined) throw new ObservableSetError("no such lab", 404)
    return lab
  }

  /** The files with their content, for reading before a decision, and the model's answer as received. */
  async source(setId: string, labId: string): Promise<{ readonly files: readonly (LabFile & { readonly sha256: string })[]; readonly pocSource: string }> {
    const lab = await this.get(setId, labId)
    const store = await this.#store()
    const files = await store.query("SELECT path, sha256, content FROM poc_lab_files WHERE lab_id = $1 ORDER BY path", [Number(lab.id)])
    const [row] = await store.query("SELECT poc_source FROM poc_labs WHERE id = $1", [Number(lab.id)])
    return { files: files.map((file) => ({ path: String(file["path"]), sha256: String(file["sha256"]), content: String(file["content"]) })), pocSource: String(row?.["poc_source"] ?? "") }
  }

  /** One file of an approved kit, by its exact path. */
  async file(setId: string, labId: string, path: string): Promise<LabFile> {
    const lab = await this.get(setId, labId)
    if (lab.state !== "approved") throw new ObservableSetError("only an approved kit is downloaded", 409)
    const [row] = await (await this.#store()).query("SELECT path, content FROM poc_lab_files WHERE lab_id = $1 AND path = $2", [Number(lab.id), path])
    if (row === undefined) throw new ObservableSetError("no such file in this kit", 404)
    return { path: String(row["path"]), content: String(row["content"]) }
  }

  /** A new generation for a set and CVE, `generating`; refused while one is generating or for a set not approved. */
  async begin(setId: string, input: { readonly cveId: string; readonly target?: LabTarget; readonly model: string; readonly by: string }): Promise<PocLab> {
    const store = await this.#store()
    const set = idOf(setId, "observable set")
    const id = await store.transaction(async (tx) => {
      // Two requests for the same set and CVE take turns, so each sees the other's generation.
      await tx.query("SELECT pg_advisory_xact_lock(hashtext($1))", [`poc-lab:${set}:${input.cveId}`])
      const [row] = await tx.query("SELECT state FROM observable_sets WHERE id = $1", [set])
      if (row === undefined) throw new ObservableSetError("no such observable set", 404)
      if (row["state"] !== "approved") throw new ObservableSetError("a lab kit is made only for an approved set", 409)
      const [running] = await tx.query("SELECT id FROM poc_labs WHERE set_id = $1 AND cve_id = $2 AND state = 'generating'", [set, input.cveId])
      if (running !== undefined) throw new ObservableSetError(`lab ${String(running["id"])} for ${input.cveId} is still generating`, 409)
      const [created] = await tx.query(
        `INSERT INTO poc_labs (set_id, cve_id, generation, state, target, model, created_by, created_at)
         SELECT $1, $2::text, COALESCE(MAX(generation), 0) + 1, 'generating', $3, $4, $5, $6 FROM poc_labs WHERE set_id = $1 AND cve_id = $2::text
         RETURNING id`,
        [set, input.cveId, JSON.stringify(input.target ?? {}), input.model, input.by, this.#now().toISOString()],
      )
      if (created === undefined) throw new Error("the database did not return the lab it wrote")
      return String(created["id"])
    })
    return await this.get(setId, id)
  }

  /** What code decided, with the files; only a generation still `generating` is finished. */
  async finish(setId: string, labId: string, outcome: LabFinish): Promise<PocLab> {
    const store = await this.#store()
    const files = outcome.files.map((file) => ({ ...file, sha256: sha256(file.content) }))
    await store.transaction(async (tx) => {
      const [row] = await tx.query(
        `UPDATE poc_labs SET state = $3, mode = $4, title = $5, reason = $6, research = $7, assessment = $8, safety = $9, poc_source = $10, artifact_digest = $11
         WHERE set_id = $1 AND id = $2 AND state = 'generating' RETURNING id`,
        [
          idOf(setId, "observable set"), idOf(labId, "lab"), outcome.state, outcome.mode, outcome.title.slice(0, 160), outcome.reason.slice(0, 2_000),
          JSON.stringify(outcome.research), JSON.stringify(outcome.assessment), JSON.stringify(outcome.safety), outcome.pocSource.slice(0, MAX_POC_SOURCE_CHARS),
          files.length === 0 ? null : artifactDigest(files),
        ],
      )
      if (row === undefined) throw new ObservableSetError("the lab is no longer generating", 409)
      for (const file of files) {
        await tx.query("INSERT INTO poc_lab_files (lab_id, path, sha256, content) VALUES ($1, $2, $3, $4)", [Number(row["id"]), file.path, file.sha256, file.content])
      }
    })
    return await this.get(setId, labId)
  }

  /** The model did not answer, or answered badly: not a judgement on the evidence. */
  async fail(setId: string, labId: string, reason: string, research?: unknown): Promise<void> {
    await (await this.#store()).query(
      "UPDATE poc_labs SET state = 'failed', reason = $3, research = COALESCE($4, research) WHERE set_id = $1 AND id = $2 AND state = 'generating'",
      [idOf(setId, "observable set"), idOf(labId, "lab"), reason.slice(0, 2_000), research === undefined ? null : JSON.stringify(research)],
    )
  }

  /** At start: a generation the last process left running will never finish. */
  async failInterrupted(): Promise<number> {
    const rows = await (await this.#store()).query("UPDATE poc_labs SET state = 'failed', reason = $1 WHERE state = 'generating' RETURNING id", [INTERRUPTED_REASON])
    return rows.length
  }

  /** Approve exactly the files read: the digest must match, and the approver must differ from the requester unless allowed. */
  async approve(setId: string, labId: string, input: { readonly by: string; readonly expectedDigest: string; readonly note?: string; readonly allowSelfApproval: boolean }): Promise<PocLab> {
    const lab = await this.get(setId, labId)
    if (lab.state !== "proposed") throw new ObservableSetError(`the lab is ${lab.state}, not proposed`, 409)
    const self = lab.createdBy === input.by
    if (self && !input.allowSelfApproval) throw new ObservableSetError("a lab kit is approved by someone other than the person who asked for it (SPLUNKTH_LAB_SELF_APPROVE)", 409)
    const [row] = await (await this.#store()).query(
      `UPDATE poc_labs SET state = 'approved', decided_by = $4, decided_at = $5, note = $6, self_approved = $7
       WHERE set_id = $1 AND id = $2 AND state = 'proposed' AND artifact_digest = $3 RETURNING id`,
      [idOf(setId, "observable set"), idOf(labId, "lab"), input.expectedDigest, input.by, this.#now().toISOString(), input.note ?? null, self ? 1 : 0],
    )
    if (row === undefined) throw new ObservableSetError("the kit changed or was decided since it was read: read it again", 409)
    return await this.get(setId, labId)
  }

  /** Rejects a kit, or withdraws an approval: the note then keeps who had approved it. */
  async reject(setId: string, labId: string, input: { readonly by: string; readonly note?: string }): Promise<PocLab> {
    const [row] = await (await this.#store()).query(
      `UPDATE poc_labs SET state = 'rejected', decided_by = $3, decided_at = $4,
         note = CASE WHEN state = 'approved' THEN 'approved by ' || decided_by || ' at ' || decided_at || ', then withdrawn' || COALESCE(': ' || $5::text, '') ELSE $5::text END
       WHERE set_id = $1 AND id = $2 AND state IN ('proposed', 'blocked', 'inconclusive', 'approved') RETURNING id`,
      [idOf(setId, "observable set"), idOf(labId, "lab"), input.by, this.#now().toISOString(), input.note ?? null],
    )
    if (row === undefined) {
      const lab = await this.get(setId, labId)
      throw new ObservableSetError(`the lab is ${lab.state}: nothing to reject`, 409)
    }
    return await this.get(setId, labId)
  }
}
