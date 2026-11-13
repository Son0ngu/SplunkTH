import { existsSync, readdirSync, rmSync, statSync } from "node:fs"
import type { HuntLedger } from "../autonomy/hunt-ledger.ts"
import { join } from "node:path"
import type { JsonValue } from "../../types/json.ts"
import { redactJson } from "./event-store.ts"

import type { HuntExecution } from "../types/program.ts"
import type { ThreatInput } from "../types/threat.ts"
import type { HuntApprovalMode, HuntRunRecord, HuntRunState } from "./types.ts"
import {
  assertArtifactId,
  childPath,
  isRecord,
  readJsonFile,
  writeJsonAtomic,
} from "./storage.ts"

export class StaleRunRevisionError extends Error {
  readonly expected: number
  readonly actual: number

  constructor(expected: number, actual: number) {
    super(`stale hunt run revision: expected ${expected}, current revision is ${actual}`)
    this.name = "StaleRunRevisionError"
    this.expected = expected
    this.actual = actual
  }
}

export interface CreateHuntRunInput {
  readonly runId: string
  readonly threat: ThreatInput
  readonly startedBy: string
  readonly planner: string
  readonly noExclusionsJustification?: string
  readonly approvalMode?: HuntApprovalMode
  readonly approvalModeSetBy?: string
  readonly seeds?: HuntRunRecord["seeds"]
  readonly startedAt: string
  readonly state?: HuntRunState
  readonly status?: string
}

export class HuntRunStore {
  readonly #runsDirectory: string
  /**
   * Parsed records by file, valid while the file's inode, mtime and size are
   * unchanged. Listing every run re-parsed megabytes of JSON on each request
   * and blocked the server; a finished run's file never changes again.
   */
  readonly #parsed = new Map<string, { readonly stamp: string; readonly record: HuntRunRecord }>()

  readonly #observers: ((runId: string, run: HuntRunRecord | undefined) => void)[] = []

  constructor(rootDirectory: string) {
    this.#runsDirectory = join(rootDirectory, "runs")
  }

  /** Told after each write (the new record) and each removal (undefined), for an index kept elsewhere. */
  observe(observer: (runId: string, run: HuntRunRecord | undefined) => void): void {
    this.#observers.push(observer)
  }

  #tell(runId: string, run: HuntRunRecord | undefined): void {
    for (const observer of this.#observers) {
      try {
        observer(runId, run)
      } catch {
        // An index that cannot follow never fails the write it follows.
      }
    }
  }

  runDirectory(runId: string): string {
    assertArtifactId(runId, "runId")
    return childPath(this.#runsDirectory, runId)
  }

  #runPath(runId: string): string {
    return childPath(this.runDirectory(runId), "run.json")
  }

  #programPath(runId: string): string {
    return childPath(this.runDirectory(runId), "program-execution.json")
  }

  #ledgerPath(runId: string): string {
    return childPath(this.runDirectory(runId), "ledger.json")
  }

  /** Keeps a hunt's investigation ledger beside its run: written once, when the hunt ends. */
  writeLedger(runId: string, ledger: HuntLedger): void {
    // Kept as an event is: a ranked value that held a secret (`?password=…`) is stored without it,
    // under the same id its events carry, and cannot be searched for again from here.
    writeJsonAtomic(this.#ledgerPath(runId), redactJson(ledger as unknown as JsonValue))
  }

  /** The ledger a hunt left, or undefined for a run that ended before ledgers were kept. */
  ledger(runId: string): HuntLedger | undefined {
    const path = this.#ledgerPath(runId)
    return existsSync(path) ? (readJsonFile(path) as unknown as HuntLedger) : undefined
  }

  /** Keeps a hunt's program execution beside its run; the run records only that it exists. */
  writeProgramExecution(runId: string, execution: HuntExecution): void {
    writeJsonAtomic(this.#programPath(runId), execution)
  }

  /** The program execution a hunt left, read on demand; older runs carried it inside their record. */
  programExecution(runId: string): HuntExecution | undefined {
    const separate = this.#programPath(runId)
    if (existsSync(separate)) return readJsonFile(separate) as HuntExecution
    for (const path of [this.#runPath(runId), this.#legacyPath(runId)]) {
      if (!existsSync(path)) continue
      const raw = readJsonFile(path)
      const embedded = isRecord(raw) ? raw["programExecution"] : undefined
      return isRecord(embedded) ? (embedded as unknown as HuntExecution) : undefined
    }
    return undefined
  }

  #legacyPath(runId: string): string {
    assertArtifactId(runId, "runId")
    return childPath(this.#runsDirectory, `${runId}.json`)
  }

  create(input: CreateHuntRunInput): HuntRunRecord {
    if (this.get(input.runId) !== undefined) throw new Error(`hunt run ${input.runId} already exists`)
    const state = input.state ?? "queued"
    const record: HuntRunRecord = {
      version: 2,
      runId: input.runId,
      revision: 1,
      threat: input.threat,
      startedBy: input.startedBy,
      planner: input.planner,
      ...(input.noExclusionsJustification === undefined
        ? {}
        : { noExclusionsJustification: input.noExclusionsJustification }),
      ...(input.approvalMode === undefined ? {} : { approvalMode: input.approvalMode }),
      ...(input.approvalModeSetBy === undefined ? {} : { approvalModeSetBy: input.approvalModeSetBy }),
      ...(input.seeds === undefined || input.seeds.length === 0 ? {} : { seeds: input.seeds }),
      state,
      status: input.status ?? state,
      startedAt: input.startedAt,
      updatedAt: input.startedAt,
      lastEventSequence: 0,
    }
    writeJsonAtomic(this.#runPath(input.runId), record)
    this.#tell(input.runId, record)
    return record
  }

  get(runId: string): HuntRunRecord | undefined {
    const current = this.#runPath(runId)
    const found = this.#cached(current, () => parseRun(readJsonFile(current)))
    if (found !== undefined) return found
    const legacy = this.#legacyPath(runId)
    return this.#cached(legacy, () => parseLegacyRun(readJsonFile(legacy), runId))
  }

  /** The record in `path`, parsed again only when the file changed; undefined when there is no file. */
  #cached(path: string, parse: () => HuntRunRecord): HuntRunRecord | undefined {
    const stat = statSync(path, { throwIfNoEntry: false })
    if (stat === undefined) {
      this.#parsed.delete(path)
      return undefined
    }
    const stamp = `${stat.ino}:${stat.mtimeMs}:${stat.size}`
    const known = this.#parsed.get(path)
    if (known?.stamp === stamp) return known.record
    const record = parse()
    this.#parsed.set(path, { stamp, record })
    return record
  }

  update(
    runId: string,
    expectedRevision: number,
    update: (current: HuntRunRecord) => Omit<HuntRunRecord, "version" | "runId" | "revision">,
  ): HuntRunRecord {
    const current = this.get(runId)
    if (current === undefined) throw new Error(`no such hunt run: ${runId}`)
    if (current.revision !== expectedRevision) {
      throw new StaleRunRevisionError(expectedRevision, current.revision)
    }
    // An older record carries its bundle inside: move it out before the rewrite drops it.
    if (current.programEligible === true && !existsSync(this.#programPath(runId))) {
      const embedded = this.programExecution(runId)
      if (embedded !== undefined) this.writeProgramExecution(runId, embedded)
    }
    const changed = update(current)
    const next: HuntRunRecord = {
      ...changed,
      version: 2,
      runId,
      revision: current.revision + 1,
    }
    writeJsonAtomic(this.#runPath(runId), next)
    this.#tell(runId, next)
    return next
  }

  /** Deletes a run and everything kept beside it (events, approvals, checkpoint), or its legacy file. */
  remove(runId: string): void {
    rmSync(this.runDirectory(runId), { recursive: true, force: true })
    rmSync(this.#legacyPath(runId), { force: true })
    this.#tell(runId, undefined)
  }

  list(limit = 100): HuntRunRecord[] {
    if (!existsSync(this.#runsDirectory)) return []
    const ids = new Set<string>()
    for (const entry of readdirSync(this.#runsDirectory, { withFileTypes: true })) {
      if (entry.isDirectory()) ids.add(entry.name)
      if (entry.isFile() && entry.name.endsWith(".json")) ids.add(entry.name.slice(0, -5))
    }
    return [...ids]
      .flatMap((id) => {
        try {
          const run = this.get(id)
          return run === undefined ? [] : [run]
        } catch {
          return []
        }
      })
      .sort((left, right) => right.startedAt.localeCompare(left.startedAt))
      .slice(0, Math.max(0, limit))
  }
}

function parseRun(value: unknown): HuntRunRecord {
  if (!isRecord(value) || value["version"] !== 2) throw new Error("invalid hunt run artifact")
  const required = ["runId", "revision", "threat", "state", "startedAt", "updatedAt"]
  if (required.some((key) => value[key] === undefined)) throw new Error("incomplete hunt run artifact")
  // An older run carried its program execution inside; the record keeps only that it has one.
  const { programExecution, ...record } = value
  return { ...(record as unknown as HuntRunRecord), ...(programExecution === undefined ? {} : { programEligible: true }) }
}

function parseLegacyRun(value: unknown, runId: string): HuntRunRecord {
  if (!isRecord(value) || !isThreat(value["threat"])) throw new Error("invalid legacy hunt run artifact")
  const legacyState = value["state"]
  const state: HuntRunState =
    legacyState === "running"
      ? "investigating"
      : legacyState === "failed"
        ? "failed"
        : "completed"
  const startedAt = typeof value["startedAt"] === "string" ? value["startedAt"] : new Date(0).toISOString()
  return {
    version: 2,
    runId,
    revision: 0,
    threat: value["threat"],
    startedBy: typeof value["startedBy"] === "string" ? value["startedBy"] : "unknown",
    planner: typeof value["planner"] === "string" ? value["planner"] : "unknown",
    state,
    status: typeof value["status"] === "string" ? value["status"] : state,
    startedAt,
    updatedAt:
      typeof value["completedAt"] === "string"
        ? value["completedAt"]
        : typeof value["updatedAt"] === "string"
          ? value["updatedAt"]
          : startedAt,
    ...(typeof value["completedAt"] === "string" ? { completedAt: value["completedAt"] } : {}),
    ...(typeof value["exitCode"] === "number" ? { exitCode: value["exitCode"] } : {}),
    ...(typeof value["proposal"] === "string" ? { proposal: value["proposal"] } : {}),
    lastEventSequence: 0,
    ...(Array.isArray(value["lines"])
      ? { lines: value["lines"].filter((line): line is string => typeof line === "string") }
      : {}),
  }
}

function isThreat(value: unknown): value is ThreatInput {
  if (!isRecord(value)) return false
  return ["id", "kind", "title", "text"].every(
    (key) => typeof value[key] === "string" && value[key] !== "",
  )
}
