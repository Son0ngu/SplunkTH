import { existsSync, readdirSync } from "node:fs"
import { join } from "node:path"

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
  readonly startedAt: string
  readonly state?: HuntRunState
  readonly status?: string
}

export class HuntRunStore {
  readonly #runsDirectory: string

  constructor(rootDirectory: string) {
    this.#runsDirectory = join(rootDirectory, "runs")
  }

  runDirectory(runId: string): string {
    assertArtifactId(runId, "runId")
    return childPath(this.#runsDirectory, runId)
  }

  #runPath(runId: string): string {
    return childPath(this.runDirectory(runId), "run.json")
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
      state,
      status: input.status ?? state,
      startedAt: input.startedAt,
      updatedAt: input.startedAt,
      lastEventSequence: 0,
    }
    writeJsonAtomic(this.#runPath(input.runId), record)
    return record
  }

  get(runId: string): HuntRunRecord | undefined {
    const current = this.#runPath(runId)
    if (existsSync(current)) return parseRun(readJsonFile(current))
    const legacy = this.#legacyPath(runId)
    if (!existsSync(legacy)) return undefined
    return parseLegacyRun(readJsonFile(legacy), runId)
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
    const changed = update(current)
    const next: HuntRunRecord = {
      ...changed,
      version: 2,
      runId,
      revision: current.revision + 1,
    }
    writeJsonAtomic(this.#runPath(runId), next)
    return next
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
  return value as unknown as HuntRunRecord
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
