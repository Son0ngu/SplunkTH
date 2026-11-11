import { existsSync } from "node:fs"
import { join } from "node:path"

import type { HuntCheckpoint } from "./types.ts"
import { assertArtifactId, childPath, isRecord, readJsonFile, writeJsonAtomic } from "./storage.ts"

export class HuntCheckpointStore {
  readonly #runsDirectory: string

  constructor(rootDirectory: string) {
    this.#runsDirectory = join(rootDirectory, "runs")
  }

  #path(runId: string): string {
    assertArtifactId(runId, "runId")
    return childPath(childPath(this.#runsDirectory, runId), "checkpoint.json")
  }

  get(runId: string): HuntCheckpoint | undefined {
    const path = this.#path(runId)
    if (!existsSync(path)) return undefined
    return parseCheckpoint(readJsonFile(path))
  }

  save(checkpoint: HuntCheckpoint): HuntCheckpoint {
    const current = this.get(checkpoint.runId)
    if (current !== undefined && checkpoint.revision !== current.revision + 1) {
      throw new Error(
        `checkpoint revision must advance by one: current ${current.revision}, got ${checkpoint.revision}`,
      )
    }
    if (current === undefined && checkpoint.revision !== 1) {
      throw new Error("the first checkpoint revision must be 1")
    }
    writeJsonAtomic(this.#path(checkpoint.runId), checkpoint)
    return checkpoint
  }
}

function parseCheckpoint(value: unknown): HuntCheckpoint {
  if (
    !isRecord(value) ||
    value["version"] !== 1 ||
    typeof value["runId"] !== "string" ||
    typeof value["revision"] !== "number" ||
    typeof value["runRevision"] !== "number" ||
    typeof value["state"] !== "string" ||
    typeof value["nextStep"] !== "string" ||
    !Array.isArray(value["executionReceipts"])
  ) {
    throw new Error("invalid hunt checkpoint artifact")
  }
  return value as unknown as HuntCheckpoint
}
