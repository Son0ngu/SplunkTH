import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs"
import { join } from "node:path"
import { randomUUID } from "node:crypto"

import type { JsonValue } from "../../types/json.ts"
import { redactSecrets } from "../../util/redact.ts"
import { assertArtifactId, childPath, isRecord } from "./storage.ts"
import type { HuntEvent, HuntEventType } from "./types.ts"

export interface AppendHuntEventInput {
  readonly type: HuntEventType
  readonly at: string
  readonly payload: JsonValue
  readonly stepId?: string
  readonly approvalId?: string
  readonly queryId?: string
}

export class HuntEventStore {
  readonly #runsDirectory: string

  constructor(rootDirectory: string) {
    this.#runsDirectory = join(rootDirectory, "runs")
  }

  #path(runId: string): string {
    assertArtifactId(runId, "runId")
    return childPath(childPath(this.#runsDirectory, runId), "events.ndjson")
  }

  append(runId: string, input: AppendHuntEventInput): HuntEvent {
    const current = this.list(runId)
    const event: HuntEvent = {
      version: 1,
      runId,
      sequence: (current.at(-1)?.sequence ?? 0) + 1,
      eventId: randomUUID(),
      type: input.type,
      at: input.at,
      ...(input.stepId === undefined ? {} : { stepId: input.stepId }),
      ...(input.approvalId === undefined ? {} : { approvalId: input.approvalId }),
      ...(input.queryId === undefined ? {} : { queryId: input.queryId }),
      payload: redactJson(input.payload),
    }
    const path = this.#path(runId)
    mkdirSync(join(this.#runsDirectory, runId), { recursive: true, mode: 0o700 })
    appendFileSync(path, `${JSON.stringify(event)}\n`, { encoding: "utf8", mode: 0o600 })
    return event
  }

  list(runId: string, afterSequence = 0): HuntEvent[] {
    const path = this.#path(runId)
    if (!existsSync(path)) return []
    return readFileSync(path, "utf8")
      .split("\n")
      .filter((line) => line.trim() !== "")
      .map((line) => JSON.parse(line) as unknown)
      .filter(isHuntEvent)
      .filter((event) => event.sequence > afterSequence)
      .sort((left, right) => left.sequence - right.sequence)
  }
}

function redactJson(value: JsonValue): JsonValue {
  if (typeof value === "string") return redactSecrets(value)
  if (Array.isArray(value)) return value.map(redactJson)
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([key, child]) => [key, redactJson(child)]))
  }
  return value
}

function isHuntEvent(value: unknown): value is HuntEvent {
  return (
    isRecord(value) &&
    value["version"] === 1 &&
    typeof value["runId"] === "string" &&
    typeof value["sequence"] === "number" &&
    typeof value["eventId"] === "string" &&
    typeof value["type"] === "string" &&
    typeof value["at"] === "string" &&
    value["payload"] !== undefined
  )
}

