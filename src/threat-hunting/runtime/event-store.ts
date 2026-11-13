import { appendFileSync, closeSync, mkdirSync, openSync, readSync, statSync } from "node:fs"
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

/** A run's events as last read, and where in the file that reading stopped. */
interface ParsedEvents {
  readonly ino: number
  readonly bytes: number
  readonly events: HuntEvent[]
}

export class HuntEventStore {
  readonly #runsDirectory: string
  readonly #parsed = new Map<string, ParsedEvents>()

  constructor(rootDirectory: string) {
    this.#runsDirectory = join(rootDirectory, "runs")
  }

  #path(runId: string): string {
    assertArtifactId(runId, "runId")
    return childPath(childPath(this.#runsDirectory, runId), "events.ndjson")
  }

  append(runId: string, input: AppendHuntEventInput): HuntEvent {
    const current = this.#read(runId)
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
    const events = this.#read(runId)
    return afterSequence === 0 ? [...events] : events.filter((event) => event.sequence > afterSequence)
  }

  /**
   * The file is append-only: a file that grew is read from where the last
   * reading stopped; one that shrank or was replaced is read whole.
   */
  #read(runId: string): readonly HuntEvent[] {
    const path = this.#path(runId)
    const stat = statSync(path, { throwIfNoEntry: false })
    if (stat === undefined) {
      this.#parsed.delete(runId)
      return []
    }
    const known = this.#parsed.get(runId)
    const resume = known !== undefined && known.ino === stat.ino && known.bytes <= stat.size
    if (resume && known.bytes === stat.size) return known.events
    const from = resume ? known.bytes : 0
    const buffer = Buffer.alloc(stat.size - from)
    const fd = openSync(path, "r")
    let read = 0
    try {
      while (read < buffer.length) {
        const count = readSync(fd, buffer, read, buffer.length - read, from + read)
        if (count === 0) break
        read += count
      }
    } finally {
      closeSync(fd)
    }
    // A line still being written has no newline yet: it is read next time.
    const text = buffer.subarray(0, read).toString("utf8")
    const complete = text.lastIndexOf("\n") + 1
    const fresh = text
      .slice(0, complete)
      .split("\n")
      .filter((line) => line.trim() !== "")
      .map((line) => JSON.parse(line) as unknown)
      .filter(isHuntEvent)
    const events = [...(resume ? known.events : []), ...fresh].sort((left, right) => left.sequence - right.sequence)
    this.#parsed.set(runId, { ino: stat.ino, bytes: from + Buffer.byteLength(text.slice(0, complete)), events })
    return events
  }
}

/** Every string of a JSON value with the secret shapes taken out: what a run keeps on disk. */
export function redactJson(value: JsonValue): JsonValue {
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

