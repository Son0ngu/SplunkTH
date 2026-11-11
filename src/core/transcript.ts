/**
 * `Transcript` — design/ARCHITECTURE.md §2.3, design/MESSAGE-MODEL.md.
 *
 * An ORDERED ARRAY with a monotonic `seq`, not a parent/child chain. Parent
 * chains serve rewind/grafting, which the MVP does not have; `seq` is enough to
 * resume and is simpler. This is a deliberate design decision, not a gap.
 *
 * Only `SessionManager` writes to the transcript (invariant I2). `AgentLoop`
 * emits events and the caller commits them.
 */

import type { InternalMessage, Seq } from "../types/message.ts"
import { firstTranscriptOrderViolation } from "../types/message.ts"

/**
 * Raised at the commit point when a caller tries to append an entry that would
 * break causal order — a `tool_result` whose `tool_use` has not been committed,
 * or a second answer to the same call.
 *
 * Enforcing this in `append` rather than in a later validator is deliberate: the
 * transcript is append-only and is never re-sorted, so an out-of-order commit is
 * not a state that can be repaired afterwards. It has to be impossible.
 */
export class TranscriptOrderError extends Error {
  readonly violation: string

  constructor(violation: string) {
    super(`transcript order violation: ${violation}`)
    this.name = "TranscriptOrderError"
    this.violation = violation
  }
}

export class Transcript {
  #entries: InternalMessage[] = []
  #nextSeq: Seq

  constructor(startSeq: Seq = 1) {
    this.#nextSeq = startSeq
  }

  /** Append one entry, assigning the next `seq`. Returns the stored entry. */
  append(entry: Omit<InternalMessage, "seq">): InternalMessage {
    const stored = { ...entry, seq: this.#nextSeq } as InternalMessage
    // The entry is checked in isolation against the already-committed prefix,
    // which is O(blocks in this entry), not O(transcript length).
    const violation = firstTranscriptOrderViolation([...this.#entries.slice(-1), stored])
    if (violation !== undefined && this.#wouldBreakOrder(stored)) {
      throw new TranscriptOrderError(violation)
    }
    this.#nextSeq += 1
    this.#entries.push(stored)
    return stored
  }

  /**
   * Whether appending `stored` breaks causal order. Kept separate from the
   * per-entry check because a violation reported against the tail entry is only
   * a real violation if the tail is where the problem lies; a `tool_use` in the
   * new entry repeating an id from deep in the transcript is checked here.
   */
  #wouldBreakOrder(stored: InternalMessage): boolean {
    const open = new Set<string>()
    const answered = new Set<string>()
    for (const entry of this.#entries) {
      for (const block of entry.content) {
        if (block.type === "tool_use") open.add(block.toolUseId)
        else if (block.type === "tool_result") {
          open.delete(block.toolUseId)
          answered.add(block.toolUseId)
        }
      }
    }
    for (const block of stored.content) {
      if (block.type === "tool_result" && !open.has(block.toolUseId)) return true
      if (block.type === "tool_use" && (open.has(block.toolUseId) || answered.has(block.toolUseId))) {
        return true
      }
    }
    return false
  }

  appendAll(entries: readonly Omit<InternalMessage, "seq">[]): InternalMessage[] {
    return entries.map((entry) => this.append(entry))
  }

  entries(): readonly InternalMessage[] {
    return this.#entries
  }

  since(seq: Seq): InternalMessage[] {
    return this.#entries.filter((entry) => entry.seq > seq)
  }

  /** Entries the provider is allowed to see (invariant M4). */
  modelVisible(): InternalMessage[] {
    return this.#entries.filter((entry) => entry.visibility === "MODEL")
  }

  get length(): number {
    return this.#entries.length
  }

  get nextSeq(): Seq {
    return this.#nextSeq
  }

  /** Replace the whole content — used when restoring a persisted session. */
  restore(entries: readonly InternalMessage[]): void {
    this.#entries = [...entries]
    const last = entries[entries.length - 1]
    this.#nextSeq = last === undefined ? 1 : last.seq + 1
  }
}
