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

export class Transcript {
  #entries: InternalMessage[] = []
  #nextSeq: Seq

  constructor(startSeq: Seq = 1) {
    this.#nextSeq = startSeq
  }

  /** Append one entry, assigning the next `seq`. Returns the stored entry. */
  append(entry: Omit<InternalMessage, "seq">): InternalMessage {
    const stored = { ...entry, seq: this.#nextSeq } as InternalMessage
    this.#nextSeq += 1
    this.#entries.push(stored)
    return stored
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
