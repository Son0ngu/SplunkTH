/**
 * `KnowledgeLedger` — brief TH6B §16.
 *
 * WHY THIS EXISTS
 *
 * §16: "Do NOT hide all knowledge retrieval inside transcript." The same argument
 * the QueryLedger and EvidenceLedger are built on applies to the knowledge plane,
 * with one addition that makes it more urgent here: a knowledge retrieval that
 * FAILED leaves no trace anywhere else. The pipeline degrades to empty knowledge
 * and keeps hunting (§17), which is the right behaviour and is also, from the
 * outside, indistinguishable from "the enterprise documents nothing about this".
 *
 * The ledger is what makes those two distinguishable. A hunt that concluded
 * `supported` with three failed retrievals behind it is a different claim from one
 * that concluded `supported` with the enterprise's documentation in hand, and
 * without this record the report cannot tell them apart.
 *
 * APPEND-ONLY, like the others. A retrieval happened; a later retrieval
 * supersedes it by being added.
 *
 * THE ONE THING THIS LEDGER IS CAREFUL ABOUT (§9, correction 2)
 *
 * `status` is the PROVIDER's real result and is never rewritten to say it came
 * from a cache. Cache provenance is `cacheHit` plus `sourceRecordId`. A reader
 * asking "did the provider answer, and what did it say" and a reader asking
 * "did we pay for it twice" are asking different questions, and one field cannot
 * answer both without lying about one of them.
 */

import type {
  KnowledgeCitation,
  KnowledgeRetrievalStatus,
} from "./notebooklm/facts.ts"
import type {
  KnowledgeOperation,
  KnowledgeRequest,
} from "./notebooklm/transport.ts"

/** §16: one meaningful knowledge retrieval, with everything needed to audit it. */
export interface KnowledgeRetrievalRecord {
  id: string
  /** Which hunt this served, when it served one. */
  hypothesisId?: string
  operation: KnowledgeOperation
  /** §7: which provider answered, e.g. `"notebooklm"`. */
  provider: string
  /** The identity of the request, so a cache hit can be matched to its original. */
  request: KnowledgeRequest
  /** The cache key, stored so two records can be compared without re-deriving it. */
  requestKey: string
  /**
   * §9: the provider's REAL result. Never `"cached"` — a cached success is
   * `status: "success"` with `cacheHit: true` (correction 2).
   */
  status: KnowledgeRetrievalStatus
  /** Correction 2: orthogonal to `status`. */
  cacheHit: boolean
  /** Correction 2: when `cacheHit`, the record whose result was served. */
  sourceRecordId?: string
  /**
   * Correction 6: set only when a `not-found` was SERVED FROM CACHE, recording
   * when that absence was established. Without this, a cached absence is
   * indistinguishable from a fresh one, and a transient outage at the moment of
   * caching would freeze "the enterprise has nothing" indefinitely.
   */
  notFoundCachedAt?: string
  /** §8: stable fact ids, so citations elsewhere can be resolved against this. */
  factIds: readonly string[]
  /** §8: the citations this retrieval returned, bound to those fact ids. */
  citations: readonly KnowledgeCitation[]
  /** §17: why it failed, in the normalized vocabulary. Absent on success. */
  failure?: {
    category: string
    recoverable: boolean
    message: string
  }
  /** §6: how many facts were normalized out of the response. */
  factCount: number
  timestamp: string
}

/** What a caller supplies when recording; the ledger mints the id and stamps time. */
export type KnowledgeRetrievalDraft = Omit<
  KnowledgeRetrievalRecord,
  "id" | "timestamp"
>

export interface KnowledgeLedger {
  /**
   * Record a retrieval, minting its id and stamping its time.
   *
   * On the interface rather than only on the implementation, unlike the
   * evidence/query ledgers where the id is passed in. The reason is the one
   * TH6A's defect taught: when the caller supplies the id, a caller that
   * supplies the wrong one gets a record addressed by a key that resolves to
   * nothing, silently. Letting the ledger mint the id makes that class of bug
   * unrepresentable — `record` returns the id, so the only way to reference a
   * record is to hold the value the ledger gave back.
   */
  record(draft: KnowledgeRetrievalDraft): string
  append(record: KnowledgeRetrievalRecord): void
  forHypothesis(hypothesisId: string): readonly KnowledgeRetrievalRecord[]
  all(): readonly KnowledgeRetrievalRecord[]
}

export class InMemoryKnowledgeLedger implements KnowledgeLedger {
  #records: KnowledgeRetrievalRecord[] = []
  #now: () => Date

  constructor(options: { now?: () => Date } = {}) {
    this.#now = options.now ?? (() => new Date())
  }

  /**
   * Record a retrieval, minting its id.
   *
   * The id is derived from the ledger's own length, matching
   * `QueryLedger`/`EvidenceLedger`, so records are ordered and addressable. The
   * returned id is what a cache entry should point at via `sourceRecordId`.
   */
  record(draft: KnowledgeRetrievalDraft): string {
    const id = `kr-${this.#records.length}`
    this.#records.push({ ...draft, id, timestamp: this.#now().toISOString() })
    return id
  }

  append(record: KnowledgeRetrievalRecord): void {
    this.#records.push(record)
  }

  forHypothesis(hypothesisId: string): readonly KnowledgeRetrievalRecord[] {
    return this.#records.filter((record) => record.hypothesisId === hypothesisId)
  }

  all(): readonly KnowledgeRetrievalRecord[] {
    return [...this.#records]
  }

  /**
   * §17: every retrieval that FAILED, across all hypotheses and operations.
   *
   * This is the view that makes a degraded hunt auditable. A hunt report that
   * says `supported` while this is non-empty is making a weaker claim than one
   * where it is empty, and the report can now say so.
   */
  failures(): readonly KnowledgeRetrievalRecord[] {
    return this.#records.filter(
      (record) =>
        record.status === "provider-error" ||
        record.status === "timeout" ||
        record.status === "invalid",
    )
  }

  /**
   * Correction 1: whether the knowledge plane was degraded for a hunt.
   *
   * True when ANY retrieval failed, or when a retrieval returned `not-found` for
   * the telemetry catalogue specifically — because a hunt that could not read the
   * enterprise's documentation is degraded even if every call completed.
   */
  degradedFor(hypothesisId: string): boolean {
    return this.forHypothesis(hypothesisId).some(
      (record) => record.status !== "success" && record.status !== "partial",
    )
  }
}
