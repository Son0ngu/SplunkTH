/**
 * The knowledge cache — brief TH6B §15, correction 6.
 *
 * §15: "Do NOT query NotebookLM repeatedly for identical facts within the same
 * hunt. Do not build a large persistent RAG database in TH6B. In-memory/session
 * cache is sufficient."
 *
 * So this is a Map with a policy. The policy is the whole content of the file,
 * because a naive cache here is actively dangerous: caching a FAILURE turns a
 * one-second outage into a permanent answer, and for the knowledge plane that
 * permanent answer reads as "the enterprise documents nothing about this".
 *
 * WHAT IS CACHED (correction 6)
 *
 *   success  — yes. The ordinary case.
 *   partial  — yes, WITH its notes, so a caller still sees what was missing.
 *   not-found— yes, but only with explicit recorded semantics
 *              (`notFoundCachedAt`), and it is EVICTED the moment any provider
 *              error occurs, so an absence cannot outlive the outage that
 *              established it.
 *   provider-error / timeout / invalid — NEVER. A transient failure must not be
 *              memoised into a durable falsehood.
 *
 * A `not-found` is the case worth being careful about. "The enterprise has no
 * documented detection for this" is a real and useful answer when the provider
 * genuinely said so, and a serious error when the provider was simply unreachable
 * at the moment we asked.
 */

import type { KnowledgeRetrievalResult, KnowledgeRetrievalStatus } from "./facts.ts"

/** One cached retrieval, with everything §15 asks an entry to preserve. */
export interface KnowledgeCacheEntry {
  requestKey: string
  result: KnowledgeRetrievalResult
  /** Which ledger record produced this result, for `sourceRecordId` (correction 2). */
  sourceRecordId: string
  /** §15: when it was retrieved, so staleness is visible. */
  retrievedAt: string
  /** Correction 6: set only on a cached `not-found`, saying when the absence was established. */
  notFoundCachedAt?: string
}

export interface KnowledgeCacheOptions {
  /**
   * Retained for construction-site compatibility, but UNUSED.
   *
   * The cache takes every timestamp from its caller (see `put`), so it has no
   * clock of its own to inject. Kept as an accepted-but-ignored option rather
   * than deleted so a previously-valid construction does not fail to compile
   * over a parameter that was never the point.
   */
  now?: () => Date
}

export class KnowledgeCache {
  #entries = new Map<string, KnowledgeCacheEntry>()

  constructor(_options: KnowledgeCacheOptions = {}) {
    // No clock is held: see `put`. The underscore marks the ignored parameter
    // so a reader does not go looking for its effect.
  }

  /**
   * Correction 6: may this status be cached at all?
   *
   * Kept as a named function rather than an inline condition, because "is this
   * status cacheable" is a policy question a reviewer should be able to find and
   * a test should be able to call directly.
   */
  static isCacheable(status: KnowledgeRetrievalStatus): boolean {
    return status === "success" || status === "partial" || status === "not-found"
  }

  /** Look up a prior retrieval. Returns `undefined` on a miss. */
  get(requestKey: string): KnowledgeCacheEntry | undefined {
    return this.#entries.get(requestKey)
  }

  /**
   * Store a result, honouring the cacheability policy.
   *
   * Returns whether it was stored, so the caller can assert the policy rather
   * than infer it.
   *
   * `retrievedAt` is REQUIRED from the caller rather than read from this class's
   * own clock. Two clocks in one cache entry is a real defect, not a style
   * question: the provider stamps the ledger record from its clock and the cache
   * stamped `notFoundCachedAt` from its own, so a `notFoundCachedAt` could name
   * a moment that disagreed with the `retrievedAt` of the record it points at
   * through `sourceRecordId` — and a reader comparing the two would draw a
   * conclusion about staleness from an artifact of clock skew. It also made a
   * cache entry untestable with an injected clock, which is how this was found.
   */
  put(
    requestKey: string,
    result: KnowledgeRetrievalResult,
    sourceRecordId: string,
    retrievedAt: string,
  ): boolean {
    if (!KnowledgeCache.isCacheable(result.status)) {
      // Correction 6: a transient failure is not an answer. Do not memoise it —
      // and note that this deliberately does NOT fall through to evict, because
      // a provider error is handled by `evictNotFound` below with its own,
      // narrower rule.
      return false
    }

    this.#entries.set(requestKey, {
      requestKey,
      result,
      sourceRecordId,
      retrievedAt,
      // Correction 6: a cached absence records WHEN it was established, so a
      // reader can tell a fresh `not-found` from a stale one.
      ...(result.status === "not-found" ? { notFoundCachedAt: retrievedAt } : {}),
    })
    return true
  }

  /**
   * Correction 6: evict cached `not-found` entries after a provider error.
   *
   * Called when any retrieval fails with an outage-class error. The rule exists
   * because a `not-found` cached during an intermittent outage would otherwise
   * freeze "the enterprise has nothing on this" for the rest of the session —
   * and that is precisely the §9 error (absence of knowledge read as evidence of
   * absence) wearing a cache as a disguise.
   *
   * Returns how many entries were dropped, so the behaviour is assertable.
   */
  evictNotFound(): number {
    let dropped = 0
    for (const [key, entry] of this.#entries) {
      if (entry.result.status === "not-found") {
        this.#entries.delete(key)
        dropped += 1
      }
    }
    return dropped
  }

  /** Session-scoped by construction; exposed for tests and for a hunt boundary. */
  clear(): void {
    this.#entries.clear()
  }

  get size(): number {
    return this.#entries.size
  }
}
