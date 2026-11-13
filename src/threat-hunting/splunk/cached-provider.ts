/**
 * A Splunk provider that remembers what it was just told.
 *
 * Every hunt begins by discovering the same sourcetypes and profiling the same
 * fields, and hunts over one estate repeat each other's searches (the time
 * profile, the first ranking of a source). Asking again costs seconds each
 * time and returns the same answer. This wrapper answers a repeated call from
 * memory while the answer is fresh.
 *
 * What is safe to remember: a search is keyed by its SPL, which carries its
 * absolute window, so the same key is the same question about the same
 * interval. An interval that ends in the estate's present can still gain
 * events; the time limit bounds how stale that can be. A failed call is never
 * remembered: an error says nothing about the next attempt.
 */

import type { ExistingDetection, FieldProfile, LiveIndex, LiveSourcetype } from "../types/telemetry.ts"
import type {
  AggregateSearchResult,
  EvidenceSearchResult,
  GuardedSearch,
  SearchEstimate,
  SplunkProvider,
} from "./splunk-provider.ts"

export interface ProviderCacheOptions {
  /** How long an answer is reused. Default five minutes. */
  readonly ttlMs?: number
  /** The most answers kept; the oldest is dropped first. Default 500. */
  readonly maxEntries?: number
  readonly now?: () => number
}

/** The memory itself, shared by every provider built over the same endpoint. */
export class ProviderCache {
  readonly #entries = new Map<string, { at: number; value: Promise<unknown> }>()
  readonly #ttlMs: number
  readonly #maxEntries: number
  readonly #now: () => number
  hits = 0
  misses = 0

  constructor(options: ProviderCacheOptions = {}) {
    this.#ttlMs = options.ttlMs ?? 5 * 60 * 1000
    this.#maxEntries = options.maxEntries ?? 500
    this.#now = options.now ?? Date.now
  }

  /** The remembered answer for `key`, or the result of `load`, remembered unless it fails. */
  get<T>(key: string, load: () => Promise<T>): Promise<T> {
    const known = this.#entries.get(key)
    if (known !== undefined && this.#now() - known.at < this.#ttlMs) {
      this.hits += 1
      return known.value as Promise<T>
    }
    this.misses += 1
    const value = load()
    this.#entries.set(key, { at: this.#now(), value })
    value.catch(() => {
      if (this.#entries.get(key)?.value === value) this.#entries.delete(key)
    })
    while (this.#entries.size > this.#maxEntries) {
      const oldest = this.#entries.keys().next().value
      if (oldest === undefined) break
      this.#entries.delete(oldest)
    }
    return value
  }
}

/**
 * Field profiles kept between processes (the telemetry catalogue). `read`
 * answers only a profile still fresh enough to trust; anything else is a miss.
 */
export interface FieldCatalogue {
  read(index: string, sourcetype: string): Promise<readonly FieldProfile[] | undefined>
  write(index: string, sourcetype: string, fields: readonly FieldProfile[]): Promise<void>
}

export class CachedSplunkProvider implements SplunkProvider {
  readonly #inner: SplunkProvider
  readonly #cache: ProviderCache
  readonly #catalogue: FieldCatalogue | undefined

  constructor(inner: SplunkProvider, cache: ProviderCache, catalogue?: FieldCatalogue) {
    this.#inner = inner
    this.#cache = cache
    this.#catalogue = catalogue
  }

  get sourceId(): string {
    return this.#inner.sourceId
  }

  get estateWindow(): { readonly earliest: string; readonly latest: string } | undefined {
    return this.#inner.estateWindow
  }

  discoverIndexes(): Promise<readonly LiveIndex[]> {
    return this.#cache.get("indexes", () => this.#inner.discoverIndexes())
  }

  discoverSourcetypes(index?: string): Promise<readonly LiveSourcetype[]> {
    return this.#cache.get(`sourcetypes\u0000${index ?? ""}`, () => this.#inner.discoverSourcetypes(index))
  }

  profileFields(sourcetype: string, index: string): Promise<readonly FieldProfile[]> {
    return this.#cache.get(`fields\u0000${index}\u0000${sourcetype}`, () => this.#catalogued(sourcetype, index))
  }

  /** The catalogue first; a miss profiles live and keeps a non-empty answer. A catalogue that fails is skipped, never fatal. */
  async #catalogued(sourcetype: string, index: string): Promise<readonly FieldProfile[]> {
    const kept = await this.#catalogue?.read(index, sourcetype).catch(() => undefined)
    if (kept !== undefined && kept.length > 0) return kept
    const fields = await this.#inner.profileFields(sourcetype, index)
    // An empty profile may be a quiet window, not a sourcetype without fields: not kept.
    if (fields.length > 0) await this.#catalogue?.write(index, sourcetype, fields).catch(() => undefined)
    return fields
  }

  // An estimate is advisory and cheap; it is asked fresh.
  estimateSearch(search: GuardedSearch): Promise<SearchEstimate> {
    return this.#inner.estimateSearch(search)
  }

  runAggregateSearch(search: GuardedSearch): Promise<AggregateSearchResult> {
    return this.#cache.get(`aggregate\u0000${search.spl}`, () => this.#inner.runAggregateSearch(search))
  }

  runEvidenceSearch(search: GuardedSearch): Promise<EvidenceSearchResult> {
    return this.#cache.get(`evidence\u0000${search.spl}`, () => this.#inner.runEvidenceSearch(search))
  }

  // A detection can be changed by a person at any moment; it is looked up fresh.
  lookupDetection(id: string): Promise<ExistingDetection | undefined> {
    return this.#inner.lookupDetection(id)
  }
}
