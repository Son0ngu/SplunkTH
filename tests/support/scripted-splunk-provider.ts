/**
 * A Splunk provider that answers from a script.
 *
 * `FakeSplunkProvider` simulates one synthetic estate and only understands
 * `stats count by`. This one understands nothing: a test lists replies, each
 * keyed by a regular expression over the SPL it expects, and the provider
 * returns the first reply that matches. It also records every SPL string it
 * was asked to run, so a test can assert on the query the pipeline built.
 *
 * Use it when a test needs a specific result shape (a new aggregate form, an
 * empty result, a failure) rather than a whole simulated estate.
 */

import type {
  AggregateSearchResult,
  EvidenceSearchResult,
  GuardedSearch,
  SearchEstimate,
  SearchOutcome,
  SplunkProvider,
} from "../../src/threat-hunting/splunk/splunk-provider.ts"
import type {
  ExistingDetection,
  FieldProfile,
  LiveIndex,
  LiveSourcetype,
} from "../../src/threat-hunting/types/telemetry.ts"

export interface ScriptedReply {
  /** Tested against the SPL of each search; the first matching reply wins. */
  readonly match: RegExp
  /** Rows for an aggregate search. */
  readonly rows?: readonly Readonly<Record<string, string | number>>[]
  /** Events for an evidence search. */
  readonly events?: readonly Readonly<Record<string, string>>[]
  /** Defaults to the sum of the `count` column, or the number of events. */
  readonly totalEvents?: number
  /** Defaults to `complete` when something is returned, else `no-data`. */
  readonly outcome?: SearchOutcome
  /** When set, the search throws an Error with this message. */
  readonly error?: string
}

export interface ScriptedEstate {
  readonly indexes: readonly LiveIndex[]
  readonly sourcetypes: readonly LiveSourcetype[]
  readonly fields: readonly FieldProfile[]
  readonly estateWindow?: { readonly earliest: string; readonly latest: string }
}

export class ScriptedSplunkProvider implements SplunkProvider {
  readonly sourceId = "scripted-splunk"
  readonly estateWindow?: { readonly earliest: string; readonly latest: string }
  /** Every SPL string received, in order. */
  readonly seen: string[] = []
  readonly #estate: ScriptedEstate
  readonly #replies: readonly ScriptedReply[]

  constructor(estate: ScriptedEstate, replies: readonly ScriptedReply[] = []) {
    this.#estate = estate
    this.#replies = replies
    if (estate.estateWindow !== undefined) this.estateWindow = estate.estateWindow
  }

  async discoverIndexes(): Promise<readonly LiveIndex[]> {
    return this.#estate.indexes
  }

  async discoverSourcetypes(index?: string): Promise<readonly LiveSourcetype[]> {
    return index === undefined
      ? this.#estate.sourcetypes
      : this.#estate.sourcetypes.filter((sourcetype) => sourcetype.index === index)
  }

  async profileFields(sourcetype: string, _index: string): Promise<readonly FieldProfile[]> {
    return this.#estate.fields.filter((field) => field.sourcetype === sourcetype)
  }

  async estimateSearch(_search: GuardedSearch): Promise<SearchEstimate> {
    return { estimatedRows: 0, reliable: false }
  }

  async runAggregateSearch(search: GuardedSearch): Promise<AggregateSearchResult> {
    const reply = this.#replyFor(search.spl)
    const rows = reply?.rows ?? []
    const counted = rows.reduce(
      (sum, row) => sum + (typeof row["count"] === "number" ? row["count"] : 0),
      0,
    )
    return {
      meta: {
        totalEvents: reply?.totalEvents ?? counted,
        returnedRows: rows.length,
        executedSpl: search.spl,
        window: search.window,
        outcome: reply?.outcome ?? (rows.length > 0 ? "complete" : "no-data"),
      },
      columns: Object.keys(rows[0] ?? {}),
      rows,
    }
  }

  async runEvidenceSearch(search: GuardedSearch): Promise<EvidenceSearchResult> {
    const reply = this.#replyFor(search.spl)
    const events = reply?.events ?? []
    return {
      meta: {
        totalEvents: reply?.totalEvents ?? events.length,
        returnedRows: events.length,
        executedSpl: search.spl,
        window: search.window,
        outcome: reply?.outcome ?? (events.length > 0 ? "complete" : "no-data"),
      },
      events,
    }
  }

  async lookupDetection(_id: string): Promise<ExistingDetection | undefined> {
    return undefined
  }

  #replyFor(spl: string): ScriptedReply | undefined {
    this.seen.push(spl)
    const reply = this.#replies.find((candidate) => candidate.match.test(spl))
    if (reply?.error !== undefined) throw new Error(reply.error)
    return reply
  }
}
