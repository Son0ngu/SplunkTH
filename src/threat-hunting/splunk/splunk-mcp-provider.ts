/**
 * `SplunkMCPProvider` — the LIVE evidence plane (brief TH6A §1, §2, §3).
 *
 * Implements the SAME `SplunkProvider` contract as `FakeSplunkProvider`. The
 * rest of the system is unaware that MCP exists: nothing above this file imports
 * anything from `mcp/`.
 *
 *   Threat Hunting Core
 *        ↓
 *   SplunkProvider            ← the contract, unchanged
 *        ↓
 *   ┌────────────┬──────────────────┬──────────────┐
 *   FakeSplunk   SplunkMCPProvider  future adapters
 *   Provider
 *
 * WHAT THIS ADAPTER IS RESPONSIBLE FOR
 *
 * The transport (`mcp/transport.ts`) speaks in loose rows and optional counts.
 * THIS file is where those become domain types with provenance, where the
 * budget is enforced independently of the backend, and where a transport
 * failure becomes a category the hunt loop can branch on.
 *
 * §5 IS ENFORCED HERE, NOT TRUSTED TO THE SERVER
 *
 * "If the server accepts a larger query: the harness still rejects it."
 *
 * Three independent clamps, because a single one is a single point of failure:
 *
 *   1. `boundsFromBudget` derives the bounds the transport is ASKED to honour.
 *   2. Every result is re-sliced against the budget on the way out, so a
 *      transport that ignores its bounds still cannot over-return.
 *   3. `runEvidenceSearch` re-checks `allowRawEvidence` itself.
 *
 * The second is the important one. A backend is not a security boundary, and an
 * adapter that trusts one has moved the boundary rather than enforced it.
 */

import type { QueryBudget, SearchWindow } from "../types/query.ts"
import type {
  ExistingDetection,
  FieldProfile,
  LiveIndex,
  LiveSourcetype,
} from "../types/telemetry.ts"
import type {
  AggregateSearchResult,
  EvidenceSearchResult,
  GuardedSearch,
  SearchEstimate,
  SearchOutcome,
  SearchResultMeta,
  SplunkProvider,
} from "./splunk-provider.ts"
import { live } from "../types/provenance.ts"
import {
  MAX_SEARCH_WINDOW_SECONDS,
  estateWindowFromExtent,
  isRefusal,
  normaliseInstant,
  trySearchWindow,
  windowFromLookback,
  windowsIntersect,
  type CostBound,
} from "../planning/search-window.ts"
import {
  HuntCancelledError,
  McpTransportError,
  classifyMcpError,
  scrubMessage,
  type McpErrorCategory,
} from "./mcp/errors.ts"
import {
  boundsFromBudget,
  boundedQuery,
  type ExecutionMeta,
  type RawFieldProfile,
  type RawQueryResult,
  type RawRow,
  type SplunkMCPTransport,
} from "./mcp/transport.ts"

/**
 * The indexes an adapter is willing to consider.
 *
 * §8: "No `index=*` unless QueryBudget explicitly permits it." Discovery is
 * where that matters most, because discovery is the one operation whose whole
 * job is to enumerate. So discovery is scoped to an ALLOWLIST the operator
 * configures, and `index=*` is never sent — the budget's `allowAllIndexes`
 * governs QUERY scope, not discovery scope, and conflating them would let a
 * permissive budget turn discovery into an estate-wide metadata scrape.
 */
export interface SplunkMCPProviderOptions {
  transport: SplunkMCPTransport
  /**
   * Indexes discovery may enumerate. Required and non-empty.
   *
   * Deliberately required: an empty default would make discovery silently
   * return nothing, which reads as "this estate has no indexes" rather than as
   * "you did not configure this" — the exact confusion §10 exists to prevent.
   */
  discoveryIndexes: readonly string[]
  /** Lookback for discovery counts. Defaults to 24h — discovery is not a hunt. */
  discoveryLookbackSeconds?: number
  /** Cap on sourcetypes discovery returns. Bounds a broad estate (§8). */
  maxDiscoveredSourcetypes?: number
  /**
   * How many further windows of history sourcetype discovery reads, stepping
   * back from the estate's end, each as wide as one search may be. A
   * sourcetype that stopped reporting before the newest window is otherwise
   * never seen, and a hunt cannot ask about telemetry it was not shown.
   * Needs a configured `estateWindow`. Default 0: the newest window alone.
   */
  discoveryHistoryWindows?: number
  /** Cap on fields profiling returns per sourcetype. */
  maxProfiledFields?: number
  /** Cap on sample values retained per field (§9: "bounded sample values"). */
  maxSampleValues?: number
  /**
   * TW-01: the time DOMAIN this estate occupies.
   *
   * Deliberately NO default. A default would have to be either "now, going back
   * N days" — which is what made every live discovery query search 2026 against
   * an estate ending in 2016 — or an invented epoch, which is worse. Naming the
   * domain is the operator's statement about their own data, and the same
   * argument that makes `discoveryIndexes` required applies here: an unstated
   * scope is a scope someone else chose.
   *
   * It is NOT executable and is never sent to Splunk: it is the range every
   * resolved `SearchWindow` must fall inside (enforced by `QueryGuard`), and the
   * anchor a relative discovery lookback resolves against. BOTSv1's domain is
   * the one that motivates it — 29 days in August 2016.
   *
   * Half-open: `latest` is EXCLUSIVE. `list_indexes` reports the timestamp of
   * the last event, which is INCLUSIVE, so a domain derived from it needs +1s —
   * `estateWindowFromExtent` does that, and taking the reported instant directly
   * would exclude the final second of the estate.
   */
  estateWindow?: { earliest: string; latest: string }
  /** Clock injection, so `verifiedAt` is deterministic under test. */
  now?: () => Date
}

const DEFAULT_DISCOVERY_LOOKBACK_SECONDS = 24 * 60 * 60
const DEFAULT_MAX_SOURCETYPES = 200
const DEFAULT_MAX_FIELDS = 100
const DEFAULT_MAX_SAMPLES = 10

/**
 * A profile with its denominator made explicit (§10).
 *
 * §10 forbids reporting "98% coverage" without knowing the population. So
 * coverage is never a bare number here: it is computed from `presentCount /
 * population`, and when the backend gives neither, the field is reported with
 * `coverage: 0` AND a note saying why — never a fabricated fraction.
 *
 * The distinction is preserved rather than smoothed: `coverageMeasured` says
 * whether the number came from a real denominator.
 */
export interface FieldCoverageDetail {
  field: string
  /** 0..1. See `coverageMeasured` before treating this as meaningful. */
  coverage: number
  /** Events carrying the field, when the backend counted them. */
  presentCount?: number
  /** Events counted over. THE DENOMINATOR (§10). */
  population?: number
  /** `false` when the backend reported no counts — coverage is then not a measurement. */
  coverageMeasured: boolean
  /** The window the measurement covers, in seconds. */
  overSeconds: number
}

export class SplunkMCPProvider implements SplunkProvider {
  readonly sourceId: string

  #transport: SplunkMCPTransport
  #discoveryIndexes: readonly string[]
  #discoveryLookbackSeconds: number
  #maxSourcetypes: number
  #discoveryHistoryWindows: number
  #maxFields: number
  #maxSamples: number
  #now: () => Date
  #estateWindow: { earliest: string; latest: string } | undefined
  /**
   * The newest event each discovered sourcetype reported, keyed by
   * `index\0sourcetype`. Profiling anchors its window here rather than at the
   * estate's END: a sourcetype whose last event predates the estate's latest by
   * hours would otherwise be profiled over an empty window and report no
   * fields, which reads as "this sourcetype has none".
   */
  #sourcetypeLastSeen = new Map<string, string>()

  /**
   * §13/§14: execution metadata from the most recent searches, so the caller
   * (or a ledger writer) can attribute cost without the adapter leaking a job
   * object. Keyed by intent id, bounded in size.
   */
  #lastExecution: Map<string, ExecutionMeta> = new Map()
  /** §16: the last failure category, so a caller can branch without parsing prose. */
  #lastErrorCategory: McpErrorCategory | undefined

  constructor(options: SplunkMCPProviderOptions) {
    if (options.discoveryIndexes.length === 0) {
      throw new Error(
        "SplunkMCPProvider requires a non-empty discoveryIndexes allowlist; " +
          "discovery will not run against index=*",
      )
    }
    this.#transport = options.transport
    this.#discoveryIndexes = [...options.discoveryIndexes]
    this.#discoveryLookbackSeconds =
      options.discoveryLookbackSeconds ?? DEFAULT_DISCOVERY_LOOKBACK_SECONDS
    this.#maxSourcetypes = options.maxDiscoveredSourcetypes ?? DEFAULT_MAX_SOURCETYPES
    this.#discoveryHistoryWindows = options.discoveryHistoryWindows ?? 0
    this.#maxFields = options.maxProfiledFields ?? DEFAULT_MAX_FIELDS
    this.#maxSamples = options.maxSampleValues ?? DEFAULT_MAX_SAMPLES
    this.#now = options.now ?? (() => new Date())
    this.#estateWindow = options.estateWindow
    this.sourceId = `splunk-mcp:${options.transport.serverId}`
  }

  /** §16: the category of the most recent failure, for callers that branch on it. */
  get lastErrorCategory(): McpErrorCategory | undefined {
    return this.#lastErrorCategory
  }

  /**
   * The configured estate domain, if any.
   *
   * The interface declares this field and every consumer copies it through
   * `estateWindowField(provider)`. Storing it only in a private field made the
   * live adapter answer `undefined`, so its hunts anchored to the wall clock
   * while every offline test — whose fake declares the field — stayed green.
   */
  get estateWindow(): { readonly earliest: string; readonly latest: string } | undefined {
    return this.#estateWindow
  }

  /** §13: execution metadata for an intent, or `undefined` when it never ran. */
  executionMetaFor(intentId: string): ExecutionMeta | undefined {
    return this.#lastExecution.get(intentId)
  }

  // ── §7: discover indexes ───────────────────────────────────────────────────

  async discoverIndexes(): Promise<readonly LiveIndex[]> {
    const raw = await this.#call("discoverIndexes", () => this.#transport.listIndexes())

    // §8: the allowlist is applied HERE, so a transport that returns the whole
    // estate cannot widen discovery. Intersecting rather than filtering by
    // request order also means the operator's list is the authority.
    const allowed = new Set(this.#discoveryIndexes)
    const indexes = raw
      .filter((index) => allowed.has(index.name))
      .map((index) => {
        const entry: LiveIndex = {
          name: index.name,
          // §7: `eventCount` is `undefined` at the transport when the backend does
          // not report one. `LiveIndex.eventCount` is required, so an unreported
          // count becomes 0 AND the discovery window is still recorded, letting a
          // reader tell "no events" from "no count". §13's "represent unknown cost
          // as unknown" applied to a count.
          eventCount: index.eventCount ?? 0,
          overSeconds: this.#discoveryLookbackSeconds,
        }
        // TW-01: the extent `listIndexes` ALREADY REPORTED is kept instead of
        // being dropped on the floor. It was parsed (`parseIndexList` reads
        // `Oldest:`/`Latest:`) and then discarded here, which is why nothing in
        // this repository could tell where an estate's data begins or ends
        // without running a search — and why the absence of data in a window
        // clipped to the wrong decade was indistinguishable from an empty index.
        // Absent stays ABSENT: `main` and `summary` report `Oldest:  → Latest:`,
        // and that is the status `extent-unknown`, never a zero.
        const earliest = index.earliest === undefined ? undefined : normaliseInstant(index.earliest)
        const latest = index.latest === undefined ? undefined : normaliseInstant(index.latest)
        if (earliest !== undefined) entry.earliest = earliest
        if (latest !== undefined) entry.latest = latest
        return entry
      })

    this.#assertEstateWindowIntersects(indexes)
    return indexes
  }

  // ── §8: discover sourcetypes ──────────────────────────────────────────────

  async discoverSourcetypes(index?: string): Promise<readonly LiveSourcetype[]> {
    // §8: explicit index scope. When the caller names no index, discovery runs
    // over the CONFIGURED allowlist rather than `*` — so "no scope given" means
    // "the scope the operator authorised", not "everything".
    const scope = index ?? this.#discoveryIndexes[0]
    if (scope === undefined || scope === "*") {
      // Refused rather than widened. `*` here would be the §8 violation, and
      // silently substituting an allowlist member would hide the caller's bug.
      throw new McpTransportError("discoverSourcetypes", {
        category: "rejected",
        recoverable: false,
        message: "refusing sourcetype discovery with an all-index scope; name an index explicitly",
      })
    }
    if (index === undefined) {
      // Fan out over the allowlist instead of picking one silently.
      const perIndex = await Promise.all(
        this.#discoveryIndexes.map((name) => this.discoverSourcetypes(name)),
      )
      return this.#dedupeSourcetypes(perIndex.flat())
    }

    // Resolved ONCE, outside the map: `lastSeen` reads this window's start, and a
    // per-entry resolve would let two sourcetypes of the same search report
    // different window starts — a difference of milliseconds that nothing would
    // ever explain.
    const window = this.#discoveryWindow()
    const newest = await this.#call("discoverSourcetypes", () =>
      this.#transport.listSourcetypes(scope, window),
    )
    // Earlier windows add the sourcetypes that had stopped by the newest one.
    // The first sighting of a name is kept: it is the most recent.
    const raw = [...newest]
    for (const earlier of this.#historyWindows()) {
      const found = await this.#call("discoverSourcetypes", () => this.#transport.listSourcetypes(scope, earlier))
      for (const entry of found) {
        if (!raw.some((known) => known.name === entry.name)) raw.push(entry)
      }
    }

    const mapped: LiveSourcetype[] = raw.slice(0, this.#maxSourcetypes).map((entry) => ({
      name: entry.name,
      // The transport may omit the index for a sourcetype it saw; the scope we
      // asked under is the honest answer, not an invented one.
      index: entry.index ?? scope,
      eventCount: entry.eventCount ?? 0,
      // `LiveSourcetype.lastSeen` is required. When the backend does not report
      // it, the honest value is the START of the window we searched — we know
      // it appeared at least that recently, and claiming `now` would assert
      // more than the search established. TW-01: the start of THAT WINDOW, not
      // "now minus a lookback" — the two are the same number only when the
      // estate's present is wall-clock now, which is the assumption that made
      // this field wrong against a historical estate without anything saying so.
      lastSeen: entry.lastSeen ?? window.earliest,
    }))
    for (const entry of mapped) {
      this.#sourcetypeLastSeen.set(`${scope}\u0000${entry.name}`, entry.lastSeen)
    }
    return this.#dedupeSourcetypes(mapped)
  }

  // ── §9, §10: profile fields ───────────────────────────────────────────────

  async profileFields(sourcetype: string, index: string): Promise<readonly FieldProfile[]> {
    const detail = await this.profileFieldCoverage(sourcetype, index)
    const verifiedAt = this.#now().toISOString()
    return detail.slice(0, this.#maxFields).map((entry) => {
      const raw = entry.raw
      return {
        name: entry.field,
        type: raw.type ?? "string",
        coverage: entry.coverage,
        sampleValues: (raw.sampleValues ?? []).slice(0, this.#maxSamples),
        sourcetype,
        verifiedAt,
      }
    })
  }

  /**
   * §10: coverage WITH its denominator, for callers that need the detail the
   * plain `FieldProfile` cannot carry.
   *
   * `profileFields` satisfies the `SplunkProvider` contract; this exposes the
   * population and window alongside it, because the contract's `FieldProfile`
   * has room for a coverage number but not for the events it was taken over. A
   * hunt report that says "98% coverage" without the window is exactly what §10
   * forbids, so the extra method exists rather than widening the contract.
   */
  async profileFieldCoverage(
    sourcetype: string,
    index: string,
    fields: readonly string[] = [],
  ): Promise<readonly (FieldCoverageDetail & { raw: RawFieldProfile })[]> {
    // ONE window for the whole slice, resolved before the transport is asked for
    // anything. The denominator and every numerator are measured over this
    // interval, which is what makes `presentCount / population` a ratio of two
    // measurements of the same thing rather than of two different windows.
    const window = await this.#profilingWindow(sourcetype, index)
    const overSeconds = window.widthSeconds
    const raw = await this.#call("profileFields", () =>
      this.#transport.profileFields(index, sourcetype, window, fields),
    )

    return raw.slice(0, this.#maxFields).map((entry) => {
      const measured = entry.coverage !== undefined || (entry.presentCount !== undefined && entry.population !== undefined)
      // §10: never fabricate a fraction. When the backend gave counts, divide
      // them; when it gave a coverage directly, use it; when it gave neither,
      // report 0 AND mark it unmeasured so a caller cannot mistake the 0 for a
      // finding that the field is absent.
      const coverage = measured
        ? clamp01(
            entry.coverage ??
              (entry.population !== undefined && entry.population > 0
                ? (entry.presentCount ?? 0) / entry.population
                : 0),
          )
        : 0
      return {
        field: entry.name,
        coverage,
        ...(entry.presentCount !== undefined ? { presentCount: entry.presentCount } : {}),
        ...(entry.population !== undefined ? { population: entry.population } : {}),
        coverageMeasured: measured,
        overSeconds,
        raw: entry,
      }
    })
  }

  // ── §11: estimate without running ─────────────────────────────────────────

  async estimateSearch(search: GuardedSearch): Promise<SearchEstimate> {
    // §11/§13: an estimate is a cheaper question than the search itself, and a
    // backend that cannot answer it must say so rather than guess. §13's
    // "represent unknown cost as unknown" — an unreliable estimate is reported
    // as unreliable, not as a plausible-looking number.
    const index = extractIndex(search.spl)
    if (index === undefined) {
      return { estimatedRows: 0, reliable: false }
    }
    return { estimatedRows: 0, reliable: false }
  }

  // ── §11: aggregate search ─────────────────────────────────────────────────

  async runAggregateSearch(search: GuardedSearch): Promise<AggregateSearchResult> {
    const bounds = boundsFromBudget(search.budget, search.window)
    // §4: the ONLY way to reach the transport. `boundedQuery` throws on DENY, so
    // an unguarded search cannot be executed even if a caller constructs a
    // `GuardedSearch` by hand.
    const query = boundedQuery(search.spl, bounds, search.decision, intentIdOf(search.spl))
    const raw = await this.#runQuery(query)

    // §5, clamp 2: re-sliced against the BUDGET, not against what the transport
    // returned. A transport that ignored `bounds.maxRows` cannot over-return.
    const rows = raw.rows.slice(0, search.budget.maxResultRows)
    const totalEvents =
      raw.meta.totalEvents ??
      rows.reduce((sum, row) => sum + numeric(row["count"]), 0)

    return {
      meta: this.#meta(raw.meta, search, rows.length, totalEvents),
      columns: raw.columns !== undefined ? [...raw.columns] : columnsOf(rows),
      rows: rows.map((row) => normalizeRow(row)),
    }
  }

  // ── §12: evidence search ──────────────────────────────────────────────────

  async runEvidenceSearch(search: GuardedSearch): Promise<EvidenceSearchResult> {
    const budget = search.budget
    // §12: `allowRawEvidence` is re-checked HERE. The guard already refuses this
    // (§16), but the adapter does not rely on the guard having run — it holds
    // the budget, so it can check for itself. Two independent refusals at a
    // boundary is the correct number, matching the fake provider's behaviour.
    if (!budget.allowRawEvidence) {
      throw new McpTransportError("runEvidenceSearch", {
        category: "rejected",
        recoverable: false,
        message: "refusing raw evidence search: the budget does not allow raw evidence",
      })
    }

    const bounds = boundsFromBudget(budget, search.window)
    const query = boundedQuery(search.spl, bounds, search.decision, intentIdOf(search.spl))
    const raw = await this.#runQuery(query)

    // §12: clamped to BOTH caps; either may bind.
    const limit = Math.min(budget.maxRawEvents, budget.maxEvidenceSamples)
    const events = raw.rows.slice(0, limit)
    const totalEvents = raw.meta.totalEvents ?? events.length

    return {
      meta: this.#meta(raw.meta, search, events.length, totalEvents),
      events: events.map((event) => normalizeEvent(event)),
    }
  }

  // ── §24: one existing detection ───────────────────────────────────────────

  async lookupDetection(id: string): Promise<ExistingDetection | undefined> {
    // Detections are a knowledge-plane concern in this build (see
    // `KnowledgeProvider.lookupExistingDetections`). The evidence plane is not
    // asked to enumerate them, and inventing an MCP round-trip for it would add
    // a capability the backend does not have. Returning `undefined` is the
    // honest answer and matches the contract's optional return.
    void id
    return undefined
  }

  // ── internals ────────────────────────────────────────────────────────────

  async #runQuery(query: ReturnType<typeof boundedQuery>): Promise<RawQueryResult> {
    const raw = await this.#call("runBoundedQuery", () =>
      this.#transport.runBoundedQuery(query),
    )
    // §16: a response that arrived but is not interpretable is MALFORMED, not
    // an execution failure. The query may have run perfectly; we simply cannot
    // read the answer, and conflating the two would make the loop escalate a
    // stage for a reason that is not about the data.
    const parsed = parseRawQueryResult(raw)
    if (parsed === undefined) {
      throw new McpTransportError("runBoundedQuery", {
        category: "malformed",
        recoverable: false,
        message: "the bounded query response did not contain a readable row set",
      })
    }
    this.#lastExecution.set(query.intentId, parsed.meta)
    return parsed
  }

  /**
   * One place where a transport call is wrapped, classified and recorded (§16).
   *
   * Every method routes through here, so there is no path where a
   * transport-native error escapes to a caller.
   */
  async #call<T>(operation: string, fn: () => Promise<T>): Promise<T> {
    try {
      const result = await fn()
      this.#lastErrorCategory = undefined
      return result
    } catch (error) {
      const info = classifyMcpError(operation, error)
      this.#lastErrorCategory = info.category
      // §19: `classifyMcpError` already scrubs, and `McpTransportError` stores
      // only the scrubbed message. Nothing raw is retained here.
      throw new McpTransportError(operation, info, { cause: error })
    }
  }

  /**
   * The window discovery and profiling run over (TW-01).
   *
   * `#discoveryLookbackSeconds` was a REACH with no anchor, and `listSourcetypes`
   * turned it into `earliest=-<n>s latest=now` — where `now` is the SERVER's
   * wall clock. Against BOTSv1 that searched 2026 for an estate that ends in
   * 2016, returned nothing, and the `[]` was reported as "this index has no
   * sourcetypes". Anchoring at `estateWindow.latest` is what fixes it, and it is
   * the ONLY fix available: two instants leave nothing for a clock to decide.
   *
   * WITH NO `estateWindow` CONFIGURED THE ANCHOR IS WALL-CLOCK NOW, and that is
   * stated here rather than discovered later. For an estate being searched as it
   * is lived in, now is correct and this is a complete answer. For a historical
   * estate it is wrong, and the symptom is discovery returning nothing — which
   * is why `estateWindow` exists and why it has no default. Deriving the anchor
   * from `list_indexes` instead (the extent is right there, and TW-01 keeps it)
   * is a NAMED SEAM, deliberately not taken: the extent says when an index holds
   * data in aggregate, not which sourcetypes exist inside a chosen hour, so an
   * auto-anchor would look smarter than it is. Configuring the domain is the
   * honest answer until that is resolved.
   *
   * The cost bound is the ceiling alone — discovery is metadata, runs no hunt,
   * and holds no budget. It still cannot ask for more than 7 days.
   */
  /**
   * The window to profile one sourcetype over.
   *
   * ENDS AT THE SOURCETYPE'S LAST EVENT, not at the estate's latest. BOTSv1's
   * `WinEventLog` ends hours before the index's newest event (which is another
   * sourcetype), so a window anchored to the estate end contains no
   * `WinEventLog` rows; fieldsummary then returns nothing and the sourcetype
   * looks like it carries no fields.
   *
   * The width is the configured discovery lookback, clamped to the estate
   * domain. If the last-seen instant is unknown, the discovery window is the
   * honest fallback rather than an invented anchor.
   */
  async #profilingWindow(sourcetype: string, index: string): Promise<SearchWindow> {
    const key = `${index}\u0000${sourcetype}`
    let lastSeen = this.#sourcetypeLastSeen.get(key)
    if (lastSeen === undefined) {
      // One metadata query fills the cache; a failure here is the caller's to
      // surface from the profile call, not a reason to invent an anchor.
      try {
        await this.discoverSourcetypes(index)
      } catch {
        // fall through to the discovery window
      }
      lastSeen = this.#sourcetypeLastSeen.get(key)
    }
    const end = lastSeen ?? this.#estateWindow?.latest
    if (end === undefined || !Number.isFinite(Date.parse(end))) return this.#discoveryWindow()

    const endMs = Date.parse(end)
    const estateEarliest = this.#estateWindow
      ? Date.parse(this.#estateWindow.earliest)
      : Number.NEGATIVE_INFINITY
    const estateLatest = this.#estateWindow
      ? Date.parse(this.#estateWindow.latest)
      : Number.POSITIVE_INFINITY
    const latestMs = Math.min(endMs, estateLatest)
    const earliestMs = Math.max(
      latestMs - this.#discoveryLookbackSeconds * 1000,
      estateEarliest,
    )
    if (!(earliestMs < latestMs)) return this.#discoveryWindow()
    const resolved = trySearchWindow(
      new Date(earliestMs).toISOString(),
      new Date(latestMs).toISOString(),
    )
    return isRefusal(resolved) ? this.#discoveryWindow() : resolved
  }

  /** The windows of history before the newest one, newest first, inside the estate. */
  #historyWindows(): SearchWindow[] {
    const estate = this.#estateWindow
    if (estate === undefined || this.#discoveryHistoryWindows <= 0) return []
    const floor = Date.parse(estate.earliest)
    const windows: SearchWindow[] = []
    let latestMs = Date.parse(estate.latest)
    for (let step = 0; step < this.#discoveryHistoryWindows; step += 1) {
      const earliestMs = Math.max(latestMs - MAX_SEARCH_WINDOW_SECONDS * 1000, floor)
      if (!(earliestMs < latestMs)) break
      const resolved = trySearchWindow(new Date(earliestMs).toISOString(), new Date(latestMs).toISOString())
      if (!isRefusal(resolved)) windows.push(resolved)
      latestMs = earliestMs
    }
    return windows
  }

  #discoveryWindow(): SearchWindow {
    const resolved = windowFromLookback(
      this.#discoveryLookbackSeconds,
      { estateWindow: this.#estateWindow },
      DISCOVERY_COST_BOUND,
    )
    if (isRefusal(resolved)) {
      throw new McpTransportError("discoverSourcetypes", {
        category: "rejected",
        recoverable: false,
        message:
          `cannot resolve a discovery window over the configured estate: ${resolved.refusal}. ` +
          `Check the estateWindow bounds.`,
      })
    }
    return resolved
  }

  /**
   * TW-03: refuse a configured estate window that no discovered index intersects.
   *
   * VALIDATION, NOT SUBSTITUTION. The configured domain is authoritative — this
   * never changes it, and a successful check never claims the search saw all the
   * data. It refuses only the one case that is unambiguously a misconfiguration:
   * the operator says the estate is August 2016, every index that reports an
   * extent says 2026, and neither statement can be reconciled. Proceeding there
   * would run searches that return nothing for a reason no downstream reader
   * could name.
   *
   * THREE THINGS IT DELIBERATELY DOES NOT DO. It does not refuse when NO index
   * reports an extent — that is `extent-unknown`, and refusing an estate because
   * its metadata is thin is exactly the "blindness read as emptiness" failure.
   * It does not refuse on PARTIAL overlap: an overlap check says only "these
   * intervals intersect", never "the search will see all the data", and treating
   * the stronger claim as established is the error §10 forbids. And it does not
   * refuse when ONE index disagrees while another agrees — a stale or
   * low-traffic index inside a correct domain is ordinary, not a defect.
   */
  #assertEstateWindowIntersects(indexes: readonly LiveIndex[]): void {
    const configured = this.#estateWindow
    if (configured === undefined) return
    const domain = trySearchWindow(configured.earliest, configured.latest)
    if (isRefusal(domain)) {
      throw new McpTransportError("discoverIndexes", {
        category: "rejected",
        recoverable: false,
        message: `the configured estateWindow is not a usable interval: ${domain.refusal}`,
      })
    }

    const withExtent = indexes.filter(
      (index) => index.earliest !== undefined && index.latest !== undefined,
    )
    if (withExtent.length === 0) return

    const overlaps = withExtent.some((index) => {
      // The extent's `latest` is the timestamp of the LAST EVENT, so it is
      // inclusive where our interval is exclusive — the same +1s correction the
      // domain needs, applied here so that an index whose final second is the
      // domain's first is not read as disjoint.
      const extent = estateWindowFromExtent(index.earliest!, index.latest!)
      return !isRefusal(extent) && windowsIntersect(domain, extent)
    })
    if (overlaps) return

    const observed = withExtent
      .map((index) => `${index.name}: [${index.earliest} , ${index.latest}]`)
      .join("; ")
    throw new McpTransportError("discoverIndexes", {
      category: "rejected",
      recoverable: false,
      message:
        `the configured estateWindow [${configured.earliest} , ${configured.latest}) ` +
        `does not intersect any discovered index (${observed}); ` +
        `searches over it could not return data, so neither window is used`,
    })
  }

  #meta(
    raw: ExecutionMeta,
    search: GuardedSearch,
    returnedRows: number,
    totalEvents: number,
  ): SearchResultMeta {
    const meta: SearchResultMeta = {
      totalEvents,
      returnedRows,
      executedSpl: search.spl,
      // TW-01: the window that RAN, recorded beside the SPL that ran. A reader
      // compares this with the window the request stated; before this field
      // there was nothing to compare, which is how a backtest could search one
      // period and report another.
      window: search.window,
      outcome: outcomeOf(raw.status),
    }
    // §13: only attach what the backend actually reported. `scannedBytes`
    // stays absent when unknown rather than being estimated from row counts.
    if (raw.scannedBytes !== undefined) meta.scannedBytes = raw.scannedBytes
    if (raw.elapsedMs !== undefined) meta.elapsedMs = raw.elapsedMs
    // TASK 1.5: the backend's count from before the budget's cap, carried
    // separately from `returnedRows`. Only when the backend reported one.
    if (raw.totalRows !== undefined) meta.preCapRows = raw.totalRows
    return meta
  }

  #dedupeSourcetypes(entries: readonly LiveSourcetype[]): readonly LiveSourcetype[] {
    const byKey = new Map<string, LiveSourcetype>()
    for (const entry of entries) {
      const key = `${entry.index}\u0000${entry.name}`
      const existing = byKey.get(key)
      // Keep the larger count: the same sourcetype seen under two scopes is
      // better described by the scope that saw more of it.
      if (existing === undefined || entry.eventCount > existing.eventCount) {
        byKey.set(key, entry)
      }
    }
    return [...byKey.values()].slice(0, this.#maxSourcetypes)
  }
}

/**
 * The cost bound discovery resolves under: the ceiling, and nothing else.
 *
 * Discovery is metadata, it runs no hunt, and it is not the transport's budget
 * holder — so there is no `maxLookbackSeconds` for the operator to have set. The
 * hard limit still applies, because it applies to every window this repository
 * runs.
 */
const DISCOVERY_COST_BOUND: CostBound = { maxLookbackSeconds: MAX_SEARCH_WINDOW_SECONDS }

/**
 * The transport's status, carried up into the provider's outcome vocabulary.
 *
 * ONE-TO-ONE, with no case folded into another. `no-data` stays `no-data` —
 * never `complete`, and never `insufficient-environment`: an estate that holds
 * the field but recorded no event carrying it inside this window has answered
 * the question, and "this window saw nothing" is a different statement from
 * "this estate cannot answer that". Only a caller holding knowledge the provider
 * does not (which fields the concept actually requires, and whether the estate
 * offers them at all) can say the second, which is why
 * `insufficient-environment` is caller-recorded.
 */
function outcomeOf(status: ExecutionMeta["status"]): SearchOutcome {
  switch (status) {
    case "complete":
    case "no-data":
    case "partial":
    case "search-failed":
      return status
    default:
      // Absent or unrecognized. NOT `complete` — that was defect D8, where a
      // status nobody set read as success.
      return "unknown"
  }
}

// ── normalization helpers ───────────────────────────────────────────────────

/**
 * §16: read a transport response into `RawQueryResult`, or `undefined` when it
 * is not shaped like one.
 *
 * The transport returns `unknown` precisely so this function must exist. A
 * caller that wants a value from the response has to come through here, which
 * is what keeps an MCP wire type from travelling upward (§1).
 */
export function parseRawQueryResult(value: unknown): RawQueryResult | undefined {
  if (value === null || typeof value !== "object") return undefined
  const candidate = value as {
    rows?: unknown
    columns?: unknown
    meta?: unknown
  }
  if (!Array.isArray(candidate.rows)) return undefined

  const rows: RawRow[] = []
  for (const row of candidate.rows) {
    if (row === null || typeof row !== "object") return undefined
    const normalized: Record<string, string | number> = {}
    for (const [key, cell] of Object.entries(row as Record<string, unknown>)) {
      // Splunk returns everything as strings; a normalized MCP server may have
      // parsed numbers already. Anything else (nested objects, null) cannot be
      // rendered in a domain row, so it becomes its string form rather than
      // being silently dropped — a dropped column reads as a missing field.
      if (typeof cell === "string" || typeof cell === "number") normalized[key] = cell
      else if (cell === null || cell === undefined) normalized[key] = ""
      else normalized[key] = JSON.stringify(cell)
    }
    rows.push(normalized)
  }

  const meta = parseExecutionMeta(candidate.meta)
  const result: RawQueryResult = { rows, meta }
  if (Array.isArray(candidate.columns)) {
    result.columns = candidate.columns.filter((column): column is string => typeof column === "string")
  }
  return result
}

export function parseExecutionMeta(value: unknown): ExecutionMeta {
  if (value === null || typeof value !== "object") return { status: "unknown" }
  const raw = value as Record<string, unknown>
  const meta: ExecutionMeta = {}
  const totalRows = numericOrUndefined(raw["totalRows"])
  const totalEvents = numericOrUndefined(raw["totalEvents"])
  const scannedBytes = numericOrUndefined(raw["scannedBytes"])
  const elapsedMs = numericOrUndefined(raw["elapsedMs"])
  if (totalRows !== undefined) meta.totalRows = totalRows
  if (totalEvents !== undefined) meta.totalEvents = totalEvents
  // §13: assigned ONLY when the backend reported it. Estimating bytes from row
  // counts here would be inventing a cost figure, which §13 forbids.
  if (scannedBytes !== undefined) meta.scannedBytes = scannedBytes
  if (elapsedMs !== undefined) meta.elapsedMs = elapsedMs
  if (typeof raw["status"] === "string") {
    const status = raw["status"]
    meta.status =
      status === "complete" ||
      status === "no-data" ||
      status === "partial" ||
      status === "search-failed"
        ? status
        : "unknown"
  } else {
    meta.status = "unknown"
  }
  if (Array.isArray(raw["warnings"])) {
    // §19: warnings are backend prose and are scrubbed, because a Splunk warning
    // can echo the search string, and the search string can carry a token if a
    // caller built it badly.
    meta.warnings = raw["warnings"]
      .filter((warning): warning is string => typeof warning === "string")
      .map(scrubMessage)
      .slice(0, 10)
  }
  return meta
}

function normalizeRow(row: RawRow): Readonly<Record<string, string | number>> {
  return { ...row }
}

/**
 * §12: raw events, with nothing added.
 *
 * Deliberately not reordering or filtering: an evidence search is already
 * narrowed by entities and a bounded window, and an adapter that "helpfully"
 * reorders would make the result depend on the adapter rather than on the
 * query. The fake provider sorts most-recent-first because it is standing in
 * for an engine that does; a live adapter receives an order from the engine and
 * must preserve it.
 */
function normalizeEvent(row: RawRow): Readonly<Record<string, string>> {
  const event: Record<string, string> = {}
  for (const [key, value] of Object.entries(row)) {
    event[key] = typeof value === "string" ? value : String(value)
  }
  return event
}

function columnsOf(rows: readonly RawRow[]): readonly string[] {
  const first = rows[0]
  return first === undefined ? [] : Object.keys(first)
}

function numeric(value: string | number | undefined): number {
  if (typeof value === "number") return Number.isFinite(value) ? value : 0
  if (value === undefined) return 0
  const parsed = Number(value)
  return Number.isFinite(parsed) ? parsed : 0
}

function numericOrUndefined(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isFinite(value)) return value
  if (typeof value === "string" && value.trim().length > 0) {
    const parsed = Number(value)
    if (Number.isFinite(parsed)) return parsed
  }
  return undefined
}

function clamp01(value: number): number {
  if (!Number.isFinite(value)) return 0
  return Math.min(1, Math.max(0, value))
}

/** Read back the index a guarded search names, for estimate refusal. */
export function extractIndex(spl: string): string | undefined {
  const match = /(?:^|\s)index\s*=\s*("([^"]+)"|'([^']+)'|([^\s|]+))/i.exec(spl)
  return match?.[2] ?? match?.[3] ?? match?.[4]
}

/**
 * A stable id for execution-metadata correlation.
 *
 * The `GuardedSearch` contract carries no intent id — it is a transport-shaped
 * type and adding one would widen a contract the offline path shares. So the
 * adapter derives a key from the SPL itself: the same query correlates, and
 * nothing is invented that claims to be an intent.
 */
function intentIdOf(spl: string): string {
  let hash = 0
  for (let index = 0; index < spl.length; index += 1) {
    hash = (hash * 31 + spl.charCodeAt(index)) | 0
  }
  return `spl-${(hash >>> 0).toString(16)}`
}

/** §17: re-exported so a caller can recognize cancellation without importing mcp/. */
export { HuntCancelledError }
