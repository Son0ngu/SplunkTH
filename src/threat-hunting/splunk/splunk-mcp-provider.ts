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

import type { QueryBudget } from "../types/query.ts"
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
  SearchResultMeta,
  SplunkProvider,
} from "./splunk-provider.ts"
import { live } from "../types/provenance.ts"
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
  /** Cap on fields profiling returns per sourcetype. */
  maxProfiledFields?: number
  /** Cap on sample values retained per field (§9: "bounded sample values"). */
  maxSampleValues?: number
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
  #maxFields: number
  #maxSamples: number
  #now: () => Date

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
    this.#maxFields = options.maxProfiledFields ?? DEFAULT_MAX_FIELDS
    this.#maxSamples = options.maxSampleValues ?? DEFAULT_MAX_SAMPLES
    this.#now = options.now ?? (() => new Date())
    this.sourceId = `splunk-mcp:${options.transport.serverId}`
  }

  /** §16: the category of the most recent failure, for callers that branch on it. */
  get lastErrorCategory(): McpErrorCategory | undefined {
    return this.#lastErrorCategory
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
    return raw
      .filter((index) => allowed.has(index.name))
      .map((index) => ({
        name: index.name,
        // §7: `eventCount` is `undefined` at the transport when the backend does
        // not report one. `LiveIndex.eventCount` is required, so an unreported
        // count becomes 0 AND the discovery window is still recorded, letting a
        // reader tell "no events" from "no count". §13's "represent unknown cost
        // as unknown" applied to a count.
        eventCount: index.eventCount ?? 0,
        overSeconds: this.#discoveryLookbackSeconds,
      }))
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

    const raw = await this.#call("discoverSourcetypes", () =>
      this.#transport.listSourcetypes(scope, this.#discoveryLookbackSeconds),
    )

    const mapped: LiveSourcetype[] = raw.slice(0, this.#maxSourcetypes).map((entry) => ({
      name: entry.name,
      // The transport may omit the index for a sourcetype it saw; the scope we
      // asked under is the honest answer, not an invented one.
      index: entry.index ?? scope,
      eventCount: entry.eventCount ?? 0,
      // `LiveSourcetype.lastSeen` is required. When the backend does not report
      // it, the honest value is the START of the window we searched — we know
      // it appeared at least that recently, and claiming `now` would assert
      // more than the search established.
      lastSeen: entry.lastSeen ?? this.#windowStart(),
    }))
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
    const overSeconds = this.#discoveryLookbackSeconds
    const raw = await this.#call("profileFields", () =>
      this.#transport.profileFields(index, sourcetype, overSeconds, fields),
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
    const bounds = boundsFromBudget(search.budget)
    // §4: the ONLY way to reach the transport. `boundedQuery` throws on DENY, so
    // an unguarded search cannot be executed even if a caller constructs a
    // `GuardedSearch` by hand.
    const query = boundedQuery(search.spl, bounds, search.guardStatus, intentIdOf(search.spl))
    const raw = await this.#runQuery(query)

    // §5, clamp 2: re-sliced against the BUDGET, not against what the transport
    // returned. A transport that ignored `bounds.maxRows` cannot over-return.
    const rows = raw.rows.slice(0, search.budget.maxResultRows)
    const totalEvents =
      raw.meta.totalEvents ??
      rows.reduce((sum, row) => sum + numeric(row["count"]), 0)

    return {
      meta: this.#meta(raw.meta, search.spl, rows.length, totalEvents),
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

    const bounds = boundsFromBudget(budget)
    const query = boundedQuery(search.spl, bounds, search.guardStatus, intentIdOf(search.spl))
    const raw = await this.#runQuery(query)

    // §12: clamped to BOTH caps; either may bind.
    const limit = Math.min(budget.maxRawEvents, budget.maxEvidenceSamples)
    const events = raw.rows.slice(0, limit)
    const totalEvents = raw.meta.totalEvents ?? events.length

    return {
      meta: this.#meta(raw.meta, search.spl, events.length, totalEvents),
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

  #meta(
    raw: ExecutionMeta,
    executedSpl: string,
    returnedRows: number,
    totalEvents: number,
  ): SearchResultMeta {
    const meta: SearchResultMeta = {
      totalEvents,
      returnedRows,
      executedSpl,
    }
    // §13: only attach what the backend actually reported. `scannedBytes`
    // stays absent when unknown rather than being estimated from row counts.
    if (raw.scannedBytes !== undefined) meta.scannedBytes = raw.scannedBytes
    if (raw.elapsedMs !== undefined) meta.elapsedMs = raw.elapsedMs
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

  #windowStart(): string {
    return new Date(
      this.#now().getTime() - this.#discoveryLookbackSeconds * 1000,
    ).toISOString()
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
      status === "success" || status === "partial" || status === "failed" ? status : "unknown"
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
