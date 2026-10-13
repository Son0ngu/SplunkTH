/**
 * The MCP transport boundary — brief §3, §21, §23 (TH6A).
 *
 * WHY THIS FILE EXISTS, AND WHY IT IS SHAPED THIS WAY
 *
 * §21 of the TH6A brief: "Before coding against the MCP server: inspect the
 * available Splunk MCP tool schemas. Do not assume method names."
 *
 * What that inspection found is recorded in `docs/threat-hunting/MCP-ADAPTER.md`,
 * and the finding is the reason this interface looks the way it does. Every
 * plausible Splunk MCP surface — the archived community server and the official
 * Splunkbase app alike — exposes ONE generic search tool that takes raw SPL:
 *
 *     search_splunk(search_query: string, earliest_time?, latest_time?, max_results?)
 *
 * None of them exposes "profile this sourcetype's fields" or "run this
 * aggregate" as a distinct bounded operation. So the adapter must COMPILE SPL
 * and hand it to a generic search tool, which means the adapter itself holds a
 * capability equivalent to `search(spl)`.
 *
 * §2 forbids that capability being reachable. §23 asks for a regression proving
 * `SplunkMCPProvider.runRaw("index=* ...")` is not available to tool code. The
 * design conclusion is that the MCP transport must be injected as a NARROW
 * interface whose methods are named after the BOUNDED OPERATION rather than
 * after the MCP tool. `runRaw(spl)` then cannot exist — not "is undocumented",
 * not "throws", but is not expressible — because no method accepts arbitrary
 * SPL as its subject.
 *
 * WHAT THIS BUYS
 *
 * The generic-MCP hazard is confined to ONE method, `runBoundedQuery`, and that
 * method:
 *
 *   - accepts only a `BoundedQuery`, a type that carries the guard decision that
 *     authorised it (see `boundedQuery` below — the sole constructor);
 *   - accepts only a `QueryBounds` clamped to the harness budget, not the
 *     server's capability;
 *   - returns `unknown`, forcing normalization to happen in the adapter rather
 *     than letting an MCP wire type travel upward.
 *
 * NO MCP WIRE TYPE ESCAPES THIS DIRECTORY. `runBoundedQuery` returning `unknown`
 * is what enforces that: there is no exported type for a response, so a caller
 * cannot name one.
 */

import type { GuardDecision, QueryBudget, SearchWindow } from "../../types/query.ts"

/**
 * The bounds a live query may run under (§5).
 *
 * These are the HARNESS's numbers, derived from `QueryBudget`, and they are
 * passed to the transport as an instruction the adapter has already honoured.
 * The transport does not decide them.
 */
export interface QueryBounds {
  /** Hard cap on rows the transport may return. */
  maxRows: number
  /** Hard cap on raw events the transport may return. */
  maxEvents: number
  /**
   * Whether an all-index query is permitted. `false` means the transport must
   * refuse rather than rely on the adapter having narrowed the search.
   */
  allowAllIndexes: boolean
  /** Absolute lookback ceiling in seconds. */
  /**
   * TW-01: the INTERVAL this query runs over — two instants, not a reach.
   *
   * `maxLookbackSeconds` above says how much history the harness will pay to
   * look at; this says WHICH history, which is a different question and the one
   * that was unanswered before TW-01. It travels as epoch seconds in the job
   * parameters, so a reader of the ledger can compare the recorded window with
   * the executed one and find them equal.
   */
  window: SearchWindow
  /**
   * Kept as the budget's stated reach. The window above is authoritative for
   * what runs; this is what the operator said they would pay, and a reader who
   * wants to know whether a search was expensive needs both.
   */
  maxLookbackSeconds: number
}


/**
 * A query that has been through the guard AND had its bounds derived from the
 * budget (§4, §5).
 *
 * ONLY `boundedQuery` CONSTRUCTS ONE. That is the §4/§23 type distinction: a
 * caller cannot reach the transport with SPL that no guard approved, because
 * the only way to make the parameter is to supply a `GuardDecision` proving it.
 *
 * The `guardStatus` is `"ALLOW" | "REWRITE_REQUIRED"` and never `"DENY"`,
 * because `boundedQuery` throws on DENY. So the type carries a positive proof
 * of authorisation rather than a claim about one — the same pattern the offline
 * `GuardedSearch` uses, repeated here because the transport is a separate
 * boundary and a type is only as good as its constructor.
 */
export interface BoundedQuery {
  /** SPL after any guard rewrite. This is what executes. */
  readonly spl: string
  readonly bounds: QueryBounds
  /**
   * TW-01: the interval this query runs over, resolved before the query was
   * minted. It is the SAME value `bounds.window` carries, and it is reachable
   * here so the transport can send it as job parameters without reaching into
   * `bounds` — and so a reader of the ledger sees the window and the SPL's own
   * time terms described by one object.
   */
  readonly window: SearchWindow
  /** The guard's verdict, retained for the ledger (§14). */
  readonly guardStatus: "ALLOW" | "REWRITE_REQUIRED"
  /** The intent this came from, for execution metadata correlation (§13). */
  readonly intentId: string
}

/** Thrown by `boundedQuery` when handed a DENY, same as `HuntOrchestrator.execute`. */
export class UnguardedQueryError extends Error {
  override readonly name = "UnguardedQueryError"
}

/**
 * Derive bounds from the budget, and mint the query.
 *
 * The budget is authoritative (§5): "If the server accepts a larger query: the
 * harness still rejects it." So `maxLookbackSeconds` here is the budget's, NOT
 * the server's, and a query asking for more is clamped rather than passed
 * through to be refused by the backend — clamping fails safe and keeps the
 * ledger honest about what actually ran.
 *
 * The third argument is the `GuardDecision` ITSELF, not a status string. The
 * doc above has always claimed the decision was required; until TW-01 the
 * signature took `"ALLOW" | "REWRITE_REQUIRED" | "DENY"`, so a caller could pass
 * `"ALLOW"` with no evaluation behind it and the claim was an aspiration. Taking
 * the decision makes it a fact: a DENY throws here rather than being expressible,
 * and there is no spelling of this call that skips the guard.
 *
 * TW-01: the window rides in on `bounds` rather than as a fifth parameter,
 * because `QueryBounds.window` is required — so there is no spelling of this
 * call that omits the interval either. The returned query copies it to its own
 * field so the transport reads the interval without descending into `bounds`.
 */
export function boundedQuery(
  spl: string,
  bounds: QueryBounds,
  decision: GuardDecision,
  intentId: string,
): BoundedQuery {
  if (decision.status === "DENY") {
    throw new UnguardedQueryError(
      `refusing to construct an executable query from a DENIED guard decision (intent ${intentId}): ` +
        `${decision.reasons.map((reason) => reason.code).join(", ") || "no reason recorded"}`,
    )
  }
  if (spl.trim().length === 0) {
    throw new UnguardedQueryError(`refusing to construct an executable query with empty SPL (intent ${intentId})`)
  }
  return { spl, bounds, window: bounds.window, guardStatus: decision.status, intentId }
}

/** Bounds derived from the harness budget. The one place the mapping lives. */
export function boundsFromBudget(budget: QueryBudget, window: SearchWindow): QueryBounds {
  return {
    maxRows: budget.maxResultRows,
    maxEvents: Math.min(budget.maxRawEvents, budget.maxEvidenceSamples),
    allowAllIndexes: budget.allowAllIndexes,
    window,
    maxLookbackSeconds: budget.maxLookbackSeconds,
  }
}


/**
 * One row of a bounded query result, as the transport reports it.
 *
 * Deliberately loose: Splunk returns everything as strings, and a transport
 * that coerced would be inventing types the backend did not state. `number` is
 * allowed because a normalized MCP server may already have parsed counts.
 */
export type RawRow = Readonly<Record<string, string | number>>

/**
 * What a bounded query returned, still in transport vocabulary.
 *
 * `rows` is the ONLY payload. There is no `job` field, no `sid`, no raw job
 * object — §11: "Do not leak MCP job objects into EvidenceAnalyzer." Execution
 * metadata is flattened into the domain-shaped `ExecutionMeta` below, so a
 * transport that gains a new job field cannot leak it upward by accident.
 */
export interface RawQueryResult {
  rows: readonly RawRow[]
  /** Columns in order, when the transport reports them. */
  columns?: readonly string[]
  meta: ExecutionMeta
}

/**
 * §13: job/cost telemetry, flattened.
 *
 * Every field is optional except the counts, and `scannedBytes` is optional on
 * purpose: §13 says "Do NOT invent byte-scan estimates when unavailable.
 * Represent unknown cost as unknown." A transport that cannot report bytes
 * leaves it `undefined`, and downstream must render that as unknown rather than
 * as zero.
 */
export interface ExecutionMeta {
  /** Rows the backend says the search produced, before any cap. */
  totalRows?: number
  /** Raw events matched, when the backend distinguishes this from rows. */
  totalEvents?: number
  /** Bytes scanned, ONLY when the backend actually reported it. */
  scannedBytes?: number
  /** Wall time the backend reported. */
  elapsedMs?: number
  /**
   * What the backend says happened (TW-01, defect D8).
   *
   * FIVE OUTCOMES, AND `complete` NAMED SEPARATELY FROM `no-data` IS THE WHOLE
   * POINT. This used to be the literal `"success"` at the one place that set it,
   * so a search that ran and matched nothing, a search whose response was never
   * a search result, and a search that genuinely returned rows all arrived
   * downstream as the same word — and §28's rule that blindness is not emptiness
   * had nothing to read. `"success"` is deliberately NOT a member: it was the
   * value that meant "we did not check".
   *
   *   - `complete`  — ran over this window and returned rows.
   *   - `no-data`   — ran over this window and matched nothing.
   *   - `partial`   — ran, results truncated or incomplete.
   *   - `search-failed` — never completed. Never reported as `no-data`.
   *   - `unknown`   — the transport cannot say. NOT a synonym for success.
   *
   * The transport only ever produces the last four from evidence; `search-failed`
   * is what a caller records when it catches a failed call, which is why it must
   * be nameable here even though a transport failure is a throw rather than a
   * return value.
   */
  status?: "complete" | "no-data" | "partial" | "search-failed" | "unknown"
  /** Backend warnings. Never event content. */
  warnings?: readonly string[]
}

/**
 * THE TRANSPORT.
 *
 * Nine methods, each a bounded question. There is no `runRaw`, no `search(spl)`,
 * no `callTool(name, args)`. An adapter cannot express "run this arbitrary SPL"
 * because no method's subject is arbitrary SPL.
 *
 * Implementations normalize their backend's dialect into these shapes. An
 * implementation is free to be a thin wrapper over a generic MCP search tool
 * internally — that is precisely where the generic capability is allowed to
 * live (§3) — but it cannot widen this interface to expose it.
 */
export interface SplunkMCPTransport {
  /** Identifies the backing server, for provenance. Never a credential. */
  readonly serverId: string

  /** §7: indexes that exist. */
  listIndexes(): Promise<readonly RawIndex[]>

  /**
   * §8: sourcetypes present within an EXPLICIT index scope and time window.
   *
   * TW-01: the second parameter is a resolved `SearchWindow`, not a reach in
   * seconds. A reach has to be anchored somewhere, and the only anchor a number
   * can supply is wall-clock present — which is how this call came to search
   * 2026 for a 2016 estate and report `[]`. Two instants leave nothing to
   * anchor, so the ambiguity is not expressible at this boundary.
   */
  listSourcetypes(index: string, window: SearchWindow): Promise<readonly RawSourcetype[]>

  /**
   * §9: field metadata for one sourcetype, from a cheap aggregation rather than
   * by pulling events.
   *
   * `fields` narrows the question when the adapter already knows what it wants;
   * an empty list means "whatever the backend can enumerate cheaply".
   */
  profileFields(
    index: string,
    sourcetype: string,
    window: SearchWindow,
    fields: readonly string[],
  ): Promise<readonly RawFieldProfile[]>

  /**
   * Run a guarded, bounded query.
   *
   * THE ONE GENERIC METHOD. It exists because aggregations and raw retrieval
   * cannot be expressed structurally without reimplementing SPL — the same
   * reason the offline `SplunkProvider` takes `GuardedSearch`. It is not an
   * escape hatch: the parameter cannot be constructed without a guard decision.
   *
   * Returns `unknown` so that no response type escapes this module (§1).
   */
  runBoundedQuery(query: BoundedQuery, signal?: AbortSignal): Promise<unknown>

  /** §16: health, so an auth or connection failure is distinguishable from an empty result. */
  ping(signal?: AbortSignal): Promise<void>
}

/** An index as a transport reports it. Normalized by the adapter. */
export interface RawIndex {
  name: string
  /** `undefined` when the backend does not report a count — never invented. */
  eventCount?: number
  earliest?: string
  latest?: string
}

/** A sourcetype as a transport reports it. */
export interface RawSourcetype {
  name: string
  index?: string
  eventCount?: number
  lastSeen?: string
}

/**
 * §9, §10: a field as a transport reports it.
 *
 * `coverage` and `population` are BOTH required when coverage is claimed,
 * because §10 forbids reporting "98% coverage" without knowing the denominator.
 * A backend that reports only a fraction must also say over how many events.
 */
export interface RawFieldProfile {
  name: string
  type?: string
  /** Events carrying the field, as the backend counted them. */
  presentCount?: number
  /** Events the count was taken over. The DENOMINATOR. */
  population?: number
  /** Pre-computed coverage, when the backend states one directly. */
  coverage?: number
  sampleValues?: readonly string[]
}
