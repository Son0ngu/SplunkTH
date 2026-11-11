/**
 * `SplunkProvider` — the evidence plane contract (brief §8).
 *
 * §8 IS A LIST OF THINGS THIS INTERFACE MAY NOT HAVE
 *
 * "Do NOT implement a generic `search(spl: string)` as the model-facing
 * capability."
 *
 * That is the single most important sentence in the brief for this file. A
 * generic `search(spl)` is a capability to run ARBITRARY code against the
 * enterprise's data — it makes the query guard (§16), the budget (§15) and the
 * whole intent-before-SPL ordering (§12) optional, because a caller holding
 * `search(spl)` never needs any of them. Every method below is therefore a
 * TYPED question with a bounded answer, and there is no escape hatch:
 *
 *   discoverIndexes        — what indexes exist
 *   discoverSourcetypes    — what sourcetypes exist
 *   profileFields          — what fields exist, with coverage and samples
 *   estimateSearch         — what a query would cost, WITHOUT running it
 *   runAggregateSearch     — counts and distributions
 *   runEvidenceSearch      — a bounded number of raw events
 *   lookupDetection        — one existing detection, by id
 *
 * `runAggregateSearch` and `runEvidenceSearch` DO take SPL, because
 * aggregations and raw retrieval cannot be expressed structurally without
 * reimplementing SPL. That is not the escape hatch it looks like: both take a
 * `GuardedSearch`, a type that cannot be constructed without a guard decision,
 * and both clamp their output to the budget they are handed. A caller cannot
 * reach these methods with unguarded SPL.
 */

import type { GuardDecision, QueryBudget, SearchWindow } from "../types/query.ts"
import type {
  ExistingDetection,
  FieldProfile,
  LiveIndex,
  LiveSourcetype,
} from "../types/telemetry.ts"

/**
 * SPL that has been through the guard (§16).
 *
 * The brand exists so a refused query cannot be *expressed* as an executable
 * search: `"DENY"` is not a member of `guardStatus`.
 *
 * IT NOW CARRIES THE DECISION, NOT A CLAIM ABOUT ONE. Until TW-01 the third
 * argument to `guardedSearch` was a bare `"ALLOW" | "REWRITE_REQUIRED"`, which
 * meant a caller could assert `"ALLOW"` with nothing behind it — the hole this
 * comment used to describe honestly and could not close ("asserting one
 * compiles. That is exactly what GUARD-01 was, at three sites in the model-facing
 * tool module"). Taking the `GuardDecision` itself closes it: there is no way to
 * mint a `GuardedSearch` without having evaluated a guard, and a DENY throws.
 *
 * That is why every call site got SHORTER and not longer — they all already held
 * a decision and hand-narrowed it to a status string first, which was the
 * discipline the type could not enforce and now does not need to.
 */
export interface GuardedSearch {
  readonly spl: string
  /** The budget this search was authorised under. Enforced on the result. */
  readonly budget: QueryBudget
  /**
   * TW-01: the interval this search runs over, resolved before the guard saw it.
   *
   * REQUIRED, AND THAT IS THE POINT. A `GuardedSearch` is the repo's proof that a
   * query was authorised; a proof that says nothing about WHEN it looks is the
   * hole TW-01 was opened to close. Before this field, a caller could hand the
   * provider SPL naming one interval, hold a budget naming another, and the
   * provider had no third value to check them against — which is how a live
   * search came to run over 2026 against an estate that ends in 2016.
   */
  readonly window: SearchWindow
  /** The guard decision that produced it, retained for the ledger. */
  readonly decision: GuardDecision
  /** The decision's status, for readers that only need the verdict. */
  readonly guardStatus: "ALLOW" | "REWRITE_REQUIRED"
}

/** Thrown when SPL is offered for execution under a decision that refused it. */
export class GuardedSearchRefused extends Error {
  override readonly name = "GuardedSearchRefused"
}

export function guardedSearch(
  spl: string,
  budget: QueryBudget,
  decision: GuardDecision,
  window: SearchWindow,
): GuardedSearch {
  if (decision.status === "DENY") {
    throw new GuardedSearchRefused(
      `refusing to construct an executable search from a DENIED decision: ` +
        `${decision.reasons.map((reason) => reason.code).join(", ") || "no reason recorded"}`,
    )
  }
  return { spl, budget, window, decision, guardStatus: decision.status }
}

/**
 * What a search did, as distinct from what it returned (TW-01, defect D8).
 *
 * SIX OUTCOMES. The repo had one — a search either returned rows or threw — so
 * "this rule did not fire in this window" and "this search never ran" were the
 * same observation to every caller downstream. §28's rule that blindness is not
 * emptiness needs a name to point at, and this is it.
 *
 *   - `complete`  — ran over THIS window and returned rows.
 *   - `no-data`   — ran over THIS window and matched nothing.
 *   - `partial`   — ran, results truncated or incomplete.
 *   - `search-failed` — never completed. NEVER reported as `no-data`.
 *   - `insufficient-environment` — ran, but the estate lacks what the query needs.
 *   - `unknown`   — the transport could not tell. A SIXTH value, added because the
 *     alternative is worse: mapping "we could not read the response" onto any of
 *     the five above asserts something we do not know, and `complete` is exactly
 *     the assertion this type exists to stop being free.
 *
 * `search-failed` and `insufficient-environment` are CALLER-RECORDED: a
 * transport failure throws, and a caller that catches one records it rather than
 * substituting an empty row set, which is the substitution that turns a blind
 * search into a confident negative. The provider produces the rest from the
 * transport's own evidence and never guesses.
 */
export type SearchOutcome =
  | "complete"
  | "no-data"
  | "partial"
  | "search-failed"
  | "insufficient-environment"
  | "unknown"

/**
 * TW-08 (§28): does this run ACCOUNT FOR an empty result — may it be recorded
 * as a NEGATIVE?
 *
 * TW-07 asked this of the outcome alone and answered "`no-data` is the only
 * outcome that answers yes". That was wrong, and the mistake is a UNIT mistake:
 * `SearchOutcome` is derived from the transport's `Results: N` line
 * (`classifySearchOutcome`), and `N` counts ROWS. `complete` therefore means
 * "at least one row came back" — it says nothing about whether any EVENT
 * matched. A bare `| stats count` over a window with nothing in it returns
 * exactly one row, `{count: 0}`, and Splunk reports `Results: 1` — so `complete`
 * and zero matched events are not a contradiction at all. They are the ordinary
 * shape of a completed search that found nothing.
 *
 * So the question needs the SHAPE as well as the outcome, and the shape is
 * `rowsInHand` — the rows that actually reached the reduction:
 *
 *   - `no-data` — the transport reported zero rows. Accounted for, whatever
 *     arrived (nothing can have).
 *   - `complete` WITH rows in hand — a summary row reporting zero events. The
 *     search completed and the estate matched nothing. Accounted for.
 *   - `complete` with NO rows — the transport reported rows and none arrived.
 *     NOT accounted for: this is the one case TW-07's reasoning was right about,
 *     and it survives here as the `rowsInHand > 0` requirement rather than as a
 *     blanket exclusion of `complete`.
 *   - `partial` — the server said the set was clipped. The rows we never read
 *     are exactly what a negative would have to account for.
 *   - `search-failed` — the search never completed. §28: never reported as
 *     `no-data`.
 *   - `insufficient-environment` — the search ran, but the estate lacks what
 *     the query needs. A hunt settles `insufficient-environment`, never
 *     `refuted`: "we could not look" is not "we looked and saw nothing".
 *   - `unknown` — the response could not be read as a search result. No
 *     preamble, no claim.
 *
 * THE RULE LIVES HERE, beside the type it is about, and not in the reducer that
 * first needed it: the baseline profiler, the evidence ledger and the analyzer
 * all ask the same question, and they sit in layers that may not import each
 * other. A per-layer copy is how the answer drifts.
 *
 * NOT a type predicate, unlike its predecessor: the answer no longer depends on
 * the outcome alone, so there is no union for the outcome to narrow to. A caller
 * that indexes a per-outcome table must guard `outcome === "no-data"` itself.
 */
export function accountsForEmptyResult(outcome: SearchOutcome, rowsInHand: number): boolean {
  if (outcome === "no-data") return true
  if (outcome === "complete") return rowsInHand > 0
  return false
}

/** What a search cost and returned, before reduction (§19). */
export interface SearchResultMeta {
  totalEvents: number
  returnedRows: number
  /**
   * Rows the backend reported BEFORE this adapter applied its own cap.
   *
   * `returnedRows` is post-cap, so on its own it cannot say the adapter clamped
   * — and a capped reading that reports nothing is how "we saw three rows" and
   * "three rows existed" become the same sentence. Absent when the backend did
   * not report a count: absence is not zero.
   */
  preCapRows?: number
  scannedBytes?: number
  elapsedMs?: number
  /** The SPL that actually executed — differs from the request after a rewrite. */
  executedSpl: string
  /**
   * TW-01: the interval that actually ran.
   *
   * Recorded rather than derived, so a reader can compare it with the window the
   * request stated and find them equal — or find that they differ, which before
   * this field was invisible.
   */
  window: SearchWindow
  /** What the search did. See `SearchOutcome` — never inferred from row count alone. */
  outcome: SearchOutcome
}

export interface AggregateSearchResult {
  meta: SearchResultMeta
  /** Field names in `rows`, in order. */
  columns: readonly string[]
  /** Row objects. The reducer bounds these before anything model-facing. */
  rows: readonly Readonly<Record<string, string | number>>[]
}

export interface EvidenceSearchResult {
  meta: SearchResultMeta
  /** Raw events, already clamped to `budget.maxRawEvents`. */
  events: readonly Readonly<Record<string, string>>[]
}

export interface SearchEstimate {
  /** Rows the search is expected to return. */
  estimatedRows: number
  scannedBytes?: number
  /** Set when the provider cannot estimate — a DENY when bytes are budgeted. */
  reliable: boolean
}

/** §8: the evidence plane. Authoritative for WHAT EXISTS NOW. */
export interface SplunkProvider {
  readonly sourceId: string

  /**
   * TW-01: the time DOMAIN this provider's data occupies, when it knows one.
   *
   * The profile the pipeline reasons over carries this field
   * (`SplunkEnvironmentProfile.estateWindow`), and it is what makes "now" mean
   * the estate's present rather than the wall clock. The provider is the
   * component that read `list_indexes`, so it is the one that can state it — and
   * stating it here rather than only on the profile keeps a single source: the
   * profile copies this, it does not re-derive it.
   *
   * OPTIONAL, AND THERE IS NO DEFAULT. Absent means "the present is the wall
   * clock", which is the honest reading for an estate being searched as it is
   * lived in, and it is also the state of every provider that has not been told
   * where its data begins and ends. A default would silently point somewhere.
   *
   * It is a DOMAIN and never a query: it may span years, and a search is built
   * from a `SearchWindow` that must lie inside it.
   */
  readonly estateWindow?: { readonly earliest: string; readonly latest: string }

  /** Indexes that currently exist, with event counts over a discovery window. */
  discoverIndexes(): Promise<readonly LiveIndex[]>

  /** Sourcetypes currently present, optionally narrowed to one index. */
  discoverSourcetypes(index?: string): Promise<readonly LiveSourcetype[]>

  /**
   * Fields actually observed on a sourcetype — existence, coverage, samples.
   *
   * This is the method that VERIFIES a knowledge-plane field claim (§10). It
   * answers with observation, so a knowledge fact that says `process_name`
   * exists on `acme:process` is confirmed or contradicted by data, not by
   * another document.
   */
  profileFields(
    sourcetype: string,
    index: string,
  ): Promise<readonly FieldProfile[]>

  /** Cost of a guarded search, without running it. */
  estimateSearch(search: GuardedSearch): Promise<SearchEstimate>

  /** §13 AGGREGATION/CANDIDATE: counts, distributions, top entities. */
  runAggregateSearch(search: GuardedSearch): Promise<AggregateSearchResult>

  /** §13 EVIDENCE: bounded raw events. Refuses when the budget forbids it. */
  runEvidenceSearch(search: GuardedSearch): Promise<EvidenceSearchResult>

  /** §24: one existing detection, by id. */
  lookupDetection(id: string): Promise<ExistingDetection | undefined>
}
