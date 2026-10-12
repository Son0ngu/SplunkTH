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

import type { GuardDecision, QueryBudget } from "../types/query.ts"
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
): GuardedSearch {
  if (decision.status === "DENY") {
    throw new GuardedSearchRefused(
      `refusing to construct an executable search from a DENIED decision: ` +
        `${decision.reasons.map((reason) => reason.code).join(", ") || "no reason recorded"}`,
    )
  }
  return { spl, budget, decision, guardStatus: decision.status }
}

/** What a search cost and returned, before reduction (§19). */
export interface SearchResultMeta {
  totalEvents: number
  returnedRows: number
  scannedBytes?: number
  elapsedMs?: number
  /** The SPL that actually executed — differs from the request after a rewrite. */
  executedSpl: string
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
