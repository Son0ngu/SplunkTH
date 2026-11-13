/**
 * Query intent, plan, budget, guard — brief §12 through §16.
 *
 * THE ORDERING IS THE DESIGN
 *
 *   QueryIntent  — what we want to learn, in enterprise terms. No syntax.
 *   SPLCandidate — the query that asks it. Syntax, produced from the intent.
 *   GuardDecision— whether that query may run, judged outside the model.
 *
 * §12 requires the intent to exist BEFORE the SPL, and the reason is testability
 * rather than tidiness: with an intent, "did the planner choose the right index
 * and the right time range?" is a question about a data structure and can be
 * asserted. Without one, the only artefact is a string, and the only test is a
 * snapshot of that string — which silently passes when the reasoning behind it
 * becomes wrong.
 */

/** §13: the five progressive stages. */
export type SearchStage =
  | "DISCOVERY"   // metadata, schema, coverage. Reads no events.
  | "AGGREGATION" // counts, distributions, top entities. Few rows.
  | "CANDIDATE"   // narrow suspicious entities or events.
  | "EVIDENCE"    // small raw-event retrieval for human review.
  | "VALIDATION"  // validate a candidate production detection.

/**
 * The cost ordering the pipeline uses to prefer the cheapest sufficient stage.
 *
 * §13: "The system should prefer the cheapest sufficient stage." This is a
 * ranking of the five names, in one place, so "cheapest" is a fact about the
 * type rather than an opinion each call site re-forms.
 */
export const STAGE_COST: Readonly<Record<SearchStage, number>> = {
  DISCOVERY: 0,
  AGGREGATION: 1,
  CANDIDATE: 2,
  EVIDENCE: 3,
  VALIDATION: 4,
}

/** §12: what to learn, before any SPL exists. */
/**
 * What an aggregate measures per group. A closed set: `count` is how many
 * events, `distinct` is how many different values of one field (breadth),
 * `timeline` is how many events fall in each time bucket of a sourcetype. The
 * measure column is named `count` for every shape, so everything downstream of
 * the search (reducer, standing, ranking) reads one column.
 */
export type AggregateShape =
  | { readonly kind: "count" }
  | { readonly kind: "distinct"; readonly field: string }
  | { readonly kind: "timeline"; readonly spanSeconds: number }
  /** Several measures in one pass: events, the variety of each named field, first and last seen. */
  | { readonly kind: "profile"; readonly fields: readonly string[] }
  /**
   * Every field of the narrowed events: how many values it takes and which lead. No group-by.
   * `sample`: only the N latest matching events, plus `indexed_sourcetype`, the name the
   * index summaries know their sourcetype by. A cheap look before a search, never a measure.
   */
  | { readonly kind: "describe"; readonly sample?: number }
  /** The longest value of one field per group. */
  | { readonly kind: "max-length"; readonly field: string }
  /** Events per group, fewest first, with first and last seen: the rare values of a narrowed population. */
  | { readonly kind: "rare" }

/**
 * What a one-field ranking says about its WHOLE population, computed by the
 * search before any row cap: how many groups there are, the median of their
 * measure and its sum. The rows that come back are at most the heaviest
 * `maxResultRows`; a median taken over those alone is a property of the cap.
 */
export const POPULATION_SIZE = "population_size"
export const POPULATION_MEDIAN = "population_median"
export const POPULATION_TOTAL = "population_total"

/** The median of one of a profile's variety columns (`dc_2`) over every group: `population_median_dc_2`. */
export function populationMedianColumn(column: string): string {
  return `${POPULATION_MEDIAN}_${column}`
}

/** A statistic of the whole population, repeated on every row: a column a ranking writes, never one of its measures. */
export function isPopulationColumn(name: string): boolean {
  return name === POPULATION_SIZE || name === POPULATION_MEDIAN || name === POPULATION_TOTAL || /^population_median_dc_\d+$/.test(name)
}

/** A column a ranking's own commands write. Read by name: a live row is all strings, so its type says nothing. */
export function isRankingColumn(name: string): boolean {
  return isPopulationColumn(name) || name === "first_seen" || name === "last_seen" || /^dc_\d+$/.test(name)
}

export interface QueryIntent {
  id: string
  hypothesisId: string
  /** Why this query is being asked, in one sentence. Reviewable. */
  purpose: string
  /**
   * The telemetry concept this query observes, e.g. `process creation`.
   *
   * Required, because it is what lets a reader of the result tell WHAT was
   * observed from what was found. A file-creation query cannot evidence a
   * payload download, and without the concept on the intent the analyser has
   * no way to know which question the rows are an answer to — which is how
   * "3 hosts matched" gets reported as support for behaviour those rows could
   * never have shown.
   */
  concept: string
  stage: SearchStage
  indexes: readonly string[]
  sourcetypes?: readonly string[]
  /**
   * Bounded lookback. `undefined` means UNBOUNDED, and the guard will refuse it
   * (§16: "missing time bound"). It is deliberately not defaulted here — a
   * default would hide the fact that nobody chose.
   */
  timeRangeSeconds?: number
  /**
   * TW-01: the RESOLVED interval this intent will run over, if the caller has
   * resolved one.
   *
   * `timeRangeSeconds` above states a reach and is what an intent written by
   * hand or by a model carries; this states two instants and is what the
   * pipeline works in once the anchor is known. When both are present this one
   * is authoritative, and the guard verifies the generated SPL against it — so
   * a query whose text disagrees with the window it was built from is a DENY
   * rather than a silent preference for one of them.
   *
   * Optional because an intent exists BEFORE any window is chosen: §12's whole
   * point is that the intent is the question and the interval is part of how it
   * gets asked. An intent with neither field is one nobody bounded, and the
   * guard refuses it.
   */
  window?: SearchWindow
  /** Fields to aggregate or group by. Empty means "count only". */
  groupBy: readonly string[]
  /** What an aggregate measures per group. Absent means `{ kind: "count" }`. */
  aggregate?: AggregateShape
  /** Fields the stage needs to read. Drives `fields` selection (§14). */
  requiredFields: readonly string[]
  /** Entities to narrow to, for CANDIDATE and EVIDENCE stages. */
  entities?: readonly { field: string; value: string }[]
  /**
   * Values the events must contain anywhere in their text. This is how a value
   * found in one source is followed into another whose fields are named
   * differently: `origin` is the field it was first seen in, and values of one
   * origin are alternatives.
   */
  terms?: readonly { readonly origin: string; readonly value: string }[]
  /**
   * Entities left OUT of the search. One actor that dominates a ranking hides
   * every other; ranking again without it shows who else stands out.
   */
  exclude?: readonly { readonly field: string; readonly value: string }[]
  /**
   * Fields every matched event must carry (`field=*`). How the read before an
   * aggregate confirms that a field missing from its sample is in no event of
   * the window, rather than only in none of the newest ones.
   */
  present?: readonly string[]
  /**
   * For a timeline only: the names the index summaries know this sourcetype
   * by, when a search-time rename makes them differ from `sourcetypes`.
   * Learned from a sample's `indexed_sourcetype`, never configured.
   */
  indexedSourcetypes?: readonly string[]
  provenance: import("./provenance.ts").Provenance
}

/** §13: the plan is the ordered set of intents for one hypothesis. */
export interface SearchPlan {
  id: string
  hypothesisId: string
  intents: readonly QueryIntent[]
  /** Why the plan stops where it does. */
  rationale: string
  /**
   * The stage the plan currently believes is sufficient. A plan that reaches
   * AGGREGATION and finds nothing does not automatically escalate to EVIDENCE —
   * escalation is a decision the analyzer makes (§21), not a default.
   */
  currentStage: SearchStage
}

/** §14: the optimizer's output. Still intent-shaped, plus the SPL it produced. */
export interface SPLCandidate {
  id: string
  intentId: string
  spl: string
  /**
   * TW-01: the interval the SPL above runs over, resolved by the optimizer
   * against the estate BEFORE the SPL was written.
   *
   * REQUIRED, and it is what makes the guard's consistency check a comparison
   * rather than a re-derivation. The optimizer is the component that turns a
   * question into an executable query, so it is the component that must fix
   * WHEN — and a candidate that named two instants but not an interval was the
   * shape that let a search run over one period and report another.
   */
  window: SearchWindow
  /** Which guideline ids shaped this query, so each choice is attributable. */
  appliedGuidelines: readonly string[]
  /** Whether `tstats` was used, and why — required to be justified, not assumed. */
  usesDataModel: boolean
  dataModel?: string
  /** The optimizer's reasoning, one line per decision. Reviewable. */
  rationale: readonly string[]
}

// ── the time contract (TW-01) ───────────────────────────────────────────────

/**
 * The hard ceiling on ONE search window: 7 days.
 *
 * Not a budget, not a default, and not overridable by any caller, configuration
 * or budget. A wider request is REFUSED rather than shortened — see the
 * DENY/REWRITE/CLAMP separation in `planning/query-guard.ts`, and note that the
 * guard rewrites toward a *budget* and denies against this *ceiling*.
 *
 * It lives here rather than beside its functions because it is vocabulary the
 * whole pipeline states, the same reason `STAGE_COST` above lives here.
 */
export const MAX_SEARCH_WINDOW_SECONDS = 604_800

/**
 * ONE query's interval, half-open: `[earliest, latest)`.
 *
 * Both instants are ISO 8601 UTC; `latest` is EXCLUSIVE, which is measured
 * behaviour rather than a preference (`earliest == latest` returns zero events,
 * `[X, X+1)` returns the events in that one second). Splunk is sent these as
 * epoch seconds, because ISO is rejected by its time parser in SPL.
 *
 * THIS IS NOT AN ESTATE WINDOW. An estate's domain may span years and is never
 * sent to Splunk; this is a single search, always bounded, never wider than the
 * ceiling, and always inside the domain.
 *
 * `widthSeconds` is derived rather than passed, so a window whose width
 * disagrees with its own bounds cannot be constructed.
 */
export interface SearchWindow {
  readonly earliest: string
  readonly latest: string
  readonly widthSeconds: number
}

/** A refusal a caller must handle, rather than an exception it may not. */
export interface WindowRefusal {
  readonly refusal: string
}

/**
 * What a piece of SPL text says about time.
 *
 * `none` and `invalid` are kept apart deliberately: `none` is "the query did not
 * say", `invalid` is "the query said something that cannot be trusted". Both
 * DENY, but a remedy telling a caller to add a bound to a query that already
 * carries a contradictory one would be the wrong instruction.
 */
export type ParsedWindow =
  | { kind: "relative"; reachSeconds: number }
  | { kind: "closed-absolute"; earliest: string; latest: string }
  | { kind: "none"; reason: string }
  | { kind: "invalid"; reason: string }

/** §15: HARD runtime budget. Not advisory, not overridable by the model. */
export interface QueryBudget {
  maxLookbackSeconds: number
  maxResultRows: number
  maxRawEvents: number
  maxConcurrentSearches: number
  /** §16: `index=*` is denied outright when this is false. */
  allowAllIndexes: boolean
  allowRawEvidence: boolean
  maxEvidenceSamples: number
  /** Optional. When set, an estimate above it is a DENY. */
  maxEstimatedScannedBytes?: number
}

/**
 * §16: the guard's verdict.
 *
 * Three outcomes rather than two, and the middle one carries its rewrites. The
 * distinction matters: RE_SCOPE is a query that is REASONABLE but too broad, and
 * the fix is mechanical; DENY is a query that is not permitted at all. Collapsing
 * them would either reject fixable queries or imply a denied query could be
 * salvaged by narrowing when the real answer is "no".
 */
export type GuardStatus = "ALLOW" | "REWRITE_REQUIRED" | "DENY"

export interface GuardReason {
  /** Stable machine-readable code. Tests and the ledger branch on this. */
  code:
    | "index-wildcard"
    | "all-indexes-not-allowed"
    | "missing-time-bound"
    | "time-range-exceeds-budget"
    | "too-many-result-rows"
    | "too-many-raw-events"
    | "raw-evidence-not-allowed"
    | "expensive-command"
    | "scanned-bytes-exceeds-budget"
    | "concurrency-exceeds-budget"
    // ── TW-01: the time contract ──────────────────────────────────────────
    /** The SPL names a time bound that cannot be trusted (see `ParsedWindow`). */
    | "invalid-time-bound"
    /** The window is wider than the 7-day hard ceiling. DENY, never narrow. */
    | "window-exceeds-hard-limit"
    /** The SPL's window is not the window the intent states. */
    | "window-not-consistent"
    /** The window is not inside the estate's configured time domain. */
    | "window-outside-estate"
    /** An identifier that will be interpolated into SPL is not a bare name. */
    | "invalid-identifier"
    /** A command that writes, exfiltrates, or executes on the backend. */
    | "forbidden-command"
  message: string
  /** Set on a flag rather than a refusal — e.g. `transaction` (§16). */
  severity: "deny" | "rewrite" | "flag"
  /** The concrete fix, when one is mechanical. */
  remedy?: string
}

export interface GuardDecision {
  status: GuardStatus
  reasons: readonly GuardReason[]
  /** Present when the guard itself narrowed the query — always inspectable. */
  rewrittenSpl?: string
  /** Set at execution time, when the provider can estimate cost. */
  estimatedScannedBytes?: number
}

/**
 * §16: "The guard must exist OUTSIDE the LLM. Do not rely on the prompt saying
 * 'please write efficient SPL'."
 *
 * So the guard is a pure function over (candidate, budget, environment) with no
 * model in the loop, and its decision is recorded in the query ledger (§27)
 * regardless of outcome.
 */
export interface QueryGuard {
  evaluate(
    candidate: SPLCandidate,
    intent: QueryIntent,
    budget: QueryBudget,
    environment: import("./telemetry.ts").SplunkEnvironmentProfile,
  ): GuardDecision
}

/** §27: the query ledger record. Every executed search appears here. */
export interface QueryRecord {
  id: string
  hypothesisId: string
  intentId: string
  stage: SearchStage
  intent: QueryIntent
  generatedSPL: string
  /**
   * TW-01: the interval this query was resolved to run over.
   *
   * ON THE RECORD, BECAUSE THE RECORD IS WHAT A READER CHECKS. Without it the
   * ledger could say which SPL was generated and which decision admitted it but
   * not WHICH PERIOD was searched, so a run over the wrong window and a run over
   * the right one were the same document. A reader compares this with
   * `executedSPL`'s own time terms and with the proposal that asked for the
   * query; TW-01's contract is that all three are equal, and this field is what
   * makes that checkable after the fact rather than only at generation time.
   */
  window: SearchWindow
  guardDecision: GuardDecision
  /**
   * §14: the outcome of the execution attempt.
   *
   * `cancelled` is distinct from `error` (§17) because a cancelled hunt must not
   * leave a record claiming a successful query, and must not be counted as a
   * failure either — the query did not fail, it was stopped. `not-run` is the
   * guard-refused case: nothing was attempted, which is a third thing.
   *
   * `pending` is the state a record holds between being announced and being
   * finished. It exists because the record is appended when the GUARD decides,
   * and the execution outcome is not known until later — a record that claimed
   * `ok` at announcement would already be wrong if the search then failed.
   */
  executionStatus: "not-run" | "pending" | "ok" | "error" | "rewritten" | "cancelled"
  /** When the guard rewrote the query, the SPL that actually ran. */
  executedSPL?: string
  costEstimate?: { scannedBytes?: number; estimatedRows?: number }
  resultSummary?: {
    totalEvents: number
    returnedRows: number
    /** Wall time the provider reported, when it reports one. */
    elapsedMs?: number
  }
  /**
   * §14: cost and execution metadata the BACKEND reported, in the provider's
   * own vocabulary — the bridge between `ExecutionMeta` and the ledger.
   *
   * Every field is optional and absent means UNKNOWN, never zero (§13): a
   * backend that does not report bytes scanned leaves `scannedBytes` out, and a
   * reader must render that as unknown rather than as a free query.
   */
  execution?: {
    /** Bytes scanned, only when the backend reported it (§13). */
    scannedBytes?: number
    /** Rows the backend said the search produced, before any cap. */
    totalRows?: number
    /** Backend search status as normalized by the adapter. */
    backendStatus?: "success" | "partial" | "failed" | "unknown"
    /** Backend warnings, scrubbed of credentials (§19). */
    warnings?: readonly string[]
  }
  /**
   * §14/§16: why the execution failed, in the adapter's normalized vocabulary.
   *
   * Present only when `executionStatus` is `"error"`. The category is what lets
   * a reader — or a retry policy — branch without parsing prose, and §19 is why
   * the message is stored scrubbed rather than raw.
   */
  failure?: {
    category: string
    recoverable: boolean
    message: string
  }
  timestamp: string
}

/**
 * §27: "Never make the transcript the only place where historical searches
 * exist."
 *
 * The ledger is append-only and queryable by hypothesis, which is what makes a
 * hunt report possible without replaying a conversation.
 */
export interface QueryLedger {
  append(record: QueryRecord): void
  forHypothesis(hypothesisId: string): readonly QueryRecord[]
  all(): readonly QueryRecord[]
  /**
   * §14: attach the outcome of a live execution to the record that announced it.
   *
   * Optional in the contract so an existing implementation that only appends
   * still satisfies it; the in-memory ledger implements it, and the orchestrator
   * calls it defensively.
   */
  complete?(
    queryId: string,
    patch: {
      executionStatus: QueryRecord["executionStatus"]
      executedSPL?: string
      costEstimate?: QueryRecord["costEstimate"]
      resultSummary?: QueryRecord["resultSummary"]
      execution?: QueryRecord["execution"]
      failure?: QueryRecord["failure"]
    },
  ): void
}
