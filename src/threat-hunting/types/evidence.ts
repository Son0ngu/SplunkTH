/**
 * Evidence — brief §19 through §21.
 *
 * §19 is a hard instruction with a scaling reason behind it:
 *
 *   "DO NOT SEND LARGE RAW RESULT SETS DIRECTLY TO THE MODEL."
 *
 * A hunt's AGGREGATION stage legitimately returns thousands of rows. Passing
 * them to a model is (a) expensive, (b) lossy in the way that matters least —
 * the tail of a distribution is what an analyst needs, and it is exactly what
 * truncation destroys when the payload is bounded by SIZE rather than by SHAPE.
 *
 * So reduction is deterministic, happens before anything model-facing, and
 * produces a summary whose fields are chosen for their analytic value: totals,
 * top values, distributions, entities, and a bounded number of samples.
 */

/** One value and its count, from a `stats count by X`-shaped result. */
export interface ValueCount {
  value: string
  count: number
}

/** A field's distribution, bounded by the budget's row limit. */
export interface Distribution {
  field: string
  total: number
  topValues: readonly ValueCount[]
  /** True when `topValues` does not cover `total` — i.e. the tail was cut. */
  truncated: boolean
}

/** An entity observed in the result, with the field it came from. */
export interface ObservedEntity {
  field: string
  value: string
  count: number
}

/**
 * A representative raw event.
 *
 * "Representative" is chosen BY THE REDUCER, not by the provider: taking the
 * first N rows biases toward whatever the search returned first, which is
 * usually ordered by time and therefore over-represents the quiet end. The
 * reducer spreads samples across the observed values instead.
 */
export interface EvidenceSample {
  /** Which query produced this sample. */
  queryId: string
  fields: Readonly<Record<string, string>>
  /** Why this sample was selected, so a reviewer can judge the selection. */
  selectedBecause: string
}

export interface ReductionWarning {
  code:
    | "rows-truncated"
    | "samples-truncated"
    | "distribution-truncated"
    | "no-rows"
    | "high-cardinality"
  message: string
}

/**
 * §19: the reduced form. This is the ONLY result shape that may reach a model.
 */
export interface ReducedEvidence {
  queryId: string
  hypothesisId: string
  totalEvents: number
  returnedRows: number
  timeRangeSeconds: number
  topValues: readonly ValueCount[]
  distributions: readonly Distribution[]
  entities: readonly ObservedEntity[]
  representativeSamples: readonly EvidenceSample[]
  warnings: readonly ReductionWarning[]
  /** How much was dropped, so "nothing found" is distinguishable from "all cut". */
  reduction: {
    inputRows: number
    outputTopValues: number
    samplesKept: number
    samplesDropped: number
  }
}

/**
 * §20: the evidence ledger entry.
 *
 * "The model should not have to recover evidence from free-form transcript
 * history." An entry is a FINDING with a stance, not a copy of a result set —
 * so a report can be assembled from the ledger alone.
 */
export interface EvidenceLedgerEntry {
  id: string
  hypothesisId: string
  queryId: string
  /** What was learned, in one sentence an analyst could disagree with. */
  finding: string
  /** Does this finding support or refute the hypothesis? */
  stance: "supporting" | "refuting" | "neutral"
  confidence: number
  provenance: import("./provenance.ts").Provenance
  /** Bounded references into the reduced evidence that justify the finding. */
  supportingValues: readonly ValueCount[]
  sampleReferences: readonly EvidenceSample[]
  timestamp: string
}

export interface EvidenceLedger {
  append(entry: EvidenceLedgerEntry): void
  forHypothesis(hypothesisId: string): readonly EvidenceLedgerEntry[]
  all(): readonly EvidenceLedgerEntry[]
}

/** §21: the analyzer's verdict on a hypothesis given the evidence so far. */
export type AssessmentVerdict =
  | "supported"
  | "refuted"
  | "inconclusive"
  | "needs-more-evidence"

export interface HypothesisAssessment {
  id: string
  hypothesisId: string
  verdict: AssessmentVerdict
  /** Why, in terms that cite the evidence ids rather than restating them. */
  reasoning: string
  /** Ledger entries this verdict rests on. */
  evidenceIds: readonly string[]
  confidence: number
  /**
   * §21: when the verdict is `needs-more-evidence`, the NEXT question.
   *
   * This is a QueryIntent, NOT SPL. The next question re-enters the pipeline at
   * the planner (§21: "Do not directly produce arbitrary SPL here"), which means
   * it is optimized and guarded like every other query. A model that could emit
   * a follow-up query directly would bypass the budget entirely.
   */
  nextIntent?: import("./query.ts").QueryIntent
  timestamp: string
}
