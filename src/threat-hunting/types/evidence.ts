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

import type { SearchOutcome } from "../splunk/splunk-provider.ts"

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
  /**
   * The whole population the ranking search measured, when the search carried
   * its statistics: every group, not only the rows that came back.
   */
  population?: { readonly size: number; readonly median: number; readonly total: number }
}

/**
 * How one entity's count compares to the population it came from.
 *
 * WHY THIS IS COMPUTED FROM THE DISTRIBUTION AND NOT FROM A KEYWORD
 *
 * "Abnormally high request volume" is a claim about a POPULATION, so the only
 * thing that can support it is the population's own shape. A marker list
 * (`["acunetix", "nikto", …]`) is knowledge about one lab; a ratio against the
 * median is knowledge about the data in front of the analyser, and it transfers
 * to a DNS tunnelling hunt, a credential-stuffing hunt or an estate nobody has
 * written a marker list for.
 *
 * So this carries the arithmetic and nothing else. It does NOT say "suspicious"
 * — a backup server doing 28× the median of its peers is a true outlier and
 * entirely benign. It is the number an analyst (or a planner) needs in order to
 * ask the next question, and the interpretation stays with them.
 */
export interface EntityOutlierStatistics {
  /**
   * How many times the entity's count exceeds the MEDIAN count of its field's
   * distribution. `undefined` when there are fewer than three distinct values,
   * because a median over one or two points is the value itself and the ratio
   * would be a tautology dressed as a finding.
   *
   * The median rather than the mean is deliberate: one enormous value drags a
   * mean up until it describes nothing, which is precisely the case a hunt is
   * looking for. The median stays put.
   */
  ratioToMedian?: number
  /** The entity's share of all events its field's distribution accounted for. */
  shareOfTotal: number
  /** How many distinct values the field held in total, before any capping. */
  distinctValues: number
  /**
   * `true` when this entity was the single largest in its field's distribution.
   */
  isLargest: boolean
}

/** An entity observed in the result, with the field it came from. */
export interface ObservedEntity {
  field: string
  value: string
  count: number
  /**
   * How unusual this entity is within its own field's distribution.
   *
   * OPTIONAL ONLY FOR CONSTRUCTION CONVENIENCE, and deliberately not required:
   * `ObservedEntity` is built in several places (the reducer, the evidence
   * samples, tests) and forcing every one of them to compute statistics would
   * make the simple paths carry the analytic one's cost. When it is absent the
   * consumer must not infer "not an outlier" — the honest reading is "nobody
   * computed it", which is why `describeEntityStanding` reports that case in
   * words rather than as a zero.
   */
  standing?: EntityOutlierStatistics
}

/**
 * A representative raw event.
 *
 * "Representative" is chosen BY THE REDUCER, not by the provider: taking the
 * first N rows biases toward whatever the search returned first, which is
 * usually ordered by time and therefore over-represents the quiet end. The
 * reducer spreads samples across the observed values instead.
 */
/**
 * What a search can measure about an entity: how much (`volume`), how many
 * different (`breadth`), or that its value is also present in another
 * telemetry source (`linkage`), which is what a claim about stages rests on.
 */
/** `rarity`: few events and none in the window before, inside a narrowed population. A lead, never claimed by a brief. */
export type MeasuredDimension = "volume" | "breadth" | "linkage" | "length" | "rarity"

/** One entity measured as an outlier on one dimension, with the numbers. */
export interface MeasuredObservation {
  readonly dimension: MeasuredDimension
  /** The physical group-by field the entity belongs to. */
  readonly field: string
  readonly value: string
  /** The count, or the distinct count, of this entity. */
  readonly measure: number
  readonly ratioToMedian: number
  /** How many entities the aggregate ranked. */
  readonly population: number
  readonly queryId: string
  /** For breadth: the field whose different values were counted. */
  readonly measuredField?: string
  /** The filter the population was ranked inside, when the aggregate had one. */
  readonly within?: string
  /** For linkage: the telemetry the value was followed into; `measure` is the events found there. */
  readonly linkedTo?: string
}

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
    /**
     * TW-07 (§28): the result was empty, and NOTHING establishes it as a
     * negative.
     *
     * `no-rows` says "the search ran over the searched window and scope and
     * found nothing" — a result, and a refuting one at a `CANDIDATE` stage.
     * This code says the opposite kind of thing: the reduction came out empty
     * for a reason that describes the RUN rather than the estate — the response
     * could not be read (`unknown`), the set was clipped (`partial`), the
     * estate lacks what the query needs (`insufficient-environment`), the run
     * never completed (`search-failed`), or the transport's own count and the
     * rows reaching the reducer disagree (`complete`).
     *
     * THE TWO MUST NOT COLLAPSE. Every reader of zero rows downstream — the
     * analyzer's `refuted` branch, the ledger's `refuting` stance, a baseliner's
     * `no-data` status — treats emptiness as a finding about the enterprise.
     * That reading is only available when the search could speak, and this code
     * is how a caller tells that it could not.
     */
    | "negative-unestablished"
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
  /**
   * TW-07 (§28): what the TRANSPORT said the run did.
   *
   * Carried here because `totalEvents`, `returnedRows` and the warnings all
   * describe the SHAPE of a reduction, and shape alone cannot tell "the
   * enterprise was quiet" from "we could not read the answer". Both reduce to
   * zero rows. The outcome is the one field on this object that is evidence
   * about the run rather than about the rows, so a caller — the analyzer, the
   * evidence ledger, a report — can refuse to draw a conclusion the search did
   * not establish.
   *
   * It is REQUIRED, not optional. An optional field would let a construction
   * site omit it and silently restore the old reading, which is the defect this
   * exists to remove; the compiler is what enforces that every reducer threads
   * it through.
   */
  outcome: SearchOutcome
  topValues: readonly ValueCount[]
  distributions: readonly Distribution[]
  entities: readonly ObservedEntity[]
  /**
   * Every value of the fields a ranking grouped by, with its standing: the
   * rows `entities` leaves out as well. What the investigation ledger keeps.
   */
  ranked?: readonly ObservedEntity[]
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
