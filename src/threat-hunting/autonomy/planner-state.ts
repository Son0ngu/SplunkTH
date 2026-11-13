/**
 * TH7 §8/§32: what the planner is allowed to see.
 *
 * §8: "Do NOT send the entire transcript."
 *
 * THE DISCIPLINE THIS FILE ENFORCES
 *
 * A planning model given the whole hunt history will plan well and cost a
 * fortune, and — more importantly — will plan against a context nobody can
 * audit. `PlannerHuntState` is therefore a CONSTRUCTED summary, not a slice of
 * anything: every field below is derived by the controller from ledgers it owns,
 * and there is no field that is a raw result set, a raw document, or a
 * transcript.
 *
 * §32 names what must be absent: full `QueryLedger`, full `EvidenceLedger`, raw
 * Splunk events, full Notebook documents, the transcript. The way that is
 * enforced here is that the TYPE has nowhere to put them — a planner state
 * carrying 4,000 raw events would have to edit this interface, and a test
 * asserts the state's serialized size stays bounded.
 *
 * §8: "Use IDs/references where possible." Every list below holds ids and short
 * summaries. The one place full text appears is `HuntingHypothesis.statement`,
 * which is the planner's own prior output and is the thing it is reasoning
 * about — summarising it would mean the planner could not refine what it said.
 */

import type { BudgetRemaining } from "./budget.ts"
import type { HuntActionType, HuntConclusion } from "./actions.ts"
import type {
  EvidenceAvailability,
  KnowledgeAvailability,
  VerificationStatus,
} from "../types/telemetry.ts"

/** §8: a hypothesis as the planner sees it — no behaviour object, no provenance. */
export interface PlannerHypothesis {
  id: string
  /** The current (possibly refined) statement — the planner's own prior claim. */
  statement: string
  status: "open" | "supported" | "refuted" | "inconclusive"
  /** §20: increments on each refinement; revision 1 is the original. */
  revision: number
  requiredTelemetry: readonly string[]
  expectedObservables: readonly string[]
  /** §20: the chain of prior statements, so a refinement is a visible edit. */
  priorStatements: readonly string[]
}

/**
 * §8: a compact view of one telemetry concept's mapping.
 *
 * `verification` is carried because it is the difference between "the planner
 * may plan a query on this" and "the planner must not" (§3 of the milestone:
 * documented capability ≠ executable capability). A planner told only the field
 * name would plan against an `absent` mapping and be rejected by the validator
 * for a reason it could not have anticipated.
 */
export interface PlannerConceptMapping {
  concept: string
  index: string
  sourcetype?: string
  /** Field roles the planner may group/filter on. Unusable fields excluded. */
  usableFields: readonly string[]
  verification: VerificationStatus
  /** True when a query may be planned on this concept at all. */
  executable: boolean
  /** Non-fatal problems, e.g. a coverage-drift field usable for filtering only. */
  notes: readonly string[]
  /**
   * Fields by the kind of value they were seen to hold (address, domain, hash,
   * path, …). Fields of the same kind in two sources can carry the same value.
   */
  kinds?: Readonly<Record<string, readonly string[]>>
  /**
   * How many fields this source has that are not listed here. Present when
   * the source was judged less relevant to the brief: naming it in
   * VERIFY_TELEMETRY lists them.
   */
  fieldsHidden?: number
}

/** §8: the environment summary — counts and capability, never the profile. */
export interface PlannerEnvironmentSummary {
  /** §13 of TH6C: the snapshot this state was built against. */
  snapshotId: string
  indexes: readonly string[]
  /** §11 of TH6C: the bound a query must respect. Absent means unobserved. */
  planningBoundSeconds?: number
  /**
   * §10 of TH6C: whether ANY data model is live-verified as accelerated. Today
   * this is always false, and the planner is told so rather than left to infer
   * it from a silent absence.
   */
  /** The widest window one search may cover. Ask for this, never more. */
  searchWindowMaxSeconds?: number
  /** How much history the estate holds; larger than one window means sweep. */
  estateSpanSeconds?: number
  hasVerifiedAcceleration: boolean
}

/** §8: one step of the planning history, as the planner sees it. */
export interface PlannerRecentAction {
  turn: number
  type: HuntActionType
  hypothesisId?: string
  summary: string
  /** §15: whether this action actually changed anything. */
  materialProgress: boolean
  /** What it produced, in one line — the planner's own memory of its effect. */
  outcome: string
}

/** §15: the accumulated evidence picture, in counts and a few named entities. */
export interface PlannerEvidenceSummary {
  /** Total evidence-ledger entries for this hunt. */
  entries: number
  supporting: number
  refuting: number
  neutral: number
  /** The most recent analyzer verdict, if any round has assessed yet. */
  lastVerdict?: "supported" | "refuted" | "inconclusive" | "needs-more-evidence"
  /** Why the analyzer said so, truncated — what the next action should address. */
  lastVerdictReason?: string
  /** §19: entities a prior aggregate surfaced, which evidence search may narrow to. */
  candidateEntities: readonly PlannerCandidateEntity[]
  /** How many more entities the hunt holds than `candidateEntities` shows. They remain valid ids. */
  omittedEntities?: number
  /** Warnings from the last reduction, so truncation is visible rather than silent. */
  /** How many more observations the hunt holds than `observations` shows: weaker ones, and ones on rows that are no candidate entity. */
  omittedObservations?: number
  /** Entities already measured as outliers, and on which dimension. */
  observations: readonly {
    entityId: string
    dimension: import("../types/evidence.ts").MeasuredDimension
    /** Absent for linkage, which is not a ranking. */
    ratioToMedian?: number
    population?: number
    /** For linkage: the telemetry the value was also found in, and how many events. */
    linkedTo?: string
    events?: number
    /** For breadth: the field whose different values were counted. */
    measuredField?: string
    /** The filter the population was ranked inside, when there was one. */
    within?: string
  }[]
  /**
   * Periods when a sourcetype was far busier than its median period, heaviest
   * first. `covered` is false until an aggregate over the whole population has
   * looked at that period; `windowEndOffsetSeconds` is how to look there.
   */
  activityPeaks: readonly {
    concept: string
    start: string
    count: number
    ratioToMedian: number
    /** The window to look in. Use both values together, as given. */
    desiredTimeRangeSeconds: number
    windowEndOffsetSeconds: number
    covered: boolean
  }[]
  /**
   * What describe aggregates returned, newest last: for the events of the
   * named entities, each field with how many values it takes and which lead.
   */
  profiles: readonly {
    of: string
    source: string
    fields: readonly { field: string; distinct: number; top: readonly string[] }[]
  }[]
  /**
   * The hunt plan: what the brief asks to measure or determine, one question
   * each, in the planner's own restatement, with the searches that answered
   * it so far. Empty until the planner has stated them, or when the hunt runs
   * without a plan.
   */
  questions: readonly { id: string; text: string; searches: readonly string[] }[]
  /**
   * The searches this hunt ran for the planner, under the ids a conclusion
   * cites in `measurementIds`.
   */
  searches: readonly {
    id: string
    kind: "aggregate" | "evidence"
    source: string
    question: string
    window: { earliest: string; latest: string }
    status: string
    events?: number
    rows?: number
  }[]
  lastReductionWarnings: readonly string[]
}

/**
 * §19: an entity the planner may reference in `RUN_EVIDENCE_SEARCH`.
 *
 * The id is what the action cites, and the validator resolves it against this
 * list — which is why "run raw evidence before aggregating" is unrepresentable
 * rather than merely rejected: before an aggregate there is nothing here to
 * name.
 */
export interface PlannerCandidateEntity {
  /** Stable id, `<mapped field>:<value>` — e.g. `host_name:host-001`. */
  id: string
  field: string
  value: string
  count: number
  /**
   * Set on a value the hunt started from (`observable:<value>`), with where it
   * came from: a stage and kind from an approved advisory or PoC. Count 0 until
   * a search sees it; narrowing to it searches the value as a literal.
   */
  seed?: string
  /**
   * How this entity's count compares to its field's population, when the
   * reducer computed it.
   *
   * CARRIED SO THE PLANNER CAN RANK WITHOUT BEING TAUGHT WHAT TO LOOK FOR.
   * Ordering the aggregate by count means the heaviest group arrives first, but
   * "first" is not a reason a model can weigh — it still has to decide whether
   * 21,029 against a median of 210 is the anomaly or whether 14,204 is, and on
   * a long list it will guess. The ratio and the share are the two numbers that
   * turn that guess into arithmetic, and both are facts about the distribution
   * rather than about any domain. A DNS-tunnelling hunt and a web-scanning hunt
   * read the same two fields the same way.
   *
   * Deliberately still NOT a verdict. Nothing here says "suspicious", because
   * an outlier is a lead: the busiest source in an estate is very often a
   * backup server, a build agent or a NAT gateway.
   */
  /**
   * Set when an analyst approved this entity's daily behaviour as known
   * benign. A label, not a verdict: it may still be the answer.
   */
  knownBenign?: string
  /**
   * What earlier hunts know about this entity: analyst answers to findings on
   * it, and other hunts that met it. Context, not a verdict.
   */
  history?: string
  standing?: {
    ratioToMedian?: number
    shareOfTotal: number
    distinctValues: number
    isLargest: boolean
  }
  /**
   * The filter the standing was measured inside (`src_ip="…"`). Present: the
   * numbers compare the entity with the other values of that filter only.
   * Absent: with every entity of its field.
   */
  within?: string
  /** The entity's other numbers from a profile aggregate: variety per field, first and last seen. */
  measures?: Readonly<Record<string, number | string>>
}

/** §8: what the knowledge plane said, at the level of a summary. */
export interface PlannerKnowledgeSummary {
  availability: KnowledgeAvailability
  /** Concepts documentation claims coverage of. Not a claim that live agrees. */
  documentedConcepts: readonly string[]
  /** Existing detections, by name only — the planner reasons about overlap. */
  existingDetectionNames: readonly string[]
  /**
   * §8 of TH6B / Correction 5: when the detection lookup did not succeed, this
   * is true and the planner must not read an empty name list as "no coverage".
   */
  detectionsUnavailable: boolean
}

/** §8/TH6C §10: the reconciliation verdict, summarised. */
export interface PlannerReconciliationSummary {
  /** Subjects where live and knowledge agreed. */
  aligned: number
  /** Subjects live has that knowledge does not. */
  liveOnly: number
  /** Subjects documented but not executable. */
  knowledgeOnly: number
  /** Subjects where live renamed or superseded the documented name. */
  schemaDrift: readonly string[]
  /** Subjects present but too sparsely populated to group by. */
  coverageDrift: readonly string[]
  /** Total records, so the planner can see how much was reconciled. */
  records: number
}

/**
 * §8: the planning state.
 *
 * Every field is required. An optional field would be one the controller could
 * forget to populate, and a planner deciding against a state with a silently
 * missing section is deciding against a state nobody can reproduce.
 */
export interface PlannerHuntState {
  huntId: string
  /** The hunt's objective, verbatim from the threat input. */
  objective: string
  /** §9: how many planner turns have elapsed. */
  turn: number
  currentHypotheses: readonly PlannerHypothesis[]
  environment: PlannerEnvironmentSummary
  knowledge: PlannerKnowledgeSummary
  knowledgeAvailability: KnowledgeAvailability
  evidenceAvailability: EvidenceAvailability
  reconciliation: PlannerReconciliationSummary
  mappings: readonly PlannerConceptMapping[]
  budgetRemaining: BudgetRemaining
  recentActions: readonly PlannerRecentAction[]
  evidence: PlannerEvidenceSummary
  /**
   * §8: questions the planner has raised but not resolved. Free-form, short.
   * This is the planner's own scratchpad across turns — it is NOT model
   * reasoning, it is a structured list the planner maintains explicitly.
   */
  unresolvedQuestions: readonly string[]
  /**
   * What earlier hunts of the same kind of brief measured before an analyst
   * confirmed their finding. Hints about which measurements paid off; they
   * name no entity.
   */
  lessons?: readonly string[]
  /** §21: conclusions the controller rejected, with why. Read-only to planner. */
  rejectedConclusions: readonly {
    conclusion: HuntConclusion
    reason: string
  }[]
  /**
   * §9: the deterministic allow-list. The planner may choose ONLY from these.
   * Computed from state before the planner is called — see `allowedActions.ts`.
   */
  allowedNextActions: readonly HuntActionType[]
}

/**
 * §32: a serialized-size sanity bound.
 *
 * The controller does not truncate to hit this — truncation would silently drop
 * state the planner was promised. It exists so a TEST can assert the state stays
 * compact as a hunt progresses, which is the check that catches a future change
 * that starts embedding raw rows in `evidence` or full documents in `knowledge`.
 *
 * 64 KiB is roughly an order of magnitude above what a well-formed state costs
 * at the budget ceilings above.
 */
export const MAX_PLANNER_STATE_BYTES = 64 * 1024

/** §32: what a test measures. */
export function plannerStateBytes(state: PlannerHuntState): number {
  return Buffer.byteLength(JSON.stringify(state), "utf8")
}
