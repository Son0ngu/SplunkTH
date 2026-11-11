/**
 * `DetectionQueryPlan` — the inert description of a bounded query.
 *
 * DET-01 Phase C. The property that shapes every line of this file:
 *
 *   **The plan carries no string that could be a query.**
 *
 * Not "the plan must not carry SPL" — that is a rule someone has to remember.
 * Every field here is a NAME, a NUMBER, an enum or a reference, so the type has
 * nowhere to put a query even if a later author wanted one. `filters` hold
 * `field`/`operator`/`value` triples, never a clause; `grouping.by` holds field
 * names, never a `stats` phrase; and there is no `spl`, no `query`, no `search`,
 * no `command` and no `pipeline` field anywhere in the shape.
 *
 * WHY THE PLAN IS NOT THE RULE
 *
 * `DetectionIR` is a reading of a rule that EXISTS — it carries `sourceSpl`, the
 * rule text verbatim. A plan is a description of how that rule would be asked
 * against a particular estate. The two are complements, not versions of each
 * other, and neither alone is enough to build a query:
 *
 *   the IR   is authoritative about the rule's TEXT
 *   the plan is authoritative about the rule's NAMES on this estate
 *
 * That is why `BacktestQueryAdapter` takes both. Anything that consumed the plan
 * alone would have to regenerate the rule string from these structured fields,
 * which would put SPL generation in a second component after `SplOptimizer`.
 *
 * WHAT THIS MODULE DOES NOT DECIDE
 *
 * It does not choose a query stage, a command, a data model or a provider. It
 * records what the rule requires and what the estate can supply. Every decision
 * below the plan belongs to `QueryPlanner`, `SplOptimizer` and `QueryGuard`.
 */

import type { ReconciliationState } from "../reconciliation/types.ts"

/**
 * §1 of the review: nothing here is a budget.
 *
 * `QueryBudget` is deliberately absent from this module and from the compiler
 * that produces plans. It is an enforcement ceiling owned by `QueryGuard`:
 * every one of its fields produces a violation threshold rather than a value a
 * planner derives a query from, no planning stage in this repository takes one,
 * and a compiler holding it could pre-satisfy the guard and never see a refusal.
 *
 * The bounds a plan needs come from the reconciler instead — see
 * `PlanCoverageReading` and `PlanTimeConstraint`.
 */

/** One subject's resolution, as the reconciler decided it. */
export interface PlanSubjectReading {
  kind: "index" | "sourcetype" | "field"
  subject: string
  /** The reconciler's verdict, reused verbatim rather than re-derived. */
  state: ReconciliationState
  /** §6/§7/§18: the gate. `false` means no query may name this subject. */
  executionAllowed: boolean
  recordId: string
  /** Deterministic prose produced by code. Never a judgement authored here. */
  resolutionReason: string
}

/** The index and sourcetype the plan would be asked against. */
export interface PlanDatasource {
  /** The index, or absent when no executable index exists. */
  index?: string
  sourcetype?: string
  readings: readonly PlanSubjectReading[]
  /** `false` means no query can be built. The plan still exists, and says why. */
  expressible: boolean
  /** Present only when `expressible` is `false`. */
  refusalReason?: string
}

/**
 * One field's usability, and the difference that matters most in this file.
 *
 * `missing` and `unverified` are NOT two spellings of "we do not have it".
 *
 *   `missing`    both planes ANSWERED and neither has this field.
 *                A fact about the ESTATE.
 *   `unverified` a plane that would have answered could NOT be reached.
 *                A fact about the RUN, and not a finding about the estate.
 *
 * Collapsing them is the mistake this codebase warns about most often — SAFETY.md
 * ("we looked and it was not there" versus "we could not look"), RECONCILIATION
 * §21 ("an empty profile is not an environment with nothing in it"),
 * EVIDENCE-PLANE ("an unavailable plane is not an empty one"), KNOWLEDGE-PLANE
 * ("a knowledge outage is not a knowledge gap"). Four wordings, one failure.
 */
export type PlanFieldState =
  /** Present, executable, coverage read. */
  | "available"
  /** Present under a different name; execution must use `resolvedName`. */
  | "renamed"
  /** Absent from every plane that answered. A finding about the estate. */
  | "missing"
  /** Present but below the floor for the way this plan uses it. */
  | "insufficient-coverage"
  /** The planes contradict, so no name may be selected. */
  | "conflicted"
  /** A plane that would have answered did not. NOT a finding about the estate. */
  | "unverified"

/** §3/§4 of the review: which floor a field must clear depends on its use. */
export type PlanFieldUsage = "filter" | "group" | "project"

export interface PlanFieldRequirement {
  /** The field as the IR names it — the rule's own, documentation-era spelling. */
  requested: string
  /** The name execution must use, when one was selected. Never a concept name. */
  resolvedName?: string
  state: PlanFieldState
  usage: PlanFieldUsage
  /**
   * The coverage the plan must ASSUME — the lower of the planes' readings.
   *
   * Absent when unmeasured, which is NOT zero. The distinction is the same one
   * `planningBoundSeconds` draws: "zero would be a measurement, and a consumer
   * comparing against a threshold would read an outage as a real bound".
   */
  coverage?: number
  recordId?: string
  detail: string
}

/**
 * §3 of the review: coverage drift, with its numbers kept APART.
 *
 * The reconciler's finding is that the estate is sparser than the documentation
 * claimed. That has a consequence a plan must state, because it changes what a
 * zero-row result MEANS: a rule that fires zero times on a field present on 3%
 * of events has not been refuted, because the estate could not have shown it.
 *
 * This follows the `RetentionDecision` pattern deliberately — three numbers, one
 * of which is the planning bound, and the first two NEVER rewritten to match the
 * third. "A reader can see the document said 90 days while the index only holds
 * 30." Coverage needs the same treatment: a single collapsed number cannot be
 * examined afterwards, and no consumer can ask which plane said what.
 */
export interface PlanCoverageReading {
  /** The subject this reading is about — a field name, or `"environment"`. */
  subject: string
  /** The reconciler's verdict for this subject. */
  state: ReconciliationState
  /** What the documentation claims. Absent when it makes no claim. */
  documentedCoverage?: number
  /** What live observation measured. Absent when never observed. */
  liveCoverage?: number
  /**
   * The coverage planning must ASSUME — the smaller of the two that exist.
   *
   * `undefined` when neither exists, which is NOT the same as `0`: a planner
   * receiving `0` would treat the field as absent and silently plan nothing.
   */
  assumedCoverage?: number
  recordId?: string
}

/** A field compared against a value. The shape `IRPredicate` already uses. */
export interface PlanFilter {
  field: string
  operator: "equals" | "contains" | "matches" | "in"
  value: string
  /** Which side of the rule this came from, for a reviewer reading the plan. */
  role: "condition" | "exclusion"
}

/**
 * §3.2 of the review: grouping, in PHYSICAL field names only.
 *
 * THE TRAP THIS TYPE EXISTS TO PREVENT
 *
 * A planner's *concept* name (`host`) must never appear here. The estate's
 * *physical* name (`host_name`) must. `QueryIntent.groupBy` carries the
 * translated field for exactly this reason — the group-by translation defect
 * the TH7 work removed — and a plan carrying a concept name would reintroduce
 * that defect one layer up, where it is harder to see.
 *
 * There is no field on this type that could hold a concept name by accident:
 * `by` is documented as physical, and `belowGroupingFloor` records the fields
 * that were REJECTED for grouping so a reviewer sees why the grouping is
 * narrower than the rule.
 */
export interface PlanGrouping {
  /** Whether the plan aggregates at all. `"none"` is a real answer. */
  mode: "none" | "count-by"
  /**
   * The estate's PHYSICAL field names, already translated. Never a concept name.
   *
   * Empty when `mode` is `"none"`.
   */
  by: readonly string[]
  /**
   * The coverage floor each grouped field must clear.
   *
   * Required rather than defaulted here: the floor is `MIN_GROUPBY_COVERAGE`,
   * and a plan that invented its own would be a second copy of the mapper's
   * policy — the two would disagree eventually, on the field nobody tested.
   */
  floor: number
  /**
   * Fields readable enough to FILTER on but not to GROUP by.
   *
   * Recorded rather than dropped. `DetectionValidator` already gates these two
   * uses at different floors, so a field can legitimately clear one and not the
   * other — and a plan that silently omitted such a field would understate what
   * the rule does.
   */
  belowGroupingFloor: readonly string[]
}

/**
 * The bound, and where it came from.
 *
 * `budget-ceiling` is deliberately NOT an admissible source. A plan whose bound
 * came from the budget would be one the compiler had pre-fitted to the guard;
 * the sources below are all facts about the estate or about the backtest, which
 * are the things a plan is entitled to know.
 */
export interface PlanTimeConstraint {
  /**
   * The bound in seconds.
   *
   * Absent when no bound could be DERIVED. Absence is not zero: a planner told
   * `0` would search nothing and report it as an empty environment.
   */
  lookbackSeconds?: number
  /** Where the number came from. Required whenever `lookbackSeconds` is set. */
  source?: "retention" | "planning-bound" | "generating-window"
  refusalReason?: string
}

/**
 * What the plan expects to get back, and what an empty result would mean.
 *
 * `zeroRowsMeans` is computed here, from coverage, BEFORE anything runs — so the
 * plan cannot be read as a finding before it has produced a result. SAFETY.md
 * calls the null-result branch "the most important branch in the codebase" and
 * records a real shipped defect in it: `#coverageInsufficient` returned `""`,
 * `if ("")` is falsy, and so every hunt where nothing mapped reported REFUTED
 * instead of INCONCLUSIVE. Deciding it once, here, is what stops that recurrence.
 */
export interface PlanEvidenceRequirement {
  /** The stage the plan expects the rule to be asked at. */
  stage: "AGGREGATION" | "EVIDENCE"
  /**
   * How many events an EVIDENCE-stage query may return, when the plan derived one.
   *
   * THIS IS NOT A BUDGET. It is the bound `QueryGuard`'s own remedy asks for —
   * `too-many-raw-events` reads "bound the raw retrieval to N events" — and it is
   * here rather than in the adapter because the adapter has no basis to choose a
   * number and the compiler has one: the backtest window's own width.
   *
   * The guard still adjudicates: this number is offered to it, and the guard is
   * free to refuse it. A plan cannot use this field to pre-satisfy the guard the
   * way a `QueryBudget` would, because the guard compares it against a budget
   * the compiler never sees.
   *
   * Absent when no bound was derived. Absent is not zero: `head 0` returns
   * nothing and would report an untested rule as a quiet one.
   */
  projectionLimit?: number
  /** Entities the plan expects firings to name. Drives the host floor. */
  entityFields: readonly string[]
  /** Whether a zero-row result REFUTES the rule or leaves it inconclusive. */
  zeroRowsMeans: "refuted" | "inconclusive"
  /** Why that verdict, in one line — the coverage reading it rests on. */
  zeroRowsReason: string
}

/** §Phase C: the plan. Inert by construction — see the module header. */
export interface DetectionQueryPlan {
  /** `plan-<candidate.id>`, so a plan is attributable to the rule it plans for. */
  id: string
  candidateId: string
  /** The IR this was compiled from. The plan complements it; it does not replace it. */
  irId: string
  datasource: PlanDatasource
  telemetry: readonly PlanFieldRequirement[]
  /** The discriminating conditions, as structured comparisons. Never clauses. */
  filters: readonly PlanFilter[]
  /** What the rule suppresses, in the same shape so the two can be compared. */
  exclusions: readonly PlanFilter[]
  grouping: PlanGrouping
  /**
   * The coverage reading the plan's interpretation rests on.
   *
   * Separate from `telemetry` because this is about what the ESTATE looks like,
   * where `telemetry` is about what the RULE needs. A reader asking "why would a
   * zero-row result be inconclusive" reads this field, and the three numbers in
   * it are what answer the question.
   */
  coverage: readonly PlanCoverageReading[]
  /** Physical field names the query is expected to return. */
  projection: readonly string[]
  time: PlanTimeConstraint
  evidence: PlanEvidenceRequirement
  /**
   * What is unresolved.
   *
   * Required and may be empty — matching `DetectionProposal.openQuestions`. A
   * plan that carried its caveats as log output would be a plan whose caveats
   * nobody reads.
   */
  openQuestions: readonly string[]
  compiledAt: string
}
