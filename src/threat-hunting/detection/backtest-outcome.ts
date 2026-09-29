/**
 * `BacktestOutcome` — what a backtest's result MEANS, which is not what it says.
 *
 * DET-01 Phase D. Before this module the pipeline could not answer the one
 * question a zero fire count raises, and the failure mode is the one SAFETY.md
 * calls "the most important branch in the codebase":
 *
 *   `BacktestResult.firings` is `0` in three completely different situations —
 *   the rule was tested and did not fire, the rule was tested on telemetry too
 *   thin to have shown it, and the rule was never tested at all (the engine's
 *   `refused` path sets `firings: 0` deliberately).
 *
 *   A reader handed only the count reports the first. Every time. That is the
 *   `#coverageInsufficient` defect SAFETY.md records as shipped: it returned
 *   `""`, `if ("")` is falsy, and every hunt where nothing mapped came out
 *   REFUTED instead of INCONCLUSIVE.
 *
 * So the count is never read alone. This module is the one place that turns a
 * `BacktestResult` into a verdict, and the verdict is a closed union whose
 * members cannot be reached by accident:
 *
 *   no-firing       the rule was TESTED, coverage was adequate, and nothing
 *                   matched. The only member that refutes.
 *   inconclusive    the rule was tested and nothing matched, but the estate
 *                   could not have shown it. NOT a finding about the rule.
 *   not-run         the rule was never tested. `evaluable: false`.
 *
 * WHY `inconclusive` IS DERIVED FROM THE PLAN RATHER THAN FROM `coverage`
 *
 * `BacktestResult.coverage` is built by `coverageFrom` in the engine, which
 * currently marks every field `available: true` with a fixed sentence. It says
 * "the field is part of the rule's condition and was searched for" — which is a
 * statement about the RULE, not about the ESTATE. Reading adequacy out of it
 * would make every backtest adequate by construction and `inconclusive`
 * unreachable, which is a comfortable bug: the union would look complete and one
 * of its three members could never be produced.
 *
 * The plan is where the estate reading lives. It carries `PlanCoverageReading`
 * with `documentedCoverage`/`liveCoverage`/`assumedCoverage` kept apart, and
 * `PlanEvidenceRequirement.zeroRowsMeans` computed BEFORE anything ran — the
 * property that stops a result being read as a finding before it exists. So the
 * adequacy question is answered from the plan, and this module never invents a
 * second coverage policy that could disagree with the compiler's.
 *
 * THE PLAN IS OPTIONAL, AND ITS ABSENCE IS `unknown`, NOT `adequate`
 *
 * A caller with no plan can still classify a result — but only as far as
 * `evaluable` carries it. Absence of a plan means the estate reading is
 * UNKNOWN, and "we do not know whether the estate could have shown this" is not
 * "the estate could have shown this". Collapsing those is the same defect one
 * layer up, so `adequacy: "unknown"` is its own value and it does NOT permit
 * `no-firing`.
 */

import type { BacktestCoverage, BacktestResult } from "./backtest-engine.ts"
import type { DetectionQueryPlan, PlanCoverageReading } from "./detection-query-plan.ts"

/**
 * The verdict. Closed, and every member is a factual reading rather than a
 * recommendation — nothing downstream may rank these into a decision.
 *
 * `matched` is a member rather than a flag on `no-firing`, because the four
 * cases the brief separates are four ANSWERS, not three answers and an
 * exception: "it fired", "it did not fire and that means something", "it did
 * not fire and that means nothing", "it was never asked". A union that folded
 * the first into the second would let a reader test `kind === "no-firing"` and
 * get the right answer for two different situations — which is exactly how the
 * original defect was written.
 */
export type BacktestOutcomeKind =
  /** Tested, and it matched. */
  | "matched"
  /** Tested, coverage adequate, nothing matched. The only refuting member. */
  | "no-firing"
  /** Tested and nothing matched, but the estate could not have shown the rule. */
  | "inconclusive"
  /** Never tested. A plan that could not be expressed, a DENY, or a failed query. */
  | "not-run"

/**
 * Whether the estate could have shown the rule firing.
 *
 * `unknown` is NOT `adequate`. It is what a caller gets when no plan was
 * supplied, and it is deliberately the weakest value: it permits no refutation.
 */
export type BacktestAdequacy = "adequate" | "insufficient" | "unknown"

/**
 * Why the outcome is what it is, in the run's own vocabulary.
 *
 * Distinct from the compiler's `PlanFieldState` on purpose: this is what the
 * BACKTEST found, and it is stated in terms the reader of a backtest result
 * uses. The two must not be collapsed — a `missing` field in a plan and a
 * `field-absent` reading in a backtest are the same fact reported by different
 * components, and merging the vocabularies would hide which one said it.
 */
export type BacktestOutcomeReason =
  /** The rule ran, coverage was adequate, and the window held no matches. */
  | "no-matches"
  /** The rule ran and matched. */
  | "matched"
  /** A field the rule reads has no usable coverage, so a zero is unreadable. */
  | "coverage-insufficient"
  /** The rule reads a field the estate does not carry at all. */
  | "field-absent"
  /** The plan's own null-result branch already said an empty result is inconclusive. */
  | "plan-declared-inconclusive"
  /** No plan was supplied, so the estate reading is unknown. */
  | "coverage-unmeasured"
  /** The backtest was refused before it ran. */
  | "not-evaluable"

export interface BacktestOutcome {
  candidateId: string
  kind: BacktestOutcomeKind
  /**
   * Whether the estate could have shown this rule firing.
   *
   * Present on every outcome including `not-run`, where it is `unknown`: an
   * untested rule has no coverage reading either, and saying so explicitly beats
   * leaving the field absent for a consumer to interpret.
   */
  adequacy: BacktestAdequacy
  reason: BacktestOutcomeReason
  /** Firings observed. Copied rather than referenced so a reader sees the count the verdict rested on. */
  firings: number
  /** The fields whose coverage decided `adequacy`. Empty when the decision was solely the plan's. */
  limitingFields: readonly string[]
  /** Deterministic prose produced by code. Stated as fact, never as advice. */
  detail: string
}

/**
 * Whether this outcome REFUTES the rule.
 *
 * The one member that does is `no-firing`, and it is named here rather than left
 * to each caller so the sentence "the rule did not fire, so it is wrong" has
 * exactly one definition in the repository. Every other member — including
 * `matched` — answers "no", and a caller that wants to distinguish them reads
 * `kind`.
 */
export function refutes(outcome: BacktestOutcome): boolean {
  return outcome.kind === "no-firing"
}

/**
 * Whether this outcome leaves the rule neither refuted nor supported.
 *
 * `inconclusive` and `not-run` are both non-answers and are deliberately NOT
 * merged: one says the rule was tested on an estate that could not show it, the
 * other says it was never tested, and the remedy for each is different. This
 * predicate answers the coarser question a caller sometimes has — "may I act as
 * though the rule was cleared?" — and the answer to that is no for both.
 */
export function isInconclusive(outcome: BacktestOutcome): boolean {
  return outcome.kind === "inconclusive" || outcome.kind === "not-run"
}

/**
 * Classify a backtest result.
 *
 * The order of the branches is the whole safety property, and it is
 * `evaluable` → `firings` → adequacy. Reading firings first is the bug this
 * module exists to prevent: `not-run` results carry `firings: 0` by
 * construction, so a firings-first classifier reports "the rule did not fire"
 * for a rule that never ran.
 */
export function classifyBacktest(result: BacktestResult, plan?: DetectionQueryPlan): BacktestOutcome {
  // ── never tested ─────────────────────────────────────────────────────────
  // The engine's `refused` path sets `firings: 0` deliberately, so this branch
  // MUST come first. It is the same reading as SAFETY.md's "we could not look".
  if (result.evaluable !== true) {
    return {
      candidateId: result.candidateId,
      kind: "not-run",
      adequacy: "unknown",
      reason: "not-evaluable",
      firings: result.firings,
      limitingFields: [],
      detail: `the rule was never tested over ${result.window.earliest}..${result.window.latest}, so its ${result.firings} firing(s) are the engine's placeholder and not an observation`,
    }
  }

  const limitingFields = limitingFieldsFor(result.coverage, plan)

  // ── tested, and it matched ───────────────────────────────────────────────
  // Coverage does not enter here, and that is not an oversight: coverage
  // bounds what a ZERO can mean, so it has no bearing on a non-zero reading.
  // A rule that fired, fired.
  if (result.firings > 0) {
    return {
      candidateId: result.candidateId,
      kind: "matched",
      adequacy: adequacyOf(result.coverage, plan, limitingFields),
      reason: "matched",
      firings: result.firings,
      limitingFields: [],
      detail: `the rule matched ${result.firings} time(s) in a period it was not written from`,
    }
  }

  // ── tested, nothing matched: the branch that needs reading ───────────────
  const adequacy = adequacyOf(result.coverage, plan, limitingFields)
  if (adequacy === "adequate") {
    return {
      candidateId: result.candidateId,
      kind: "no-firing",
      adequacy,
      reason: "no-matches",
      firings: 0,
      limitingFields: [],
      detail: `every field the rule reads was resolved on this estate with usable coverage, so the empty result is a finding about the rule`,
    }
  }

  const reason: BacktestOutcomeReason = limitingFields.length > 0 ? reasonFor(result.coverage, limitingFields) : "coverage-unmeasured"
  return {
    candidateId: result.candidateId,
    kind: "inconclusive",
    adequacy,
    reason,
    firings: 0,
    limitingFields,
    detail:
      limitingFields.length > 0
        ? `the rule fired zero times, but ${limitingFields.join(", ")} could not have shown it on this estate, so the empty result is not a finding about the rule`
        : "the rule fired zero times and no plan was supplied, so whether this estate could have shown it is unknown — a zero read as a refutation here would be the `#coverageInsufficient` defect",
  }
}

/**
 * Whether the estate could have shown the rule firing.
 *
 * `plan.evidence.zeroRowsMeans === "inconclusive"` short-circuits: the compiler
 * already computed that from the plan's coverage readings, BEFORE execution, and
 * this module has no business re-deriving a judgement a second component owns.
 * That is §13's "two things that decide the same thing disagree eventually, on
 * the case nobody tested".
 */
function adequacyOf(
  coverage: readonly BacktestCoverage[],
  plan: DetectionQueryPlan | undefined,
  limitingFields: readonly string[],
): BacktestAdequacy {
  if (plan !== undefined && plan.evidence.zeroRowsMeans === "inconclusive") return "insufficient"
  if (limitingFields.length > 0) return "insufficient"
  if (coverage.length === 0 && plan === undefined) return "unknown"
  if (plan === undefined) return "unknown"
  return "adequate"
}

/**
 * The fields whose coverage is not good enough for a zero to mean anything.
 *
 * Two sources, both the ESTATE's, neither derived here:
 *
 *   the backtest's `coverage` entries marked `available: false` — the engine's
 *   own reading that a field was not usable for this run;
 *
 *   the plan's `PlanCoverageReading` entries in a non-`aligned` state — the
 *   reconciler's verdict, reused verbatim rather than re-judged. A reading whose
 *   `assumedCoverage` is absent is included: an unmeasured coverage is not a
 *   passing one, and `undefined` is not `0` is not "fine".
 */
function limitingFieldsFor(coverage: readonly BacktestCoverage[], plan: DetectionQueryPlan | undefined): readonly string[] {
  const limiting = new Set<string>()
  for (const entry of coverage) {
    if (!entry.available) limiting.add(entry.field)
  }
  for (const reading of plan?.coverage ?? []) {
    if (!readingCouldShow(reading)) limiting.add(reading.subject)
  }
  return [...limiting]
}

/** Whether a plan coverage reading permits a zero to be read as a finding. */
function readingCouldShow(reading: PlanCoverageReading): boolean {
  if (reading.state !== "aligned") return false
  // A reading that measured nothing cannot support a refutation. `undefined` is
  // "unmeasured", which is not "sparse" and certainly not "adequate".
  return reading.assumedCoverage !== undefined && reading.assumedCoverage > 0
}

/** Which of the two facts about a limiting field the outcome reports. */
function reasonFor(coverage: readonly BacktestCoverage[], limitingFields: readonly string[]): BacktestOutcomeReason {
  const field = limitingFields[0]
  if (field === undefined) return "coverage-unmeasured"
  const entry = coverage.find((candidate) => candidate.field === field)
  if (entry === undefined) return "plan-declared-inconclusive"
  return entry.available ? "coverage-insufficient" : "field-absent"
}
