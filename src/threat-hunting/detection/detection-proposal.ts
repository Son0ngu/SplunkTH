/**
 * `DetectionProposal` — the last thing the machine produces.
 *
 * DET-01 §9. Three properties, each of which is a refusal rather than a comment:
 *
 *   **Validation success is required, not checked.** `validation` is typed as a
 *   `ValidationResult` narrowed to `admissible: true`, so a failed validation is
 *   not assignable to the field. The rule "validation failure cannot become
 *   publishable" is therefore a type error rather than a runtime branch someone
 *   could forget — and a runtime branch is exactly what gets forgotten, because
 *   the code path that skips it is the one nobody exercises.
 *
 *   **The backtest must be evaluable.** A rule nobody could test is not a
 *   proposal. An unevaluable backtest reports zero firings, and "the rule did not
 *   fire" is the most reassuring sentence in the pipeline — it must not be
 *   available for a backtest that never ran.
 *
 *   **There is no publishing capability to reach.** The proposal carries no
 *   index, no saved-search name, no app, no owner, no schedule, no severity, no
 *   risk score, no approver. The absence IS the boundary. A proposal naming a
 *   destination is one step from shipping, and the step would be taken by
 *   whichever component happened to hold the destination — so no component holds
 *   one.
 *
 * WHAT `awaiting-human` MEANS
 *
 * It is the terminal state of the automated pipeline and it is not a queue. A
 * proposal is a document for a person: here is the rule, here is the evidence it
 * came from, here is what it fired on in a period it was not written from, here
 * is what is unresolved. Nothing in this repository reads that status and acts on
 * it, and there is no interface through which it could.
 */

import type { DetectionCandidate, ExistingDetectionCheck } from "../types/detection.ts"
import type { ValidationResult } from "./detection-validator.ts"
import type { BacktestResult } from "./backtest-engine.ts"
import type { DetectionIR } from "./detection-ir.ts"
import type { DetectionQueryPlan } from "./detection-query-plan.ts"
import { classifyBacktest, type BacktestOutcome } from "./backtest-outcome.ts"
import { isCostRefusal, readCost, type CostReading } from "./cost-reading.ts"

/**
 * §9: a refusal from this module.
 *
 * Distinct from a plain `Error` so a caller can tell "this candidate is not
 * proposable" — an ordinary outcome for a rule the machine correctly declined to
 * advance — from a programming fault.
 */
export class ProposalRefusedError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "ProposalRefusedError"
  }
}

/** A validation that passed. The narrowing is the invariant, not a convention. */
export type AdmissibleValidation = ValidationResult & {
  admissible: true
  unavailableReason?: undefined
}

/** A backtest that actually ran. An unevaluable one is not a proposal input. */
export type EvaluableBacktest = BacktestResult & { evaluable: true }

/**
 * §9, Phase D: the backtest's verdict, carried on the proposal.
 *
 * Required, and required to be the verdict of the backtest the proposal carries
 * — `buildProposal` computes it from `input.backtest` rather than accepting one,
 * so a caller cannot attach a flattering reading to an unflattering result. The
 * `candidateId` check below is the runtime backstop for the same property.
 *
 * This is what makes "the rule did not fire" unavailable for a rule that was
 * never tested: `no-firing` is only reachable through `classifyBacktest`, which
 * reads `evaluable` first, and `not-run` is a different member of the union.
 */
export type ProposalBacktestOutcome = BacktestOutcome

/** §6/§7 of the DET-01 design: Phase C, not implemented here. */
export interface FalsePositiveSummary {
  findings: readonly { pattern: string; explanation: string; benignProducers: readonly string[] }[]
  unattributed: number
  predicted: readonly string[]
  observed: readonly string[]
}

/** §7: measured, not estimated, wherever a measurement exists. */
export interface CostEstimate {
  measured: readonly { window: string; scannedBytes: number; rowsReturned: number }[]
  /** True when the estate could not be measured and the figures are estimates. */
  unreliable: boolean
}

export interface DetectionProposal {
  /** `proposal-<n>`, minted at construction so two proposals are distinguishable. */
  id: string
  candidateId: string
  hypothesisId: string
  validation: AdmissibleValidation
  backtest: EvaluableBacktest
  /**
   * Phase D: what the backtest MEANS.
   *
   * Carried alongside `backtest` rather than derived by each reader, because the
   * derivation is where the `#coverageInsufficient` defect lived and one
   * authority is the only way to keep two readers from disagreeing about a zero.
   * `kind` is the sentence "the rule did not fire" is allowed to rest on.
   */
  outcome: ProposalBacktestOutcome
  falsePositives: FalsePositiveSummary
  cost: CostEstimate
  /**
   * The overlap reading taken when the candidate was BUILT.
   *
   * Both readings are carried because they can disagree: a rule written between
   * then and now is the failure this pair exists to make visible rather than
   * silent.
   */
  existingDetection: ExistingDetectionCheck
  /** The overlap reading taken at proposal time. A disagreement raises an open question. */
  overlapAtProposal: ExistingDetectionCheck
  ir: DetectionIR
  /**
   * The plan the backtest was run under, when one exists.
   *
   * Optional because a backtest can predate its plan, and its ABSENCE is a real
   * reading: with no plan the estate's coverage is unmeasured and the outcome
   * cannot be `no-firing`. `buildProposal` passes it to `classifyBacktest`,
   * which treats absence as `unknown` rather than as adequate — see that
   * module's header for why that direction of the default matters.
   */
  plan?: DetectionQueryPlan
  /** What is unresolved. Required and may be empty — see `buildProposal`. */
  openQuestions: readonly string[]
  status: "awaiting-human"
  createdAt: string
}

export interface ProposalInput {
  candidate: DetectionCandidate
  ir: DetectionIR
  validation: AdmissibleValidation
  backtest: EvaluableBacktest
  falsePositives: FalsePositiveSummary
  cost: CostEstimate
  existingDetection: ExistingDetectionCheck
  overlapAtProposal: ExistingDetectionCheck
  /** The plan the backtest ran under. See `DetectionProposal.plan`. */
  plan?: DetectionQueryPlan
  openQuestions: readonly string[]
  /** Injectable so the proposal's timestamp is assertable. */
  now?: () => string
}

let proposalCounter = 0

/**
 * §9: the sole constructor of a `DetectionProposal`.
 *
 * The three refusals below are runtime BACKSTOPS, not the guarantee itself. The
 * guarantee is the parameter types: a caller holding a failed validation has to
 * write `as never` to reach this function at all, and a caller who writes that is
 * no longer making a mistake — they are removing a type deliberately, in a diff
 * someone can see. The checks then catch the case where the narrowing was forged,
 * so the assertion fails loudly instead of producing an artifact that looks
 * approved.
 */
export function buildProposal(input: ProposalInput): DetectionProposal {
  // ── validation must have SUCCEEDED ───────────────────────────────────────
  if (input.validation.admissible !== true) {
    throw new ProposalRefusedError(
      `refusing to build a proposal for ${input.candidate.id}: validation did not succeed ` +
        `(${input.validation.failures.map((failure) => failure.code).join(", ") || "no failures recorded, so the result is not a success either"})`,
    )
  }
  // A validation whose CHECKS could not be performed is not a passed validation.
  // "We could not look" is not "we looked and it was clean", and the two must not
  // arrive at the same artifact.
  if (input.validation.unavailableReason !== undefined) {
    throw new ProposalRefusedError(
      `refusing to build a proposal for ${input.candidate.id}: the checks could not be performed ` +
        `(${input.validation.unavailableReason})`,
    )
  }

  // ── the rule must have been TESTED ───────────────────────────────────────
  if (input.backtest.evaluable !== true) {
    throw new ProposalRefusedError(
      `refusing to build a proposal for ${input.candidate.id}: the backtest could not be evaluated, ` +
        "so the rule has never been run against a period it was not written from",
    )
  }

  // ── the IR must describe THIS candidate ──────────────────────────────────
  if (input.ir.candidateId !== input.candidate.id) {
    throw new ProposalRefusedError(
      `refusing to build a proposal: the IR describes ${input.ir.candidateId} but the candidate is ${input.candidate.id}`,
    )
  }

  // ── Phase D: what the backtest MEANS ─────────────────────────────────────
  // Computed here from the result the proposal carries, never accepted from the
  // caller, so a flattering verdict cannot be attached to an unflattering
  // result. `classifyBacktest` reads `evaluable` before `firings`, which is what
  // keeps "the rule did not fire" unavailable for a rule that never ran.
  const outcome = classifyBacktest(input.backtest, input.plan)
  if (outcome.candidateId !== input.candidate.id) {
    throw new ProposalRefusedError(
      `refusing to build a proposal: the backtest outcome describes ${outcome.candidateId} but the candidate is ${input.candidate.id}`,
    )
  }

  // ── Phase D: is the cost estimate coherent enough to report? ─────────────
  // This is NOT a gate on admissibility. §7: "an expensive rule is not an
  // invalid rule" — nothing here compares a figure against a budget, because a
  // component with no authority over budgets must not refuse on one. What is
  // refused is an estimate whose reliability flag disagrees with its own
  // measurements, because reporting that would put a number in front of a human
  // with a status that lies about where the number came from.
  const cost = readCost(input.cost)
  if (isCostRefusal(cost)) {
    throw new ProposalRefusedError(
      `refusing to build a proposal for ${input.candidate.id}: the cost estimate is not self-consistent (${cost.code}: ${cost.detail})`,
    )
  }

  // ── a disagreement between the two overlap readings is not ours to settle ─
  const openQuestions = [
    ...input.openQuestions,
    ...derivedOpenQuestions(outcome, cost, input.existingDetection, input.overlapAtProposal),
  ]

  proposalCounter += 1
  return {
    id: `proposal-${proposalCounter}`,
    candidateId: input.candidate.id,
    hypothesisId: input.candidate.hypothesisId,
    validation: input.validation,
    backtest: input.backtest,
    outcome,
    falsePositives: input.falsePositives,
    cost: cost.estimate,
    existingDetection: input.existingDetection,
    overlapAtProposal: input.overlapAtProposal,
    ir: input.ir,
    ...(input.plan === undefined ? {} : { plan: input.plan }),
    openQuestions,
    status: "awaiting-human",
    createdAt: (input.now ?? (() => new Date().toISOString()))(),
  }
}

/**
 * The open questions the READINGS imply, derived from them and from nothing else.
 *
 * §9: `openQuestions` is populated from concrete sources, and the Phase D reading
 * of the backtest is one of them. An inconclusive backtest is the case that
 * matters: its zero is NOT a refutation, and a proposal carrying the number
 * without that sentence invites the reader to supply the missing verdict
 * themselves — which is how the `#coverageInsufficient` defect reached
 * production.
 *
 * WHY THIS IS A SEPARATE, EXPORTED FUNCTION
 *
 * `buildProposal` is not the only thing that has to know these sentences. A
 * proposal that arrives as a DOCUMENT — the reviewer call site's input channel —
 * is re-derived against them, and a document that has dropped one is refused,
 * because an open question is precisely what a human acknowledges when they
 * approve. Two copies of this prose would disagree eventually, on the case
 * nobody tested, and the copy that disagreed would be the one standing between a
 * reviewer and a rule whose limits were never shown to them. So there is one
 * authority, and this is it.
 *
 * It reads only its arguments: no clock, no provider, no proposal.
 */
export function derivedOpenQuestions(
  outcome: ProposalBacktestOutcome,
  cost: CostReading,
  existingDetection: ExistingDetectionCheck,
  overlapAtProposal: ExistingDetectionCheck,
): readonly string[] {
  const questions: string[] = []

  if (outcome.kind === "inconclusive") {
    questions.push(
      `The backtest returned no firings, but the estate could not have shown this rule ` +
        `(${outcome.detail}). The empty result does not refute the rule and does not support it.`,
    )
  }
  questions.push(...cost.openQuestions)

  if (existingDetection.relationship !== overlapAtProposal.relationship) {
    questions.push(
      `Existing-detection overlap changed between build time and proposal time ` +
        `(${existingDetection.relationship} → ${overlapAtProposal.relationship}). ` +
        "A rule written in the meantime may already cover this behaviour; a human must resolve which reading stands.",
    )
  }

  return questions
}
