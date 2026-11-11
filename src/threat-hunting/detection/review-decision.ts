/**
 * `ReviewDecision` and `ApprovedDetection` — the human edge.
 *
 * DET-01 §10, the last thing in the pipeline. The property that shapes this
 * file, verbatim from the design:
 *
 *   **"The boundary is an absence, not a policy."**
 *
 * The way to guarantee that only a human crosses the last edge is not to build
 * a publish function and gate it. It is to not build one, and to make the
 * attempt visible. So there is no `publish()`, `deploy()`, `save()` or
 * `schedule()` anywhere here, and `ApprovedDetection` has no field that could
 * hold a provider, a query, a scheduler or a deployment target. What this module
 * produces is a RECORD that a person decided — not a capability.
 *
 * WHY APPROVAL IS NOT DERIVED FROM THE BACKTEST
 *
 * The tempting design is: a supported backtest with a clean validation approves
 * itself. That is the whole boundary undone by a predicate. §10 names it:
 *
 *   "A design that allowed proposals to auto-approve after N consistent human
 *   approvals would be the whole boundary undone by a counter."
 *
 * Here it is undone by a one-line `if`, which is worse. So `ApprovedDetection`
 * is reachable ONLY through `recordDecision` with a decision of `"approved"` and
 * a reviewer identified as a human, and NOTHING in this module reads the
 * backtest's verdict to decide anything. A `supported` outcome is what the human
 * is shown; it is never what approves.
 *
 * WHY THE DIGEST IS VERIFIED RATHER THAN TRUSTED
 *
 * An approval is an approval OF A SPECIFIC ARTIFACT (§10). Without a digest, a
 * later edit to the proposal silently inherits the earlier approval — the
 * proposal object is mutable, and the reviewer's "yes" was about the bytes they
 * read, not about whatever the object holds when someone builds on it. So the
 * digest covers the proposal's MEANING-BEARING fields, is computed once at
 * review time, and is RE-DERIVED at build time and compared. A mismatch is a
 * refusal, not a warning.
 *
 * WHAT THIS MODULE DELIBERATELY DOES NOT DO
 *
 *   It does not publish, deploy, schedule, enable, save or alert. There is no
 *   destination field to publish TO, which is why no such method could be
 *   written against this shape even by a later author who wanted one.
 *
 *   It does not execute anything. It holds no provider, imports no guard, and
 *   takes no `run`/`execute` callback. A query cannot be reached from here.
 *
 *   It does not PROMOTE the candidate. §10: `DetectionStatus.validated` means
 *   "ran against production data, FP rate observed", and a backtest over
 *   historical data is not that. The candidate's status stays where the builder
 *   set it, and this module has no field in which to change it.
 *
 *   It does not widen the planner's closed action union. This module names no
 *   member of it, so the model layer cannot reach an approval by adding one.
 */

import type { DetectionIR } from "./detection-ir.ts"
import type { ValidationResult } from "./detection-validator.ts"
import type { BacktestOutcome } from "./backtest-outcome.ts"
import type { DetectionProposal } from "./detection-proposal.ts"

/**
 * A refusal from the review layer.
 *
 * Distinct from `ProposalRefusedError` because the failure is on the HUMAN side
 * of the edge: the proposal was fine, the decision was not. A caller can tell
 * "this proposal was never approved" from "this candidate never became
 * proposable", and the two want different remedies.
 */
export class ReviewRefusedError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "ReviewRefusedError"
  }
}

/**
 * Who decided.
 *
 * `kind` is a discriminant with exactly one member today, and that is the point
 * rather than a placeholder. A model cannot produce a value of this type without
 * asserting `kind: "human"`, which is a statement about who acted rather than a
 * formatting detail — so "model-generated approval" is rejected by the TYPE, and
 * a forged value is visible in a diff as a deliberate lie rather than as a
 * plausible string.
 *
 * A bare `reviewerId: string` would not do this: nothing in it distinguishes a
 * person from a string a model emitted, and requirement 4 of the brief is
 * precisely that distinction.
 */
export interface ReviewerIdentity {
  /** Who. Recorded on the human side of the edge — the pipeline never fills this in. */
  id: string
  /** The discriminant. Only a human actor declares this, and nothing here writes it. */
  kind: "human"
}

/**
 * What the reviewer decided.
 *
 * Three values, and `needs-work` is not a soft approve: it returns the proposal
 * to the author and produces no `ApprovedDetection`, exactly like `rejected`.
 * The distinction between them is for the human reading the record, not for the
 * pipeline — nothing downstream branches on it.
 */
export type ReviewDecisionKind = "approved" | "rejected" | "needs-work"

/**
 * The record that a person decided.
 *
 * Required inputs are the four the brief names — the proposal, the backtest
 * outcome, the validation result and the reviewer — and each is required for a
 * different reason:
 *
 *   `proposal`   what was on screen. The digest is computed over it, so the
 *                approval is of a VERSION rather than of an id.
 *   `outcome`    what the backtest MEANT, so the record distinguishes "the rule
 *                fired" from "we could not tell" — a reviewer approving an
 *                inconclusive backtest is making a different decision from one
 *                approving a firing rule, and the record must show which.
 *   `validation` the admissibility reading the reviewer saw.
 *   `reviewer`   who. Never derived, never defaulted.
 *
 * The outcome and validation carried here are CHECKED against the proposal's own
 * at build time. Trusting the caller's copies would let a reviewer be shown a
 * clean reading while the proposal holds a different one — the record would then
 * attest to something nobody saw.
 */
export interface ReviewDecision {
  id: string
  proposalId: string
  /** The proposal as REVIEWED. The digest below is computed from this. */
  proposal: DetectionProposal
  /** What the backtest meant, as shown to the reviewer. */
  outcome: BacktestOutcome
  /** The admissibility reading, as shown to the reviewer. */
  validation: ValidationResult
  decision: ReviewDecisionKind
  reviewer: ReviewerIdentity
  /**
   * A content hash of the proposal's meaning-bearing fields.
   *
   * Computed by `digestOf`, never accepted from a caller, so a decision cannot
   * carry a digest that disagrees with the proposal it holds. `buildApproved`
   * re-derives and compares it.
   */
  proposalDigest: string
  /** What the reviewer wrote. Optional — an approval may be silent, a rejection should not be. */
  notes?: string
  decidedAt: string
}

/**
 * A detection a human approved. The terminal artifact of the pipeline.
 *
 * THE ABSENCE IS THE BOUNDARY. This type carries no provider, no query, no
 * `spl`, no scheduler, no deployment target, no credentials, no index, no saved
 * search, and no execution callback. There is no field to publish TO and no
 * method to publish WITH — which is stronger than a runtime gate, because a gate
 * can be loosened by a later edit and an absent field cannot be used at all.
 *
 * `candidateStatus` is deliberately NOT a field. §10 rules that
 * `DetectionStatus.validated` is unreachable by this pipeline, and a field here
 * would be an invitation for a later author to set it.
 */
export interface ApprovedDetection {
  /** `approved-<n>`, minted at construction so two approvals are distinguishable. */
  id: string
  proposalId: string
  candidateId: string
  /** Who approved. Copied from the decision, so the artifact names its approver. */
  approvedBy: string
  approvedAt: string
  /** The digest the approval was made against — what the reviewer actually saw. */
  proposalDigest: string
  /** The reviewed proposal, carried whole for traceability rather than re-fetched. */
  proposal: DetectionProposal
  /** The rule, so a reader sees the detection rather than a reference to one. */
  ir: DetectionIR
  /** The verdict that was on screen. Carried so "approved despite inconclusive" is visible. */
  outcome: BacktestOutcome
  /**
   * What was unresolved when the human decided.
   *
   * Copied from the proposal rather than re-derived: these are the caveats the
   * reviewer accepted, and re-computing them would let a later change to the
   * proposal silently rewrite what the approval acknowledged.
   */
  acknowledgedOpenQuestions: readonly string[]
  status: "approved"
}

export interface ReviewInput {
  proposal: DetectionProposal
  outcome: BacktestOutcome
  validation: ValidationResult
  decision: ReviewDecisionKind
  reviewer: ReviewerIdentity
  notes?: string
  /** Injectable so a decision's timestamp is assertable. */
  now?: () => string
}

let decisionCounter = 0
let approvalCounter = 0

/**
 * Record a human's decision about a proposal.
 *
 * This is the ONLY function that produces a `ReviewDecision`, and it refuses
 * before it produces anything if the reviewer is not identified as a human. It
 * does not look at the backtest's verdict: a `supported` outcome has no path to
 * `decision: "approved"` here, because nothing in this function reads `outcome`
 * to choose a decision. The decision comes from the caller — which in production
 * is a human, and in a test is a fixture that has to say `kind: "human"`.
 */
export function recordDecision(input: ReviewInput): ReviewDecision {
  requireHuman(input.reviewer)

  // The reviewer's copies must be the proposal's own readings. A record that
  // attests to a validation the proposal does not carry is attesting to
  // something nobody saw.
  requireSameOutcome(input.outcome, input.proposal)
  requireSameValidation(input.validation, input.proposal)

  decisionCounter += 1
  const decision: ReviewDecision = {
    id: `review-${decisionCounter}`,
    proposalId: input.proposal.id,
    proposal: input.proposal,
    outcome: input.outcome,
    validation: input.validation,
    decision: input.decision,
    reviewer: input.reviewer,
    proposalDigest: digestOf(input.proposal),
    ...(input.notes === undefined ? {} : { notes: input.notes }),
    decidedAt: (input.now ?? (() => new Date().toISOString()))(),
  }
  return decision
}

/**
 * Build the approved detection — or refuse.
 *
 * The three refusals, in order, and each is a distinct failure:
 *
 *   the decision is not `"approved"` — a rejected or needs-work decision has no
 *   artifact, which is requirement 3;
 *
 *   the reviewer is not a human — the same check `recordDecision` makes, applied
 *   again because this is the function that mints the artifact and a decision
 *   object could have been hand-built;
 *
 *   the digest does not match — the proposal was edited after review, so the
 *   approval is of a version that no longer exists.
 */
export function buildApproved(decision: ReviewDecision): ApprovedDetection {
  if (decision.decision !== "approved") {
    throw new ReviewRefusedError(
      `refusing to build an approved detection for ${decision.proposalId}: the decision was \`${decision.decision}\`, ` +
        "and only an approval produces an approved artifact — a rejection and a request for work both return the proposal to the author",
    )
  }

  requireHuman(decision.reviewer)

  const currentDigest = digestOf(decision.proposal)
  if (currentDigest !== decision.proposalDigest) {
    throw new ReviewRefusedError(
      `refusing to build an approved detection for ${decision.proposalId}: the proposal has changed since it was ` +
        `reviewed (digest ${decision.proposalDigest} → ${currentDigest}), so the approval is of a version that no longer exists`,
    )
  }

  approvalCounter += 1
  return {
    id: `approved-${approvalCounter}`,
    proposalId: decision.proposal.id,
    candidateId: decision.proposal.candidateId,
    approvedBy: decision.reviewer.id,
    approvedAt: decision.decidedAt,
    proposalDigest: decision.proposalDigest,
    proposal: decision.proposal,
    ir: decision.proposal.ir,
    outcome: decision.outcome,
    acknowledgedOpenQuestions: decision.proposal.openQuestions,
    status: "approved",
  }
}

/**
 * A stable content hash of the proposal's MEANING-BEARING fields.
 *
 * What is IN the digest and what is OUT are both deliberate.
 *
 * IN: everything a reviewer's judgement rests on — which candidate, what the
 * backtest meant and how many firings backed it, the validation verdict, the
 * coverage the plan assumed, the cost windows, both overlap readings, and the
 * open questions that were acknowledged. An edit to any of these changes what
 * the approval means, so it must invalidate the approval.
 *
 * OUT: `compiledAt`, the proposal `id` and the IR's `sourceSpl`. The timestamps
 * and identifiers are not what the reviewer judged, and hashing the rule text
 * would make the digest depend on the parser's output formatting rather than on
 * the rule's meaning. This is a judgement, stated so a reader can disagree with
 * it explicitly rather than discovering it by surprise.
 *
 * The implementation is a deterministic string fold, NOT a cryptographic hash.
 * That is honest about what it is for: this detects an edit between review and
 * build within one process, where the input is a known object and the threat is
 * a careless refactor rather than a forgery. A digest that claimed to be
 * adversarial-proof would invite someone to trust it against a hostile author,
 * which it is not built for and must not be relied on for.
 */
export function digestOf(proposal: DetectionProposal): string {
  const parts = [
    `candidate:${proposal.candidateId}`,
    `ir:${proposal.ir.id}`,
    `validation:${proposal.validation.admissible ? "admissible" : "not-admissible"}`,
    `validation-unavailable:${proposal.validation.unavailableReason ?? "none"}`,
    `outcome:${proposal.outcome.kind}/${proposal.outcome.adequacy}`,
    `firings:${proposal.backtest.firings}`,
    `window:${proposal.backtest.window.earliest}..${proposal.backtest.window.latest}`,
    `coverage:${proposal.backtest.coverage.map((entry) => `${entry.field}=${entry.available ? "usable" : "unusable"}`).join(",")}`,
    `cost:${proposal.cost.unreliable ? "unreliable" : "reliable"}:${proposal.cost.measured.map((entry) => entry.window).join(",")}`,
    `overlap:${proposal.existingDetection.relationship}->${proposal.overlapAtProposal.relationship}`,
    `open:${proposal.openQuestions.join("|")}`,
  ]
  return fnv1a(parts.join("\n"))
}

/**
 * FNV-1a, 32-bit, rendered as 8 hex characters.
 *
 * Chosen because it is short, deterministic across runs and platforms, and has
 * no dependency — the repository has zero runtime dependencies and a digest is
 * not a good reason to acquire the first one. Its collision resistance is
 * deliberately not relied on; see `digestOf`.
 */
function fnv1a(text: string): string {
  let hash = 0x811c9dc5
  for (let index = 0; index < text.length; index += 1) {
    hash ^= text.charCodeAt(index)
    // The FNV prime, applied with Math.imul so the multiply stays in 32 bits
    // rather than losing precision in a double.
    hash = Math.imul(hash, 0x01000193)
  }
  return (hash >>> 0).toString(16).padStart(8, "0")
}

/**
 * The reviewer must be a human, and the check is on the VALUE not the type.
 *
 * The type already makes this awkward to forge — `ReviewerIdentity` has one
 * `kind` member — but a `ReviewDecision` can be hand-built by a caller who
 * writes `as never`, and this is the function that mints the artifact. So the
 * discriminant is re-checked here, and an empty id is refused: "approved by
 * nobody" is not an approval.
 */
function requireHuman(reviewer: ReviewerIdentity): void {
  if (reviewer === undefined || reviewer === null) {
    throw new ReviewRefusedError("refusing: a review decision requires a reviewer, and none was supplied")
  }
  if (reviewer.kind !== "human") {
    throw new ReviewRefusedError(
      `refusing: the reviewer is marked \`${String(reviewer.kind)}\` rather than \`human\` — ` +
        "only a person crosses the last edge, and the pipeline cannot supply one",
    )
  }
  if (typeof reviewer.id !== "string" || reviewer.id.trim().length === 0) {
    throw new ReviewRefusedError("refusing: the reviewer has no identity, so the decision names nobody")
  }
}

/** The reviewer's outcome must be the proposal's own, not a flattering substitute. */
function requireSameOutcome(outcome: BacktestOutcome, proposal: DetectionProposal): void {
  if (outcome.kind !== proposal.outcome.kind || outcome.candidateId !== proposal.outcome.candidateId) {
    throw new ReviewRefusedError(
      `refusing: the decision carries a \`${outcome.kind}\` outcome for ${outcome.candidateId}, but the proposal ` +
        `records \`${proposal.outcome.kind}\` for ${proposal.outcome.candidateId} — the record would attest to a reading nobody saw`,
    )
  }
}

/** The reviewer's validation must be the proposal's own. */
function requireSameValidation(validation: ValidationResult, proposal: DetectionProposal): void {
  if (validation.admissible !== proposal.validation.admissible) {
    throw new ReviewRefusedError(
      `refusing: the decision carries an admissible=${String(validation.admissible)} validation but the proposal records ` +
        `admissible=${String(proposal.validation.admissible)} — the record would attest to a reading nobody saw`,
    )
  }
}
