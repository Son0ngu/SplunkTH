/**
 * `reviewProposal` — the reviewer call site. DET-01-02.
 *
 * `recordDecision` and `buildApproved` were the only functions in `src/` that
 * nothing called. The §10 human edge existed, was tested, and could not be
 * crossed by anyone — which is the same latent shape TOOLS-01 found one layer
 * down: enforcement that never runs cannot be wrong out loud.
 *
 * This is the caller. It does exactly four things, in this order:
 *
 *   1. RENDER the proposal — the rule, what the backtest did, what the estate
 *      could and could not show, and EVERY open question.
 *   2. ASK one question, and read the answer.
 *   3. RECORD the decision, via `recordDecision`, with the reviewer identity
 *      this process can actually witness.
 *   4. BUILD the approved artifact, via `buildApproved`, when — and only when —
 *      the answer was an approval.
 *
 * WHAT IT CANNOT DO, AND WHY EACH ABSENCE IS STRUCTURAL
 *
 *   It cannot choose the decision from the backtest's verdict. The decision is
 *   the answer to the question, and nothing else is read to produce it. A
 *   `matched` outcome and a `no-firing` outcome take the same path; a rule whose
 *   backtest looks excellent is rejected by typing `reject`, and a rule whose
 *   backtest was inconclusive is approved by typing `approve`. That is what §10
 *   means by "only a human crosses the last edge", and it is enforced by the
 *   absence of any branch on `outcome.kind` in this file rather than by a rule
 *   someone could relax.
 *
 *   It cannot approve by default. An empty answer, a blank line, an EOF and an
 *   unrecognised word all record NOTHING — they do not record a rejection, they
 *   decline to record, and the caller sees `kind: "declined"`. A default of
 *   "approve" would make the boundary a keystroke's width; a default of "reject"
 *   would make an accidental Enter look like a decision. Declining is the only
 *   honest reading of "no answer".
 *
 *   It cannot be driven by anything but a `TerminalPrompt`. There is no flag, no
 *   environment variable, no batch mode and no `--yes`. The one input this
 *   function has is the answer a person types.
 *
 *   It cannot store, publish, deploy, schedule or enable anything. It calls two
 *   functions, writes lines to an injected `write`, and returns. The
 *   `ApprovedDetection` it produces is returned to the caller and nothing else
 *   happens to it — the artifact has no field to publish TO, and this file does
 *   not add one.
 *
 * WHY THE REVIEWER IDENTITY IS ASSERTED HERE AND NOWHERE ELSE
 *
 * `ReviewerIdentity` requires `kind: "human"`, and a caller who writes that is
 * making a claim. This is the one place in the repository where the claim is
 * true rather than asserted: the process is running because a person started it,
 * and it proceeds because a person typed an answer. The id is supplied by the
 * caller — never a constant, never derived from the proposal — so the record
 * names who actually decided.
 */

import type { TerminalPrompt } from "../permissions/approval.ts"
import type { DetectionProposal } from "../threat-hunting/detection/detection-proposal.ts"
import type {
  ApprovedDetection,
  ReviewDecision,
  ReviewDecisionKind,
} from "../threat-hunting/detection/review-decision.ts"
import { buildApproved, recordDecision } from "../threat-hunting/detection/review-decision.ts"

export interface ReviewProposalOptions {
  proposal: DetectionProposal
  /** The terminal. The only input this function has. */
  prompt: TerminalPrompt
  /** Where the rendering goes. Injected so the rendering is assertable. */
  write: (line: string) => void
  /** Who is deciding. Required, and refused when blank — "approved by nobody" is not an approval. */
  reviewerId: string
  /** Injectable so a decision's timestamp is assertable. */
  now?: () => string
}

export type ReviewOutcome =
  | { kind: "recorded"; decision: ReviewDecision; approved?: ApprovedDetection }
  | { kind: "declined"; reason: string }

/**
 * The three words, and what each one does.
 *
 * `needs-work` is NOT a soft approval: it records a decision and produces no
 * artifact, exactly like `rejected`. Nothing downstream branches on the
 * difference, and this file does not invent one.
 */
const ANSWERS: Readonly<Record<string, ReviewDecisionKind>> = {
  approve: "approved",
  approved: "approved",
  a: "approved",
  y: "approved",
  yes: "approved",
  reject: "rejected",
  rejected: "rejected",
  r: "rejected",
  n: "rejected",
  no: "rejected",
  "needs-work": "needs-work",
  needs_work: "needs-work",
  work: "needs-work",
  w: "needs-work",
}

const QUESTION = [
  "",
  "Your decision — type one of:",
  "  approve       record an approval; an approved detection is built and returned",
  "  reject        record a rejection; the proposal returns to its author, nothing is built",
  "  needs-work    record that the rule needs work before it can be judged; nothing is built",
  "",
  "Anything else, including a blank line, records NOTHING.",
  "> ",
].join("\n")

/**
 * Show the proposal, ask, and record what the person said.
 *
 * Deterministic: no clock is read except through the injected `now`, and the
 * only input is the answer.
 */
export async function reviewProposal(options: ReviewProposalOptions): Promise<ReviewOutcome> {
  const reviewerId = options.reviewerId.trim()
  if (reviewerId.length === 0) {
    // Refused BEFORE the question is asked. A review that reached the terminal
    // and then failed on identity would have shown a person a proposal and taken
    // an answer it could not attribute.
    throw new Error(
      "refusing to review: no reviewer id was supplied, and a decision that names nobody is not a decision",
    )
  }

  const { proposal, write } = options
  render(proposal, write)

  const answer = await options.prompt.ask(QUESTION)
  const decisionKind = ANSWERS[answer.trim().toLowerCase()]

  if (decisionKind === undefined) {
    write(`\nNothing recorded — ${JSON.stringify(answer.trim())} is not one of the three words.`)
    write("The proposal is unchanged and still awaiting a human.\n")
    return {
      kind: "declined",
      reason: `${JSON.stringify(answer.trim())} is not one of approve, reject or needs-work`,
    }
  }

  // The reviewer's copies of the outcome and the validation are the PROPOSAL's
  // own, read from it rather than asked for. `recordDecision` refuses a record
  // that attests to a reading the proposal does not carry, and the way to
  // satisfy that is to pass the reading that is on the proposal — not to give a
  // person a second chance to describe it.
  const decision = recordDecision({
    proposal,
    outcome: proposal.outcome,
    validation: proposal.validation,
    decision: decisionKind,
    reviewer: { id: reviewerId, kind: "human" },
    ...(options.now === undefined ? {} : { now: options.now }),
  })

  if (decisionKind !== "approved") {
    write(`\nRecorded ${decision.id}: \`${decisionKind}\` on ${proposal.id}.`)
    write("No approved detection was built — a rejection and a request for work both return the proposal.\n")
    return { kind: "recorded", decision }
  }

  const approved = buildApproved(decision)
  write(`\nRecorded ${decision.id}: \`approved\` on ${proposal.id}.`)
  write(`Built ${approved.id} (digest ${approved.proposalDigest}).`)
  write(
    `It acknowledges ${approved.acknowledgedOpenQuestions.length} open question(s) and is returned to the ` +
      "caller — this command stores nothing and ships nothing.\n",
  )
  return { kind: "recorded", decision, approved }
}

/**
 * Render the proposal for a person.
 *
 * Every open question is printed, numbered, BEFORE the question is asked,
 * because approving acknowledges all of them: `buildApproved` copies
 * `proposal.openQuestions` onto the artifact as `acknowledgedOpenQuestions`, so
 * a reviewer who never saw them would be acknowledging sentences they were not
 * shown.
 */
function render(proposal: DetectionProposal, write: (line: string) => void): void {
  const { ir, backtest, outcome } = proposal

  write(`\n── proposal ${proposal.id} ──`)
  write(`candidate  ${proposal.candidateId}`)
  write(`hypothesis ${proposal.hypothesisId}`)
  write(`compiled   ${proposal.createdAt}`)
  write(`status     ${proposal.status}`)

  write("\n── the rule ──")
  write(ir.sourceSpl)
  write(
    `scopes to  ${ir.search.indexes.length} index(es), ${ir.search.sourcetypes.length} sourcetype(s)` +
      (ir.search.unscopedIndex ? "  ⚠ UNSCOPED — reads every readable index" : ""),
  )
  write(`time       ${ir.timeSemantics}${ir.declaredLookbackSeconds === undefined ? "" : ` (${ir.declaredLookbackSeconds}s)`}`)
  write(`reads      ${ir.fieldsRead.join(", ") || "(none)"}`)
  if (ir.exclusions.length > 0) write(`excludes   ${ir.exclusions.length} pattern(s)`)

  write("\n── the backtest ──")
  write(`window     ${backtest.window.earliest} → ${backtest.window.latest}`)
  write(`firings    ${backtest.firings}`)
  write(`outcome    ${outcome.kind} / ${outcome.adequacy} (${outcome.reason})`)
  write(`           ${outcome.detail}`)
  const unusable = backtest.coverage.filter((entry) => !entry.available)
  write(
    `coverage   ${backtest.coverage.length - unusable.length}/${backtest.coverage.length} field(s) usable` +
      (unusable.length === 0 ? "" : `  ⚠ could not show: ${unusable.map((entry) => entry.field).join(", ")}`),
  )
  if (outcome.limitingFields.length > 0) {
    write(`limiting   ${outcome.limitingFields.join(", ")}`)
  }

  write("\n── the cost ──")
  if (proposal.cost.measured.length === 0) {
    write("measured   nothing — the provider never answered")
  } else {
    for (const entry of proposal.cost.measured) {
      write(`measured   ${entry.window}: ${entry.scannedBytes} bytes, ${entry.rowsReturned} rows`)
    }
  }
  write(`reliability ${proposal.cost.unreliable ? "UNRELIABLE — figures are estimates, not measurements" : "reliable"}`)

  write("\n── overlap with existing detections ──")
  write(`at build time  ${proposal.existingDetection.relationship}`)
  write(`at proposal    ${proposal.overlapAtProposal.relationship}`)
  if (proposal.existingDetection.relationship !== proposal.overlapAtProposal.relationship) {
    write("  ⚠ the two readings disagree — a rule written in the meantime may already cover this")
  }

  write("\n── validation ──")
  write(`admissible ${proposal.validation.admissible}`)
  if (proposal.validation.noExclusionsJustification !== undefined) {
    write(`no-exclusions justification: ${proposal.validation.noExclusionsJustification}`)
  }

  write("\n── open questions (approving acknowledges ALL of these) ──")
  if (proposal.openQuestions.length === 0) {
    write("(none)")
  } else {
    proposal.openQuestions.forEach((question, index) => {
      write(`  ${index + 1}. ${question}`)
    })
  }
}
