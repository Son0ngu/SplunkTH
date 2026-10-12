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
    write(`\nNothing recorded — ${JSON.stringify(answer.trim())} is not one of the three words.\n`)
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
    write(`\nRecorded ${decision.id}: \`${decisionKind}\` on ${proposal.id}.\n`)
    write("No approved detection was built — a rejection and a request for work both return the proposal.\n")
    return { kind: "recorded", decision }
  }

  const approved = buildApproved(decision)
  write(`\nRecorded ${decision.id}: \`approved\` on ${proposal.id}.\n`)
  write(`Built ${approved.id} (digest ${approved.proposalDigest}).\n`)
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
 *
 * EVERY LINE CARRIES ITS OWN TERMINATOR, and that is a correction rather than a
 * style. The first version of this function put a LEADING `\n` on each section
 * header and nothing at all on the lines inside a section. That is only correct
 * if every following write also begins with a newline, and most of them do not:
 * concatenated the way a terminal sees them, the twenty-nine writes below came
 * out as EIGHT lines, and the proposal reached the reviewer as
 * `── proposal proposal-1 ──candidate  detection-…hypothesis …` — one run-on
 * paragraph per section, with the rule and its own scope on the same line.
 *
 * The tests did not catch it. They asserted `lines.join("\n")`, which
 * re-supplies exactly the separators the renderer had failed to emit — a test
 * that reconstructs the output instead of reading it. It was found by running
 * the command, and the regression test beside this one now concatenates the
 * writes the way stdout does.
 */
function render(proposal: DetectionProposal, write: (line: string) => void): void {
  const { ir, backtest, outcome } = proposal
  /** One complete line, terminator included — the shape `write` is named for. */
  const line = (text: string): void => write(`${text}\n`)

  line("")
  line(`── proposal ${proposal.id} ──`)
  line(`candidate  ${proposal.candidateId}`)
  line(`hypothesis ${proposal.hypothesisId}`)
  line(`compiled   ${proposal.createdAt}`)
  line(`status     ${proposal.status}`)

  line("")
  line("── the rule ──")
  line(ir.sourceSpl)
  line(
    `scopes to  ${ir.search.indexes.length} index(es), ${ir.search.sourcetypes.length} sourcetype(s)` +
      (ir.search.unscopedIndex ? "  ⚠ UNSCOPED — reads every readable index" : ""),
  )
  line(`time       ${ir.timeSemantics}${ir.declaredLookbackSeconds === undefined ? "" : ` (${ir.declaredLookbackSeconds}s)`}`)
  line(`reads      ${ir.fieldsRead.join(", ") || "(none)"}`)
  if (ir.exclusions.length > 0) line(`excludes   ${ir.exclusions.length} pattern(s)`)

  line("")
  line("── the backtest ──")
  line(`window     ${backtest.window.earliest} → ${backtest.window.latest}`)
  line(`firings    ${backtest.firings}`)
  line(`outcome    ${outcome.kind} / ${outcome.adequacy} (${outcome.reason})`)
  line(`           ${outcome.detail}`)
  const unusable = backtest.coverage.filter((entry) => !entry.available)
  line(
    `coverage   ${backtest.coverage.length - unusable.length}/${backtest.coverage.length} field(s) usable` +
      (unusable.length === 0 ? "" : `  ⚠ could not show: ${unusable.map((entry) => entry.field).join(", ")}`),
  )
  if (outcome.limitingFields.length > 0) {
    line(`limiting   ${outcome.limitingFields.join(", ")}`)
  }

  line("")
  line("── the cost ──")
  if (proposal.cost.measured.length === 0) {
    // States the FACT, not a cause. It used to read "the provider never
    // answered", which names one reason for an empty `measured` list and asserts
    // it — and the reason is not always that one. In the first real run of this
    // command the provider answered seven guarded searches; what never ran was a
    // cost estimator, because Phase C has not been built. A reviewer reading the
    // old sentence would have concluded something about the provider that the
    // data does not establish, which is the same over-claim as reading a zero
    // count as "we looked and it was quiet".
    line("measured   nothing — no measurement was taken, so the cost is unknown")
  } else {
    for (const entry of proposal.cost.measured) {
      line(`measured   ${entry.window}: ${entry.scannedBytes} bytes, ${entry.rowsReturned} rows`)
    }
  }
  line(`reliability ${proposal.cost.unreliable ? "UNRELIABLE — figures are estimates, not measurements" : "reliable"}`)

  line("")
  line("── overlap with existing detections ──")
  line(`at build time  ${proposal.existingDetection.relationship}`)
  line(`at proposal    ${proposal.overlapAtProposal.relationship}`)
  if (proposal.existingDetection.relationship !== proposal.overlapAtProposal.relationship) {
    line("  ⚠ the two readings disagree — a rule written in the meantime may already cover this")
  }

  line("")
  line("── validation ──")
  line(`admissible ${proposal.validation.admissible}`)
  if (proposal.validation.noExclusionsJustification !== undefined) {
    line(`no-exclusions justification: ${proposal.validation.noExclusionsJustification}`)
  }

  line("")
  line("── open questions (approving acknowledges ALL of these) ──")
  if (proposal.openQuestions.length === 0) {
    line("(none)")
  } else {
    proposal.openQuestions.forEach((question, index) => {
      line(`  ${index + 1}. ${question}`)
    })
  }
}
