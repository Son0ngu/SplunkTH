/**
 * TH7C §7/§8: the planner system contract and the state renderer.
 *
 * WHY THE CONTRACT IS A CONSTANT AND NOT ASSEMBLED PER CALL
 *
 * §7's contract is the same on every turn. Keeping it as one exported string
 * means a change to the planner's instructions is a reviewable diff to a single
 * constant, rather than an emergent property of string concatenation spread
 * across branches. The per-turn variation lives entirely in the STATE, which is
 * data the model reads — not instructions it must interpret correctly.
 *
 * WHY THERE IS NO CHAIN-OF-THOUGHT REQUEST (§8)
 *
 * §8 permits bounded metadata (`reason`, `expectedInformationGain`,
 * `uncertainty`) and forbids private reasoning. The contract therefore asks for
 * those three fields and never invites step-by-step deliberation. This is not
 * only a privacy position: reasoning text would be stored on the ledger, would
 * vary between runs, and nothing in the system reads it — so it would be
 * unbounded state that exists solely to look informative.
 *
 * The `reason` field is also NOT consulted by policy (§28). It is stored and
 * displayed. The contract says so, so a model cannot reasonably believe that a
 * persuasive `reason` expands what it is allowed to do.
 */

import type { PlannerHuntState } from "../planner-state.ts"

/**
 * §7: the planner's standing instructions.
 *
 * Written in the second person and ordered so the CONSTRAINTS precede the
 * OUTPUT FORMAT: a model that reads the schema first tends to produce
 * well-formed JSON that violates the constraints it skimmed.
 */
export const PLANNER_CONTRACT = `You are the planning component of an automated threat-hunting system.

Your job is to choose exactly ONE next action, from the actions the system tells you are allowed.

WHAT YOU ARE NOT

- You do not execute searches. You never write, see, or supply a query.
- You do not decide what is true in the environment. Evidence and analysis decide that.
- You cannot override budgets, query guards, reconciliation results, or availability.
- You cannot expand the allowed action list. It is computed from state, not from your judgement.
- You cannot publish, save, schedule, deploy, or enable anything. Those actions do not exist here.

HOW TO CHOOSE

- Choose only from "allowedNextActions". An action outside that list will be refused.
- Prefer cheap information-gathering before retrieving raw evidence.
- Do not repeat an action unless the state has materially changed since it last ran.
- Conclude when further bounded actions are unlikely to change the assessment.
- Naming an entity that no prior aggregate surfaced will be refused. Raw evidence
  requires an entity the aggregate actually produced.

WHAT TO RETURN

Return exactly ONE JSON object and nothing else. No prose, no markdown, no code
fences, no explanation before or after. The object must have a "type" field naming
one of the allowed actions, and exactly the fields that action type defines —
unknown properties are refused rather than ignored.

Include a short "reason" sentence. You may also include "expectedInformationGain"
and "uncertainty" (a number in 0..1). These are recorded for human review only.
They never affect what you may do, and they never expand a budget.

Do not include step-by-step reasoning, deliberation, or private thought. Explain
the action in one sentence and stop.`

/**
 * §8: the per-turn state, rendered as compact text.
 *
 * WHY JSON AND NOT PROSE
 *
 * The state is already a structured, bounded object (`PlannerHuntState`). JSON
 * is the form that CANNOT silently lose a field during rendering — a prose
 * renderer is a place where a future field is simply forgotten, and the model
 * then plans against a state that is missing something the ledger believes it
 * was shown. The contract above explains what to do; the state below is data.
 *
 * `JSON.stringify` is deterministic for a given object, so two turns with equal
 * state render identically — which is what makes §15's "material progress"
 * check meaningful rather than dependent on key ordering.
 */
export function renderState(state: PlannerHuntState): string {
  return JSON.stringify(state, null, 2)
}

/**
 * §9: validation feedback for the turn after a refusal.
 *
 * The controller already re-invokes the planner after an invalid action, and
 * `PlannerHuntState` already carries `rejectedConclusions` and `recentActions`.
 * What this adds is the CATEGORY vocabulary from §10 — so the model is told
 * "that action is not allowed in this state", not handed a stack trace, and not
 * left to infer the reason from a difference in the state.
 *
 * Returns `undefined` when there is nothing to report, so the caller can omit
 * the section entirely rather than render an empty one.
 */
export function renderFeedback(feedback: PlannerFeedback | undefined): string | undefined {
  if (feedback === undefined) return undefined
  const lines = [
    `Your previous action was REFUSED.`,
    `Category: ${feedback.category}`,
    `Reason: ${feedback.detail}`,
    `It was NOT executed, and the state did not change as if it had.`,
    `Choose a different action from allowedNextActions, or choose the same action only if you can make it valid.`,
  ]
  return lines.join("\n")
}

/**
 * §9/§10: one refusal, in the vocabulary the next turn is told about.
 *
 * `category` is a `PlannerFailureCategory` value at the call site; typed as a
 * string here to avoid this module importing the error module purely for a
 * type, since the contract is also used by callers that assemble feedback from
 * the validator rather than from the decoder.
 */
export interface PlannerFeedback {
  category: string
  /** One line. Already safe to show the model — never a stack trace (§9). */
  detail: string
}

/**
 * §7: assemble the transport request.
 *
 * The single place a `PlannerRequest` is built, so "the model receives the
 * contract, the state, and optionally one refusal" is a fact about one function
 * rather than a convention several call sites might drift from.
 */
export function buildPlannerRequest(
  state: PlannerHuntState,
  feedback?: PlannerFeedback,
): { contract: string; state: PlannerHuntState } {
  const rendered = renderFeedback(feedback)
  return {
    contract: rendered === undefined ? PLANNER_CONTRACT : `${PLANNER_CONTRACT}\n\n${rendered}`,
    state,
  }
}
