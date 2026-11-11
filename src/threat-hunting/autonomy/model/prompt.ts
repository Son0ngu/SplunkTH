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
import { actionTypes, allowedFieldsFor } from "./decode.ts"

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
- For an aggregate, choose the most specific executable telemetry concept that
  carries the hypothesis's distinguishing signal. Use "http request" for URI,
  HTTP method, user-agent or web-scanning hypotheses; a generic network event
  cannot answer those questions.
- Every groupBy entry must be either a role exposed by the selected mapping or
  one of that mapping's exact "usableFields". For request-volume hunts, group by
  the mapped client-source field first so the aggregate can surface candidates.
- If the threat gives no explicit time interval, use
  "environment.searchWindowMaxSeconds" as "desiredTimeRangeSeconds" (never more:
  a larger request is refused). Do not shrink an unspecified proactive hunt to
  one day merely for convenience.
- One search sees one window, anchored at the estate's newest event. When
  "environment.estateSpanSeconds" is larger than "searchWindowMaxSeconds", most
  of the history is OUTSIDE that window. Before concluding that nothing is
  there, sweep earlier slices: repeat the aggregate with
  "windowEndOffsetSeconds" set to 1x, 2x, 3x ... the window width. Use the same
  offset for the drill-down and the raw evidence of an entity you found there.
- The first HTTP request-volume aggregate must group by only the mapped client
  source. Adding URI or user-agent to that first group splits one source's count
  into many rows and destroys the outlier ranking. After it surfaces candidates,
  inspect exactly one suspicious client source per raw-evidence action so the
  bounded sample is not diluted across unrelated clients.

READING A DISTRIBUTION — THIS IS HOW YOU FIND THE OUTLIER

- "evidence.candidateEntities" is ordered heaviest-first and each entry carries
  "standing": "ratioToMedian" (how many times the median of that field's
  distribution), "shareOfTotal" and "isLargest". RANK BY "ratioToMedian", NOT by
  the order of the list and NOT by "count" alone: "count" is only meaningful
  beside the population it came from, and a large-but-ordinary count in a busy
  field is not an anomaly while a modest count in a quiet field can be.
- "Abnormally high", "unusual", "outlier" and similar words in the objective are
  claims about a population. They are supported by these numbers and by nothing
  else. Do NOT look for a tool name, a signature or a known-bad value: the
  telemetry will not have told you one, and a hunt that waits for a familiar
  name finds nothing on an estate it has not seen before.
- A high ratio is a LEAD, never a verdict. Backup servers, build agents, NAT
  gateways and monitoring systems are routinely the busiest entity in their
  field. Say in your "reason" that the entity is an outlier, not that it is
  malicious, and let the raw evidence decide.
- When a field's "distinctValues" is very large, a high ratio is weak evidence:
  in a field that is nearly unique per event, every entity looks extreme. Prefer
  a dimension where the population is small enough to rank and large enough to
  have a shape (a handful to a few hundred distinct values).
- DRILL DOWN before retrieving raw events. Once one entity stands out, run
  another RUN_AGGREGATE_SEARCH with "candidateEntityIds" set to that entity and
  "groupBy" set to a DIFFERENT role of the same mapping (what it requested, how
  it identified itself, what it targeted). The result profiles that one entity:
  how many distinct values it carries and which ones dominate. Breadth far
  beyond its peers, or values no ordinary client would send, is the behaviour
  the hypothesis describes; a narrow, ordinary profile is evidence against it.
- "evidence.lastVerdictReason" says why the analyzer reached its last verdict.
  If it asked for a narrower or different question, take that step; do not
  conclude "inconclusive" while searches remain that could answer it.
- If the aggregate surfaced no entity whose standing is remarkable, the
  hypothesis's signal is probably not in the dimension you grouped by. That is a
  reason to try a DIFFERENT dimension or concept, not to conclude the hunt.

${actionSchemaTable()}

WHAT TO RETURN

Return exactly ONE JSON object and nothing else. No prose, no markdown, no code
fences, no explanation before or after. The object must have a "type" field naming
one of the allowed actions, and exactly the fields listed for that type above —
unknown properties are refused rather than ignored, and a missing required field
is refused too.

Every action requires "reason" (one short sentence). "expectedInformationGain"
(a short string) and "uncertainty" (a number in 0..1) are optional. These are
recorded for human review only. They never affect what you may do, and they never
expand a budget.

Do not include step-by-step reasoning, deliberation, or private thought. Explain
the action in one sentence and stop.`

/**
 * The per-action field schema, generated from the decoder's own table.
 *
 * WHY GENERATED AND NOT HAND-WRITTEN
 *
 * The contract used to say "exactly the fields that action type defines" without
 * ever defining them, and a live model responded by inventing its own names —
 * `concept` for `concepts`, `purpose` for `objective` — and omitting every field
 * it was not told about. The schema was the one thing the prompt omitted and the
 * one thing the decoder enforced.
 *
 * Writing it out by hand would make a second copy, and the failure mode of drift
 * is the worst available: a prompt advertising a field the decoder rejects. So
 * the table is read from `decode.ts`, which is where the enforcement lives. If a
 * field is added there and not here, it appears here automatically — the drift
 * this avoids is the model being told less than the decoder allows.
 *
 * TYPES ARE STATED, NOT JUST NAMES. `concepts` and `groupBy` being arrays is not
 * visible in the name, and a model that writes `"concepts": "process creation"`
 * produces a payload the shape check refuses. Saying "array of strings" once, in
 * the prompt, is cheaper than a refusal loop.
 */
function actionSchemaTable(): string {
  const typeOf: Readonly<Record<string, string>> = {
    type: "the action name",
    reason: "string (one short sentence; required on every action)",
    expectedInformationGain: "string (optional)",
    uncertainty: "number in 0..1 (optional)",
    hypothesisId: "string (an id from currentHypotheses)",
    statement: "string",
    observables: "array of strings",
    alternativeExplanations: "array of strings",
    subjects: "array of strings",
    knowledgeKinds: "array of strings, from: telemetry, fields, guidelines, detections, data-models",
    concepts: "array of strings",
    objective: "string (one sentence)",
    desiredTimeRangeSeconds: "number (positive; the system clamps it to its budget)",
    windowEndOffsetSeconds:
      "number (optional, >= 0; ends the window this many seconds before the estate's newest event)",
    groupBy: "array of strings (field ROLE names, e.g. host, user, process)",
    candidateEntityIds:
      "array of strings (ids from a prior aggregate's candidate entities; OPTIONAL on RUN_AGGREGATE_SEARCH, where it narrows the aggregate to those entities)",
    maxSamplesRequested: "number",
    revisedStatement: "string",
    revisedObservables: "array of strings",
    conclusion: "one of: supported, refuted, inconclusive, insufficient-environment",
  }
  const lines: string[] = ["ACTIONS AND THEIR EXACT FIELDS"]
  for (const type of actionTypes()) {
    const fields = allowedFieldsFor(type)
    lines.push("")
    lines.push(`${type}`)
    lines.push(`  fields: ${fields.join(", ")}`)
    // EVERY allowed field is listed, including the shared `type`/`reason` and the
    // two optional rationale fields. The decoder's refusal says "a missing
    // required field is refused", so a model that cannot see `reason` in the
    // table has no way to learn it is required — it is only mentioned in prose
    // further down, which is exactly the reading order failure this section
    // exists to fix. Listing the full accepted set also means the section states
    // the exact-key allowlist: anything not named here is refused, not ignored.
    for (const field of fields) {
      lines.push(`    ${field}: ${typeOf[field] ?? "string"}`)
    }
  }
  return lines.join("\n")
}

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
