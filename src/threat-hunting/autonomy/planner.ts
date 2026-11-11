/**
 * TH7 §7/§30: the planner contract.
 *
 * §7: "Define a provider-independent planner contract. ... Do not tie
 * HuntController directly to DeepSeek."
 *
 * WHY THE CONTRACT IS THIS SMALL
 *
 * One method, one state in, one action out. There is deliberately no `tools`
 * parameter, no `session`, no `provider`, and no way for a planner to reach back
 * into the controller. A planner is a function from state to intent, and
 * everything it is permitted to influence is visible in `PlannerHuntState`.
 *
 * The `AbortSignal` is the one concession to being a live call: §36 requires
 * cancellation to stop the planner call, the bounded operation it started, and
 * the controller loop, and a planner that cannot be interrupted would make the
 * first of those impossible.
 *
 * The failure modes a planner may signal are enumerated (§29) rather than
 * expressed as thrown errors, because the controller must record WHICH failure
 * happened — a provider outage (§13 `planner-error`) and malformed output (§29
 * corrective feedback) have different, deterministic consequences, and catching
 * an untyped `throw` cannot tell them apart.
 */

import type { HuntAction } from "./actions.ts"
import type { PlannerHuntState } from "./planner-state.ts"

/**
 * §29: the outcome of one planner call.
 *
 * `status: "ok"` with an action is the normal path. Every other status is a
 * failure the controller records and reacts to deterministically — none of them
 * is silently converted into an action.
 *
 * §29: "Do not silently synthesize planner decisions." A provider outage must
 * NOT produce a plausible-looking action, because that would make the hunt look
 * autonomous while it was in fact stopped.
 */
export type PlannerOutcome =
  | { status: "ok"; action: HuntAction; elapsedMs: number }
  | { status: "malformed"; detail: string; elapsedMs: number }
  | { status: "timeout"; detail: string; elapsedMs: number }
  | { status: "provider-error"; detail: string; elapsedMs: number }
  | { status: "cancelled"; elapsedMs: number }

/**
 * §7: the planner contract.
 *
 * `nextAction` receives the state and returns an OUTCOME, not an action. That
 * distinction is what lets the controller distinguish "the planner chose badly"
 * from "the planner could not be reached" (§29), which a bare
 * `Promise<HuntAction>` cannot express without exceptions carrying meaning.
 */
export interface HuntPlanner {
  /** Identifies the planner in the ledger. `"fake"`, `"deepseek"`, … */
  readonly plannerId: string
  nextAction(state: PlannerHuntState, signal: AbortSignal): Promise<PlannerOutcome>
}
