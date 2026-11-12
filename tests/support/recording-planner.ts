/**
 * Wraps any planner and keeps a copy of every state it was shown.
 *
 * Use it to assert on what the planner SAW (candidate entities, verdict
 * reasons, allowed actions) rather than on what the controller did.
 */

import type { HuntPlanner, PlannerOutcome } from "../../src/threat-hunting/autonomy/planner.ts"
import type { PlannerHuntState } from "../../src/threat-hunting/autonomy/planner-state.ts"

export class RecordingPlanner implements HuntPlanner {
  readonly plannerId: string
  /** One entry per planner call, in order. Deep copies, safe to inspect later. */
  readonly states: PlannerHuntState[] = []
  readonly #inner: HuntPlanner

  constructor(inner: HuntPlanner) {
    this.#inner = inner
    this.plannerId = inner.plannerId
  }

  nextAction(state: PlannerHuntState, signal: AbortSignal): Promise<PlannerOutcome> {
    this.states.push(JSON.parse(JSON.stringify(state)) as PlannerHuntState)
    return this.#inner.nextAction(state, signal)
  }
}
