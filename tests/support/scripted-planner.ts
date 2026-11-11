/**
 * Scripted planners for TESTS. Not shipped: the product has exactly one planner
 * path (the model planner), and no fallback to a script.
 */
import type { HuntAction } from "../../src/threat-hunting/autonomy/actions.ts"
import type { PlannerHuntState } from "../../src/threat-hunting/autonomy/planner-state.ts"
import type { HuntPlanner, PlannerOutcome } from "../../src/threat-hunting/autonomy/planner.ts"

export * from "../../src/threat-hunting/autonomy/planner.ts"

/**
 * §7/§23: a scripted planner, and why it is first.
 *
 * §23: "Before any LLM planner: implement FakeHuntPlanner."
 *
 * The ordering is not a formality. Every safety property TH7 claims — the closed
 * action union, the allow-list, the validator, the budget, the loop detector —
 * has to hold against a planner whose behaviour is KNOWN, or a failure cannot be
 * attributed. If the first autonomous E2E used a real model, a hunt that
 * terminated unexpectedly could be the model, the prompt contract, the
 * controller, or the environment, and the debugging would start from ambiguity.
 *
 * The fake is scripted rather than random: `script` is an ordered list, each
 * entry is consumed once, and running off the end produces a deterministic
 * failure rather than a silent stop. A random planner would make the E2E
 * non-reproducible, which is the one thing a regression test cannot be.
 */
export class FakeHuntPlanner implements HuntPlanner {
  readonly plannerId = "fake"
  readonly #script: readonly HuntAction[]
  readonly #outcomes: readonly (PlannerOutcome | undefined)[]
  readonly #defaultAction: HuntAction | undefined
  #cursor = 0

  /**
   * @param script  actions to return, in order.
   * @param options.outcomes  optional scripted FAILURES, consumed interleaved —
   *   used by §29/§34 tests to drive malformed/timeout/provider-error paths.
   *
   * A script entry may be `undefined` to fall back to `options.defaultAction`
   * (or a `provider-error` when none is given), which is how a test scripts
   * "turn 3 fails, turn 4 recovers".
   */
  constructor(
    script: readonly HuntAction[],
    options: {
      outcomes?: readonly (PlannerOutcome | undefined)[]
      defaultAction?: HuntAction
    } = {},
  ) {
    this.#script = script
    this.#outcomes = options.outcomes ?? []
    this.#defaultAction = options.defaultAction
  }

  /** §23: how many turns this planner has been asked for. */
  get turnsAsked(): number {
    return this.#cursor
  }

  async nextAction(
    _state: PlannerHuntState,
    signal: AbortSignal,
  ): Promise<PlannerOutcome> {
    if (signal.aborted) return { status: "cancelled", elapsedMs: 0 }

    const index = this.#cursor
    this.#cursor += 1

    const scriptedOutcome = this.#outcomes[index]
    if (scriptedOutcome !== undefined) return scriptedOutcome

    const action = this.#script[index] ?? this.#defaultAction
    if (action === undefined) {
      // Running past the script is a test-authoring error surfacing as a
      // deterministic planner failure — NOT a silent hunt stop.
      return {
        status: "provider-error",
        detail: `script exhausted after ${this.#script.length} action(s)`,
        elapsedMs: 0,
      }
    }
    return { status: "ok", action, elapsedMs: 0 }
  }
}

/**
 * §23: the canonical TH7 sequence, as a reusable script.
 *
 * This is the six-turn shape §23 names:
 *
 *   FORM_HYPOTHESIS → LOOKUP_KNOWLEDGE → VERIFY_TELEMETRY
 *   → RUN_AGGREGATE_SEARCH → RUN_EVIDENCE_SEARCH → CONCLUDE_HUNT
 *
 * Exported because the E2E test and the documentation both refer to it, and a
 * second hand-written copy would drift from this one.
 */
export function canonicalHuntScript(hypothesisId: string): readonly HuntAction[] {
  return [
    {
      type: "FORM_HYPOTHESIS",
      statement:
        "A suspicious PowerShell download occurred on at least one host in the last 30 days.",
      observables: [
        "powershell.exe process creation with a download-related command line",
        "the same host making an outbound connection shortly after",
      ],
      alternativeExplanations: [
        "software deployment tooling that downloads packages",
        "scheduled administrative scripts",
        "a user installing software interactively",
        "backup or inventory agents that fetch payloads",
      ],
      reason: "state the claim so that evidence could refute it, before looking",
    },
    {
      type: "LOOKUP_KNOWLEDGE",
      hypothesisId,
      subjects: ["process creation", "powershell", "command line"],
      knowledgeKinds: ["telemetry", "fields", "detections"],
      reason: "learn how this enterprise documents process telemetry before querying it",
      expectedInformationGain: "find which index and fields the runbook claims carry process creation",
    },
    {
      type: "VERIFY_TELEMETRY",
      hypothesisId,
      concepts: ["process creation"],
      reason: "documented telemetry is not live telemetry — verify what actually exists",
      expectedInformationGain: "confirm process creation is observable and which fields are populated",
    },
    {
      type: "RUN_AGGREGATE_SEARCH",
      hypothesisId,
      objective: "establish whether any host shows download-shaped PowerShell activity",
      concepts: ["process creation"],
      // TW-01: seven days, not thirty. This is the CANONICAL script — the
      // well-formed plan the controller is expected to accept — and a planner
      // asking for thirty days is now stating a window the hard limit refuses, so
      // `validateAction` rejects the action as malformed and the hunt never
      // reaches a search. Seven days is exactly the ceiling, which is the most a
      // caller may ask for and therefore the honest figure for "as much history as
      // this pipeline will look at in one query". The controller clamps whatever it
      // is given to `min(requested, budget, default)` regardless (§11).
      desiredTimeRangeSeconds: 7 * 24 * 60 * 60,
      groupBy: ["host"],
      reason: "prevalence before raw evidence: a single host is as likely to be an install",
      expectedInformationGain: "the set of hosts with matching activity, and how concentrated it is",
    },
    {
      type: "RUN_EVIDENCE_SEARCH",
      hypothesisId,
      objective: "retrieve the narrowing evidence for human review",
      // §19/§34.C: the ids the AGGREGATE surfaced, not names invented for the
      // script. `host-001` is the loudest host in the census and also the benign
      // one — its command line is a plain `Get-Process` — so an evidence search
      // that named only the top count would retrieve a clean host and report
      // `neutral`. Both hosts carrying the download are named, which is also
      // what `minDistinctHostsForSupport` (default 2) requires before the
      // analyzer will call an indicator distributed rather than isolated.
      candidateEntityIds: ["host_name:host-014", "host_name:host-022"],
      // TW-01: same ceiling as the aggregate above — see the note there.
      desiredTimeRangeSeconds: 7 * 24 * 60 * 60,
      maxSamplesRequested: 4,
      reason: "the aggregate surfaced two hosts; retrieve both their event sets for review",
      expectedInformationGain: "the command lines behind the aggregate count, and whether they are benign",
    },
    {
      type: "CONCLUDE_HUNT",
      hypothesisId,
      conclusion: "supported",
      reason: "the evidence chain supports the claim and the environment could answer it",
    },
  ]
}
