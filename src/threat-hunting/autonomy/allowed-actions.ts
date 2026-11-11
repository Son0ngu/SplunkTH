/**
 * TH7 §9: the deterministic allow-list.
 *
 * §9: "HuntController must compute allowedNextActions deterministically from
 * current state. ... The model cannot choose an action not in this set."
 *
 * WHY THIS IS A PURE FUNCTION OVER AN EXPLICIT INPUT
 *
 * The allow-list is the single point where "what may happen next" is decided. If
 * it were computed inline in the controller loop, it would be entangled with the
 * controller's mutation of state, and "the planner was allowed to do X" would be
 * a fact about the order statements happened to run in. As a pure function of a
 * small input struct it is reproducible, testable in isolation, and — the part
 * that matters for an audit — the SAME input always produces the SAME list, so a
 * ledger record saying "allowed: [...]" can be re-derived years later.
 *
 * It is deliberately generous within its bounds. The allow-list says what is
 * LEGAL, not what is WISE: it will happily allow four aggregate searches in a
 * row when the budget permits, because second-guessing the planner's
 * investigation strategy is not this function's job. What it will not do is
 * allow an action the environment cannot support, or one whose prerequisites do
 * not exist.
 */

import type { HuntActionType } from "./actions.ts"
import type {
  EvidenceAvailability,
  KnowledgeAvailability,
} from "../types/telemetry.ts"

/**
 * The minimal state the policy reads.
 *
 * NOT `PlannerHuntState` — deliberately. The planner-visible state is shaped for
 * a model to read (§8); this is shaped for the policy to decide. Keeping them
 * separate means a change to what the planner SEES cannot silently change what
 * the planner MAY DO, which would be a security-relevant edit disguised as a
 * prompt-engineering one.
 */
export interface AllowedActionInput {
  /** How many hypotheses currently exist. */
  hypothesisCount: number
  /** How many are still `open` (not yet concluded). */
  openHypotheses: number
  /** Whether any telemetry mapping is executable. */
  hasExecutableMapping: boolean
  /** Whether any concept has been verified against the live environment. */
  hasLiveVerification: boolean
  /** Whether an aggregate has produced candidate entities to narrow to. */
  hasCandidateEntities: boolean
  /** Whether at least one search has produced evidence. */
  hasEvidence: boolean
  knowledgeAvailability: KnowledgeAvailability
  evidenceAvailability: EvidenceAvailability
  /**
   * §19: the telemetry-verification CEILING, so rule (5b) can tell whether a
   * verification turn has run at all.
   *
   * `remaining.telemetryVerificationsRemaining` alone cannot say: from a full
   * budget a remaining count equal to the ceiling means "none yet", and the
   * policy has no way to know the ceiling. Passing the limit keeps the two
   * numbers that have to be compared in the same object.
   */
  maxTelemetryVerifications: number
  /** §11: remaining counts, so the list excludes actions with no budget left. */
  remaining: {
    plannerTurnsRemaining: number
    hypothesesRemaining: number
    knowledgeLookupsRemaining: number
    telemetryVerificationsRemaining: number
    aggregateSearchesRemaining: number
    evidenceSearchesRemaining: number
    refinementsRemaining: number
  }
}

/**
 * §9: compute the allow-list.
 *
 * The rules, and why each is the way it is:
 *
 * 1. **Nothing at all when there are no turns left.** §13
 *    `planner-budget-exhausted` is the outcome then, and offering actions the
 *    controller will refuse would turn a clean budget stop into a stream of
 *    invalid actions attributed to the planner.
 *
 * 2. **FORM_HYPOTHESIS is legal while any hypothesis budget remains.** §24's
 *    objective is stated once, and §23's canonical script OPENS with
 *    FORM_HYPOTHESIS — the planner's first act is to state the claim it intends
 *    to test, and the controller must be able to accept that statement rather
 *    than have pre-empted it.
 *
 *    This is the one rule that had to be weakened from `hypothesisCount === 0`,
 *    and the reason is worth recording. The controller used to pre-build a
 *    hypothesis from `HypothesisBuilder` before the loop, which made
 *    FORM_HYPOTHESIS unreachable and the whole script start with a refusal. The
 *    fix is NOT to skip the builder — its statement, observables and
 *    alternatives are deterministic and better than an empty shell — but to let
 *    the planner's FORM_HYPOTHESIS turn REVISE that first hypothesis in place
 *    when the planner names the behavior's own hypothesis id. A second
 *    hypothesis under a different id is still a new entry on the chain.
 *
 *    The guard against thrashing is the budget, not this rule: `maxHypotheses`
 *    bounds how many may exist, and §14's loop detector catches a planner that
 *    re-forms the same claim without progress.
 *
 * 3. **REFINE_HYPOTHESIS requires an open hypothesis.** Refining a concluded
 *    hypothesis is how a hunt re-opens a question it already answered, which
 *    `canTransition` (`types/hypothesis.ts`) refuses at the type level. Offering
 *    the action would produce a guaranteed-invalid choice.
 *
 * 4. **Knowledge and telemetry lookups require an open hypothesis to attach
 *    to.** Both actions carry `hypothesisId`. §16/§17 make them lookups ABOUT
 *    something; a lookup attached to nothing has no subject to resolve.
 *
 * 5. **Evidence-plane actions are removed entirely when evidence is
 *    unavailable.** §35: "Knowledge up / Evidence down: planner may enrich
 *    hypotheses, but executable hunt must not claim environment verification."
 *    Not offered-and-refused — ABSENT. A planner that cannot see the option
 *    cannot spend a turn discovering it is forbidden.
 *
 * 6. **RUN_EVIDENCE_SEARCH requires candidate entities.** §19/§34.C: this is
 *    what makes "raw evidence before aggregation" unrepresentable. Before an
 *    aggregate there is no entity to name.
 *
 * 7. **CONCLUDE_HUNT is always available when a hypothesis is open.** Even with
 *    no evidence at all, `inconclusive` is a legitimate and useful conclusion —
 *    §6 of the hypothesis type calls merging it with `needs-more-evidence` "the
 *    most common real failure of threat hunting". A hunt that cannot conclude
 *    honestly will loop until the budget stops it.
 */
export function allowedActions(input: AllowedActionInput): readonly HuntActionType[] {
  const allowed: HuntActionType[] = []
  const { remaining } = input

  // (1) no turns left — the controller terminates, so nothing is legal.
  if (remaining.plannerTurnsRemaining <= 0) return []

  const evidencePlaneUsable = input.evidenceAvailability !== "unavailable"
  const hasOpenHypothesis = input.openHypotheses > 0

  // (2) forming the first (or a further) hypothesis.
  if (remaining.hypothesesRemaining > 0) {
    // NOT gated on knowledge: the interpreter derives the behaviour from the
    // THREAT TEXT, so a hunt whose knowledge plane is entirely down still has
    // something to be about. Gating this on knowledge made a canonical plan
    // that opens with FORM_HYPOTHESIS stall on two invalid actions before it
    // ever asked the evidence plane anything.
    allowed.push("FORM_HYPOTHESIS")
  }

  if (hasOpenHypothesis) {
    // (3) refinement — a new revision, never a mutation (§20).
    if (remaining.refinementsRemaining > 0) {
      allowed.push("REFINE_HYPOTHESIS")
    }

    // (4) knowledge lookup.
    if (
      remaining.knowledgeLookupsRemaining > 0 &&
      input.knowledgeAvailability !== "unavailable"
    ) {
      allowed.push("LOOKUP_KNOWLEDGE")
    }

    // (5) telemetry verification + searches — evidence plane only.
    if (evidencePlaneUsable) {
      if (remaining.telemetryVerificationsRemaining > 0) {
        allowed.push("VERIFY_TELEMETRY")
      }
      // (5b) §19: an AGGREGATE requires the telemetry step first.
      //
      // Without this, a planner's opening action could be a search: the seeded
      // hypothesis exists before the loop starts, so `hasOpenHypothesis` is true
      // on turn 1 and rule (5) offered the search immediately. The turn was
      // accepted and EXECUTED — a real query, before anything had established
      // which fields the environment actually carries. That is the failure
      // TH7A's "do not generate SPL until enough telemetry mapping exists"
      // exists to prevent, and the entity rule (6) cannot catch it because an
      // aggregate names no entities.
      //
      // The signal is the VERIFICATION COUNTER, and it is chosen deliberately
      // over the two obvious-looking alternatives:
      //
      //   - `hasExecutableMapping` is computed from the same mapping scan and is
      //     true from turn 0, so it gates nothing.
      //   - `hasLiveVerification` requires a mapping whose `verification` is
      //     `"verified"`, which needs a field BOTH documented and live-observed
      //     at usable coverage. The synthetic environment deliberately degrades
      //     `parent_process_name` to 12% coverage, and the mapper takes the
      //     WORST status across a concept's fields — so the concept the canonical
      //     hunt actually searches on can never be `"verified"`, and that gate
      //     would permanently deadlock every hunt.
      //
      // `telemetryVerificationsRemaining < maxTelemetryVerifications` is exact,
      // needs no new plumbing, and is the thing the rule is about: a
      // `VERIFY_TELEMETRY` turn has completed, so the environment has been
      // re-profiled against the hypothesis before any query is planned from it.
      // §23's canonical script already orders the four steps this way, so the
      // allow-list now agrees with the sequence the hunt is designed around
      // rather than permitting a shortcut past it.
      const telemetryVerified =
        remaining.telemetryVerificationsRemaining < input.maxTelemetryVerifications
      if (
        remaining.aggregateSearchesRemaining > 0 &&
        remaining.plannerTurnsRemaining > 0 &&
        telemetryVerified &&
        input.hasExecutableMapping
      ) {
        allowed.push("RUN_AGGREGATE_SEARCH")
      }
      // (6) evidence search needs entities AND something to have verified a
      // concept against — narrowing raw events without knowing which fields
      // exist would produce a query the mapper cannot build.
      if (
        remaining.evidenceSearchesRemaining > 0 &&
        input.hasCandidateEntities &&
        input.hasExecutableMapping
      ) {
        allowed.push("RUN_EVIDENCE_SEARCH")
      }
    }

    // (7) concluding is always legal for an open hypothesis.
    allowed.push("CONCLUDE_HUNT")
  }

  return allowed
}

/**
 * §9/§34.J: is this action type in the allow-list?
 *
 * The controller's validator calls this. Kept as a named function rather than an
 * inline `.includes` so the ledger can record the same question it answered.
 */
export function isAllowed(
  action: HuntActionType,
  allowed: readonly HuntActionType[],
): boolean {
  return allowed.includes(action)
}

/**
 * §35: a one-line explanation of why the allow-list looks the way it does.
 *
 * Recorded on every `PlannerLedger` entry, so an auditor reading "allowed: []"
 * does not have to reconstruct which plane was down. This is the difference
 * between an audit trail and a log.
 */
export function explainAllowList(
  input: AllowedActionInput,
  allowed: readonly HuntActionType[],
): string {
  if (allowed.length === 0) {
    if (input.remaining.plannerTurnsRemaining <= 0) {
      return "no planner turns remain"
    }
    if (input.openHypotheses === 0 && input.hypothesisCount === 0) {
      return "no hypothesis exists and none may be formed"
    }
    return "no action is legal in the current state"
  }
  const notes: string[] = []
  if (input.evidenceAvailability === "unavailable") {
    notes.push("evidence plane unavailable — all evidence actions withheld (§35)")
  }
  if (input.knowledgeAvailability === "unavailable") {
    notes.push("knowledge plane unavailable — lookups withheld (§35)")
  }
  if (input.openHypotheses === 0) {
    notes.push("no open hypothesis")
  }
  if (!input.hasCandidateEntities) {
    notes.push("no candidate entities — evidence search unavailable until an aggregate surfaces some (§19)")
  }
  if (!input.hasExecutableMapping) {
    notes.push("no executable telemetry mapping — search actions withheld (§11)")
  }
  return notes.length > 0
    ? `${allowed.length} action(s) allowed; ${notes.join("; ")}`
    : `${allowed.length} action(s) allowed; both planes available`
}
