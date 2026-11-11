/**
 * TH7C §1/§29: deterministic telemetry-concept selection.
 *
 * WHY THIS IS A NAMED POLICY AND NOT AN INLINE EXPRESSION
 *
 * The TH7B end-to-end hunt exposed a failure that produced a *passing* hunt
 * with a *wrong verdict*. The evidence search was syntactically valid, passed
 * the guard, executed, returned rows, and the analyzer reported `neutral` —
 * about a query that structurally could not contain the indicator. The hunt
 * looked correct in every ledger and answered the wrong question.
 *
 * The cause was concept selection, and the trap is that three plausible rules
 * exist and two of them are wrong:
 *
 *   1. **Mapping array order.** Take `mappings.at(0)`. This picks whichever
 *      concept the mapper happened to emit first, which is declaration order,
 *      which is not a fact about the threat.
 *   2. **Entity-field membership.** Pick the concept whose `fieldMapping`
 *      contains the entity's field. This looks principled and is useless:
 *      `host` maps to `host_name` and `user` maps to `user_name` in EVERY
 *      concept, so the test never disambiguates and rule 1 decides anyway.
 *   3. **`requiredTelemetry` order.** Pick the first required concept. For the
 *      canonical PowerShell-download behaviour that list is
 *      `["file creation", "process creation"]`, so the file concept wins —
 *      and a file-event query cannot carry a command line, so the download
 *      indicator is invisible by construction.
 *
 * The rule that works is to rank by what the BEHAVIOUR says its signal needs.
 * A behaviour that says `process.commandLineRelevant` or
 * `network.downloadsPayload` needs the concept that can carry a command line.
 * That is a fact about the threat, not about the mapper's output order, so it
 * survives reordering of every list involved.
 *
 * WHY A PURE FUNCTION OVER AN EXPLICIT INPUT
 *
 * Same reasoning as `allowedActions` (`allowed-actions.ts`): the selection is a
 * decision that ends up in an audit trail, so it must be reproducible. A pure
 * function of `(behaviour, mappings, requested)` means a ledger record saying
 * "concept = X" can be re-derived years later from inputs that were recorded,
 * rather than depending on the order statements happened to run in.
 *
 * The function never throws and never returns `undefined` for a non-empty
 * mapping list. It is TOTAL, because a selection policy that can fail turns a
 * planning question into an error path, and the caller would then have to
 * invent a fallback — which is how rule 1 gets reintroduced.
 */

import type { ThreatBehavior } from "../types/threat.ts"
import type { TelemetryMapping } from "../types/telemetry.ts"

/**
 * TH7C §1: what the policy decided, and why.
 *
 * `considered` and `ambiguous` exist so the decision is AUDITABLE rather than
 * merely reproducible. A reader of the ledger can see not just which concept
 * won but which ones it beat and whether the win was a tie-break — which is the
 * difference between "the policy chose the process concept" and "the policy
 * could not distinguish two concepts and fell back to alphabetical order".
 */
export interface ConceptSelection {
  /** The chosen concept. Always executable (§1). */
  selected: TelemetryMapping
  /** Why this concept, in one line, for the ledger. */
  reason: string
  /**
   * Every executable concept considered, in rank order. Non-executable
   * concepts are excluded entirely rather than listed last, because they were
   * never candidates (§1: "`selected` must be executable").
   */
  considered: readonly string[]
  /**
   * The concepts that tied with the winner at the top rank, winner included,
   * whenever more than one tied OR the final order was decided by a tie-break
   * rather than by a behaviour signal. Empty means the winner won on signal.
   *
   * §1: "DO NOT silently choose by array order." A non-empty `ambiguous` is the
   * explicit result — the caller can record it, and a reader can see that the
   * choice between these concepts was NOT determined by the threat description.
   */
  ambiguous: readonly string[]
}

/**
 * The concepts a behaviour's signal actually needs, most specific first.
 *
 * Ordered by how much of the behaviour's evidence the concept can carry. The
 * command-line-carrying concept is first when the command line IS the signal,
 * because that is the case that produced the original defect.
 */
function signalConcepts(behaviour: ThreatBehavior): readonly string[] {
  const preferred: string[] = []

  // A request-level hypothesis needs request telemetry. A generic network
  // event can show that two endpoints communicated, but cannot carry URI
  // breadth, HTTP method or scanner user-agent evidence.
  if (behaviour.requiredTelemetryConcepts.includes("http request")) {
    preferred.push("http request")
  }

  // The command line is where a download-and-execute shows up. `network
  // connection` follows because a download is visible from either side, and
  // which one the environment can answer is the mapping's business, not ours.
  if (behaviour.process.commandLineRelevant || behaviour.network.downloadsPayload) {
    preferred.push("process creation", "network connection")
  }

  // A parent/child relationship is only expressible in process telemetry.
  if (behaviour.process.parentChildRelevant) preferred.push("process creation")

  // Writing a file and then executing it is visible in both, but the EXECUTION
  // is the incriminating half, so the process concept is preferred over the file
  // one. This is the ordering that `requiredTelemetry` gets backwards.
  if (behaviour.file.writesThenExecutes) preferred.push("process creation", "file creation")

  if (behaviour.network.makesNetworkConnection || behaviour.network.contactsExternalEndpoint) {
    preferred.push("network connection")
  }

  // Authentication signals. Logon events are the concept that carries a source
  // address and a result code; credential access is often visible in process
  // telemetry as well (LSASS access), so process is offered too.
  if (behaviour.authentication.involvesLogon) {
    preferred.push("authentication", "logon", "process creation")
  }
  if (behaviour.authentication.touchesCredentials || behaviour.authentication.modifiesAccounts) {
    preferred.push("process creation", "authentication", "account modification")
  }

  // Plain file activity, when nothing above claimed a stronger signal.
  if (behaviour.file.createsFile || behaviour.file.modifiesFile) {
    preferred.push("file creation", "file modification")
  }

  return preferred
}

/**
 * How strongly a mapping's verification supports planning a query on it.
 *
 * Used only as a tie-break. A verified concept is preferred to an unverified
 * one because the environment has confirmed the fields exist; an absent one is
 * not a candidate at all (see `selectConcept`), so it never reaches here.
 */
function verificationRank(mapping: TelemetryMapping): number {
  switch (mapping.verification) {
    case "verified":
      return 2
    case "unverified":
      return 1
    case "mismatch":
      return 0
    default:
      // `absent` is filtered out before ranking, but a total function is safer
      // than an exhaustive switch that a future union member could break.
      return -1
  }
}

/**
 * §1/§29: select the telemetry concept a hunt action should run against.
 *
 * The rules, in the order they apply:
 *
 * 1. **Only executable concepts are candidates.** A non-executable concept is
 *    dropped before ranking, so the policy cannot select one and let the
 *    validator refuse the query later for a reason the planner had no way to
 *    anticipate. `mappings` of length zero therefore returns `undefined`, which
 *    is the caller's cue that no query may be planned at all.
 *
 * 2. **An explicit request wins, if it names an executable concept.** When the
 *    planner names concepts on a `RUN_AGGREGATE_SEARCH`, that is a deliberate
 *    choice and second-guessing it would make the policy unaccountable. The
 *    request is matched case-insensitively and by exact concept name only —
 *    never by substring, which would let `"process"` silently match
 *    `"process creation"` and reintroduce the guessing this policy removes.
 *
 * 3. **Otherwise, rank by behaviour signal.** The concept carrying the
 *    behaviour's strongest signal wins. This is rule 3 in the header's table,
 *    and the one the defect demanded.
 *
 * 4. **Ties are broken deterministically, and the tie is RECORDED.** Verified
 *    beats unverified beats mismatch; then the concept whose `usableFields`
 *    cover more of the behaviour's needs; then lexicographic by concept name as
 *    a final total order. Whenever the tie-break did any work — i.e. more than
 *    one executable concept tied at the top rank — `ambiguous` is populated, so
 *    "we could not distinguish these" is a recorded fact rather than a silent
 *    array-order accident.
 *
 * Rule 4 is the one that matters most for §1's prohibition. Lexicographic order
 * is still an arbitrary rule, and the point is NOT that it is better than array
 * order — the point is that `ambiguous` says out loud that a fallback was used,
 * so no reader mistakes the result for a signal-driven choice.
 */
export function selectConcept(
  behaviour: ThreatBehavior,
  mappings: readonly TelemetryMapping[],
  requested: readonly string[] = [],
): ConceptSelection | undefined {
  // (1) executable only. `absent` means the concept does not exist in the
  //     environment at all, so no query may name it.
  const candidates = mappings.filter((mapping) => mapping.verification !== "absent")
  if (candidates.length === 0) return undefined

  const byName = new Map(candidates.map((mapping) => [mapping.concept.toLowerCase(), mapping]))
  const considered = candidates.map((mapping) => mapping.concept)

  // A single candidate needs no ranking, and is not ambiguous.
  if (candidates.length === 1) {
    const only = candidates[0]!
    return {
      selected: only,
      reason: `only executable concept available: ${only.concept}`,
      considered,
      ambiguous: [],
    }
  }

  // (2) an explicit, executable request.
  for (const concept of requested) {
    const match = byName.get(concept.toLowerCase())
    if (match !== undefined) {
      return {
        selected: match,
        reason: `requested concept: ${match.concept}`,
        considered,
        ambiguous: [],
      }
    }
  }

  // (3) rank by behaviour signal. A concept's rank is its position in the
  //     signal list; concepts the behaviour says nothing about rank last and
  //     are then ordered by the tie-break below.
  const signal = signalConcepts(behaviour)
  const rankOf = (mapping: TelemetryMapping): number => {
    const position = signal.indexOf(mapping.concept.toLowerCase())
    return position === -1 ? Number.MAX_SAFE_INTEGER : position
  }

  const sorted = [...candidates].sort((left, right) => {
    const bySignal = rankOf(left) - rankOf(right)
    if (bySignal !== 0) return bySignal

    // (4) tie-break: verification, then field coverage, then name.
    const byVerification = verificationRank(right) - verificationRank(left)
    if (byVerification !== 0) return byVerification

    const byFields =
      Object.keys(right.fieldMapping).length - Object.keys(left.fieldMapping).length
    if (byFields !== 0) return byFields

    return left.concept.localeCompare(right.concept)
  })

  const selected = sorted[0]!
  const topRank = rankOf(selected)
  const tied = sorted.filter((mapping) => rankOf(mapping) === topRank)

  // `ambiguous` is populated when the tie-break actually had to decide: either
  // several concepts shared the winning rank, or NO concept matched the
  // behaviour's signal at all (so every candidate is equally unranked and the
  // winner came entirely from the tie-break).
  const signalDecided = topRank !== Number.MAX_SAFE_INTEGER
  const ambiguous =
    tied.length > 1 || !signalDecided ? tied.map((mapping) => mapping.concept) : []

  const reason = !signalDecided
    ? `no concept matched the behaviour's signal; tie-break chose ${selected.concept} among ${ambiguous.join(", ")}`
    : tied.length > 1
      ? `behaviour signal ranked ${tied.length} concepts equally; tie-break chose ${selected.concept} among ${ambiguous.join(", ")}`
      : `behaviour signal selected ${selected.concept}`

  return { selected, reason, considered, ambiguous }
}

/**
 * §1: the noun the behaviour's signal lives in, for a one-line explanation.
 *
 * Used by callers that want to say WHY a concept was preferred without
 * re-deriving the ranking. Deliberately returns a phrase, not a concept name —
 * the concept name comes from `selectConcept`, and duplicating that lookup here
 * would create two sources of truth for the same decision.
 */
export function describeSignal(behaviour: ThreatBehavior): string {
  if (behaviour.requiredTelemetryConcepts.includes("http request")) {
    return "the signal is the shape and distribution of HTTP requests"
  }
  if (behaviour.process.commandLineRelevant || behaviour.network.downloadsPayload) {
    return "the command line carries the indicator"
  }
  if (behaviour.authentication.involvesLogon || behaviour.authentication.touchesCredentials) {
    return "the signal is a logon or credential event"
  }
  if (behaviour.file.writesThenExecutes) return "the file write precedes an execution"
  if (behaviour.network.makesNetworkConnection) return "the signal is a network connection"
  if (behaviour.file.createsFile || behaviour.file.modifiesFile) return "the signal is a file event"
  return "the behaviour names no strong signal"
}
