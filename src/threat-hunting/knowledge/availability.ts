/**
 * Knowledge Plane availability, derived from the LEDGER — brief TH6C §1.
 *
 * THE SEAM THIS REPLACES
 *
 * TH6B exposed retrieval health through implementation-specific properties on
 * the provider — `lastRetrievalFailed`, `lastFailureCategory` — read
 * structurally because they are not part of `KnowledgeProvider`. The
 * orchestrator duck-typed its way to a health verdict.
 *
 * That was wrong in a way that is easy to miss: the verdict depended on which
 * CLASS the provider happened to be, so a provider that reported failures one
 * way was believed and one that reported them another way was not. §1 removes
 * it. Availability now comes from `KnowledgeLedger` records belonging to the
 * current retrieval batch, which every provider writes and which the hunt
 * already keeps for audit. The ledger is the authority for retrieval health.
 *
 * `KnowledgeProvider` is NOT widened to carry health flags (§3: the contract is
 * the system's boundary, and widening it to fit one implementation is exactly
 * what the brief forbids). The ledger already had everything needed.
 *
 * ── NOT-FOUND IS NOT A FAILURE ────────────────────────────────────────────
 *
 * The distinction this module exists to preserve, and the one most likely to be
 * lost by a careless implementation:
 *
 *   `not-found`  the provider ANSWERED that it has nothing. An answer.
 *   `provider-error` / `timeout` / `invalid`  the call FAILED. Not an answer.
 *
 * A rule written as "anything that is not success is a failure" collapses them,
 * which is §9's "absence of knowledge is not evidence of absence" inverted at
 * the availability layer: an enterprise that documents nothing about a concept
 * would be reported as having a broken knowledge plane. Both directions are
 * wrong and both are tested.
 */

import type { KnowledgeOperation } from "./notebooklm/transport.ts"
import type { KnowledgeRetrievalRecord } from "./knowledge-ledger.ts"
import type { KnowledgeAvailability } from "../types/telemetry.ts"

/**
 * What one required operation did.
 *
 * `answered-nothing` is deliberately NOT folded into `failed`. It is the
 * `not-found` case, and it is an answer that happens to be empty.
 */
export type OperationDisposition = "answered" | "answered-nothing" | "failed"

export interface AvailabilityInput {
  /**
   * The records of THIS retrieval batch only, in the order they were recorded.
   *
   * Scoping matters: `KnowledgeLedger.forHypothesis(id)` is NOT usable here.
   * A §17-conformant provider keeps its own ledger and does not know a
   * hypothesis id, so its records carry `hypothesisId: undefined` and a
   * hypothesis-scoped filter would drop exactly the failures that matter —
   * reporting `available` for a completely dead knowledge plane. That is the
   * silent degradation correction 1 exists to prevent, so the batch is
   * identified by RECORDED IDS captured as the batch was written.
   */
  records: readonly KnowledgeRetrievalRecord[]
  /**
   * Which operations the hypothesis actually REQUIRED knowledge from.
   *
   * A failure outside this set does not degrade the hunt: a `fields` lookup on
   * a sourcetype the hypothesis never needs is not a knowledge outage.
   */
  requiredOperations: readonly KnowledgeOperation[]
}

export interface AvailabilityResult {
  availability: KnowledgeAvailability
  /** Per-operation disposition, so `partial` can say WHICH part. */
  perOperation: Partial<Record<KnowledgeOperation, OperationDisposition>>
  /** Operations that answered but had nothing (an answer; NOT a degradation). */
  notFoundOperations: readonly KnowledgeOperation[]
  /** Operations that genuinely failed. */
  failedOperations: readonly KnowledgeOperation[]
  /**
   * Required operations for which no record exists at all.
   *
   * Reported for AUDIT, and deliberately NOT a degradation. The hunt's ledger
   * records outcomes that need explaining — failures above all — while a
   * lookup that simply worked leaves no entry, because "it worked" is the
   * expected case and recording it would fill the ledger with noise.
   *
   * An earlier revision of this module treated an unrecorded required
   * operation as degradation. It made every healthy hunt report `partial`,
   * which is worse than useless: a flag that is always on carries no
   * information, and the one hunt that genuinely ran blind would have been
   * indistinguishable from the ordinary ones. The signal has to be RARE to
   * mean anything.
   */
  unrecordedOperations: readonly KnowledgeOperation[]
}

/** §9: has this record's operation genuinely failed, as opposed to merely having nothing? */
function dispositionOf(record: KnowledgeRetrievalRecord): OperationDisposition {
  switch (record.status) {
    case "success":
    case "partial":
      return "answered"
    case "not-found":
      // The answer is "I have nothing", which is still an answer.
      return "answered-nothing"
    default:
      // Everything else is an outage by construction. The exhaustive switch
      // above names the three answering statuses explicitly rather than testing
      // `TRANSIENT_STATUSES`, deliberately: `not-found` is in neither list, so a
      // membership test would have to be paired with a comment explaining that
      // it is absent on purpose — and the next reader would have to trust the
      // comment. Naming what answers makes the omission of `not-found` from the
      // failure path visible in the code instead.
      return "failed"
  }
}

export function deriveKnowledgeAvailability(
  input: AvailabilityInput,
): AvailabilityResult {
  const perOperation: Partial<Record<KnowledgeOperation, OperationDisposition>> = {}
  const notFoundOperations: KnowledgeOperation[] = []
  const failedOperations: KnowledgeOperation[] = []
  const unrecordedOperations: KnowledgeOperation[] = []

  for (const record of input.records) {
    const disposition = dispositionOf(record)
    // A later record for the same operation supersedes an earlier one — the
    // batch may retry, and the final word is what the hunt actually had.
    perOperation[record.operation] = disposition
    if (disposition === "failed" && !failedOperations.includes(record.operation)) {
      failedOperations.push(record.operation)
    }
    if (disposition === "answered-nothing" && !notFoundOperations.includes(record.operation)) {
      notFoundOperations.push(record.operation)
    }
  }

  // Required operations that produced no record at all. Not a failure we can
  // name, but not an answer either — so it must not count toward AVAILABLE.
  for (const operation of input.requiredOperations) {
    if (perOperation[operation] === undefined) {
      unrecordedOperations.push(operation)
    }
  }

  const requiredFailed = input.requiredOperations.filter((operation) =>
    failedOperations.includes(operation),
  )
  const requiredAnswered = input.requiredOperations.filter((operation) => {
    const disposition = perOperation[operation]
    return disposition === "answered" || disposition === "answered-nothing"
  })

  let availability: KnowledgeAvailability
  if (input.requiredOperations.length === 0) {
    // Nothing was required, so nothing can be missing. A hunt that needs no
    // knowledge cannot be knowledge-degraded by its absence.
    availability = "available"
  } else if (requiredAnswered.length === 0 && requiredFailed.length > 0) {
    // §1: UNAVAILABLE is the TOTAL-LOSS case — nothing required answered and at
    // least one failed. Not "some failures".
    availability = "unavailable"
  } else if (requiredFailed.length > 0) {
    // §1: PARTIAL is some useful retrievals while others failed.
    availability = "partial"
  } else {
    // Everything required answered. Operations with no record are ones that
    // worked quietly; they do not degrade the hunt.
    availability = "available"
  }

  return {
    availability,
    perOperation,
    notFoundOperations,
    failedOperations,
    unrecordedOperations,
  }
}
