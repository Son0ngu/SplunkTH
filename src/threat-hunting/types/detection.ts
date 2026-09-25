/**
 * Detection candidates — brief §22 through §24.
 *
 * §23 is the constraint this file exists to enforce in the type system:
 *
 *   "Hunt query != alert rule."
 *
 * A hunt query is written to ANSWER A QUESTION once, by a human, in a session.
 * An alert rule is written to RUN FOREVER, unattended, against production, and
 * every false positive it produces costs an analyst real time. The two have
 * different requirements — a hunt may be broad and exploratory; a rule must be
 * narrow, must name its known false positives, and must state what would make it
 * fire wrongly.
 *
 * §23 adds: "Do not copy the last hunting SPL blindly into
 * DetectionCandidate.spl." That is why `DetectionCandidate` requires
 * `derivedFromEvidence` and `knownFalsePositives` — a candidate assembled by
 * copying the last query cannot honestly fill those in, and the type makes the
 * omission visible rather than silent.
 */

/**
 * §22. Deliberately NOT "production-ready".
 *
 * A detection that has never run against the enterprise's real data, and whose
 * false-positive profile is predicted rather than observed, is a CANDIDATE. The
 * type says so, so that a later integration cannot promote it by usage.
 */
export type DetectionStatus =
  | "candidate"      // constructed from hunt evidence, unvalidated
  | "validated"      // ran against production data, FP rate observed
  | "deprecated"

/** §23: how a hunting query and an alert rule differ, as data. */
export interface HuntVersusDetection {
  /** The SPL that answered the hunt question. Retained for traceability ONLY. */
  huntSpl: string
  /**
   * Why the detection's SPL is not the hunt's SPL. Required.
   *
   * A candidate whose reason is empty or trivial has not been constructed, it
   * has been copied — and this field is where that becomes visible.
   */
  whyNotIdentical: string
  /** What the rule adds that the hunt query did not need. */
  additionsForProduction: readonly string[]
}

/** §24: how a candidate relates to a detection the enterprise already has. */
export type ExistingDetectionRelationship =
  | "covered"           // an existing rule already detects this
  | "partially-covered" // an existing rule covers part of it
  | "gap"               // nothing detects this
  | "duplicate-risk"    // a near-identical rule exists
  /**
   * Correction 5: the lookup that would establish coverage did not succeed.
   *
   * This is NOT a softer `gap`. `gap` is a finding about the enterprise — "we
   * looked, and nothing here detects this" — and it is the positive claim that
   * justifies writing a new rule. When the knowledge plane is unavailable we
   * have looked at nothing, and the honest answer is that we cannot say (§9:
   * absence of knowledge is not evidence of absence).
   *
   * The distinction has teeth: `gap` produces a recommendation to build the
   * rule, `unknown` produces a recommendation to establish coverage first. A
   * hunt that reports `gap` during an outage ships a duplicate rule.
   */
  | "unknown"

export interface ExistingDetectionCheck {
  relationship: ExistingDetectionRelationship
  /** Existing detections considered, by id. */
  considered: readonly string[]
  /** The one that most closely overlaps, when any. */
  closest?: {
    id: string
    name: string
    /** Which telemetry concepts overlap. */
    overlappingConcepts: readonly string[]
    /** Why the new candidate is or is not distinct. */
    distinctness: string
  }
  /** §24: what the analysis recommends given the relationship. */
  recommendation: string
}

/**
 * §22: the detection candidate.
 *
 * Every field below is required for a reason, and the reasons are all the same
 * shape: a rule that cannot answer the question is a rule that will be
 * maintained badly.
 */
export interface DetectionCandidate {
  id: string
  hypothesisId: string
  name: string
  description: string
  /** The behaviour this detection covers, in the behaviour's own vocabulary. */
  behaviorCovered: readonly string[]
  /** The RULE, not the hunt query (§23). */
  spl: string
  huntVersusDetection: HuntVersusDetection
  /** Telemetry the rule needs present, so a coverage gap is explicit. */
  requiredTelemetry: readonly string[]
  /** §22: benign things that will fire this rule. Required, non-empty. */
  knownFalsePositives: readonly string[]
  /** §22: what was assumed — usually about field availability or naming. */
  assumptions: readonly string[]
  /** §22: "validationPlan" — how this becomes `validated`, before it ships. */
  validationPlan: {
    steps: readonly string[]
    /** What must be measured. A rule with no FP measurement is not validated. */
    successCriteria: readonly string[]
    /** Lookback the validation should run over. */
    proposedLookbackSeconds: number
  }
  /** §22: evidence this was built from. Not optional — the justification. */
  evidenceReferences: readonly string[]
  /** §24: overlap with existing detections. */
  existingDetection: ExistingDetectionCheck
  /**
   * TH6C §14: the environment snapshot this candidate was built against.
   *
   * The durable link §14 requires. A candidate generated on Monday must remain
   * traceable to Monday's environment state even after later verification
   * changes what the system believes — so the candidate does not point at "the
   * current reconciliation" but at the specific immutable snapshot that
   * produced it. Without this, "traceable to Monday's state" is a claim nobody
   * can check after Tuesday's retrieval.
   */
  snapshotId: string
  status: DetectionStatus
  /** The hunt's own SPL, retained for traceability. Never executed as the rule. */
  provenance: import("./provenance.ts").Provenance
  timestamp: string
}

/**
 * §23 as an assertion rather than a comment.
 *
 * Used by tests and by the builder, so the "do not copy the hunt query" rule is
 * checked rather than believed. Whitespace is normalized because a purely
 * cosmetic difference is still a copy.
 */
export function isCopiedHuntQuery(
  candidate: DetectionCandidate,
): boolean {
  const normalize = (spl: string): string =>
    spl.replace(/\s+/g, " ").trim().toLowerCase()
  return (
    normalize(candidate.spl) ===
    normalize(candidate.huntVersusDetection.huntSpl)
  )
}
