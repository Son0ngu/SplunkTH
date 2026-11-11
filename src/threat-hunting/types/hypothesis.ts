/**
 * Hunting hypothesis — brief §6.
 *
 * A hypothesis is the unit of work for a hunt, and its lifecycle is the thing
 * that makes a hunt a hunt rather than a search that someone ran. `status` is
 * the whole point: a hunt that cannot end in `refuted` is not testing anything.
 */

import type { EvidenceSource, Provenance } from "./provenance.ts"
import type { ThreatBehavior } from "./threat.ts"

/**
 * §6. The four terminal-ish states.
 *
 * `inconclusive` is NOT a synonym for `needs-more-evidence`: the first means
 * "we looked and the data cannot answer this" (a coverage gap, an honest dead
 * end); the second means "we looked and we know what to look at next". Merging
 * them would make a hunt loop forever on a question the enterprise cannot
 * answer, which is the most common real failure of threat hunting.
 */
export type HypothesisStatus =
  | "open"
  | "supported"
  | "refuted"
  | "inconclusive"

export interface HuntingHypothesis {
  id: string
  /** Derived from `ThreatBehavior.id`. */
  behaviorId: string
  /**
   * A FALSIFIABLE statement, stated so that evidence could refute it. "Compare
   * process command lines on `host-001` against known administrative patterns"
   * is a method; "a suspicious PowerShell download occurred on at least one host
   * in the last 30 days" is a hypothesis.
   */
  statement: string
  behavior: ThreatBehavior
  /**
   * Telemetry concepts this hypothesis needs — carried from the behaviour so the
   * hypothesis can be judged against the environment BEFORE any query is
   * planned (§11: "do not generate SPL until enough telemetry mapping exists").
   */
  requiredTelemetry: readonly string[]
  /** What we expect to see if it is true. Written before looking, on purpose. */
  expectedObservables: readonly string[]
  /**
   * §6: "alternativeExplanations".
   *
   * Benign explanations that would produce the same observations. Required and
   * required non-empty: an empty list means the analyst has not considered that
   * administrative scripts, software deployment tooling and backup agents all
   * spawn processes with suspicious-looking command lines. Every one of those is
   * a false-positive source the detection will later have to name explicitly.
   */
  alternativeExplanations: readonly string[]
  status: HypothesisStatus
  provenance: Provenance
}

/** A status transition, recorded so the lifecycle is auditable. */
export interface HypothesisTransition {
  hypothesisId: string
  from: HypothesisStatus
  to: HypothesisStatus
  /** What caused it — normally an assessment id. */
  cause: string
  reason: string
  /** Where the judgement ultimately came from. */
  source: EvidenceSource
  at: string
}

/**
 * A hypothesis may only move forward from `open`.
 *
 * Enforced here rather than trusted, because the failure mode is a hunt that
 * quietly re-opens a refuted hypothesis and re-runs the same queries — spending
 * budget to reach a conclusion it already had.
 */
export function canTransition(
  from: HypothesisStatus,
  to: HypothesisStatus,
): boolean {
  if (from !== "open") return false
  return to === "supported" || to === "refuted" || to === "inconclusive"
}

export function transition(
  hypothesis: HuntingHypothesis,
  to: HypothesisStatus,
  cause: string,
  reason: string,
  source: EvidenceSource,
): { hypothesis: HuntingHypothesis; transition: HypothesisTransition } {
  if (!canTransition(hypothesis.status, to)) {
    throw new Error(
      `illegal hypothesis transition ${hypothesis.status} → ${to} (${hypothesis.id})`,
    )
  }
  return {
    hypothesis: { ...hypothesis, status: to },
    transition: {
      hypothesisId: hypothesis.id,
      from: hypothesis.status,
      to,
      cause,
      reason,
      source,
      at: new Date().toISOString(),
    },
  }
}
