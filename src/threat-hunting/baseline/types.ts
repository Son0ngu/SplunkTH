/**
 * PEAK-02: baseline / EDA hunting — the vocabulary.
 *
 * PEAK's SECOND hunt type, and the one that has no hypothesis. A hypothesis hunt
 * starts from a threat and asks "is this behaviour here?". A baseline hunt starts
 * from nothing and asks "what does normal look like, and who departs from it?".
 * The output is LEADS, not answers, and every type below is shaped to keep that
 * distinction visible.
 *
 * WHAT THESE TYPES ARE BUILT TO PREVENT
 *
 * 1. **A ranking that reads volume.** `AUTONOMOUS-HUNTING.md` §3 and PEAK's own
 *    warning ("abnormal is not malicious") say the same thing: the busiest host
 *    in an estate is a domain controller, a build agent or a backup server, and
 *    any ranking that treats volume as a signal files a finding about it every
 *    time. So `EntityProfile.totalEvents` is REPORTED — a reader may want it —
 *    and the ranker is written so that it structurally cannot read it. Two
 *    estates that differ only in their counts must rank identically.
 *
 * 2. **Blindness read as emptiness.** `no-data` and `insufficient-environment`
 *    are separate members for the same reason `HuntFinalStatus` separates
 *    `inconclusive` from `insufficient-environment` (§28): "the search returned
 *    nothing" and "we could not search" are opposite findings, and a status
 *    vocabulary that merged them would make an outage look like a quiet estate.
 *
 * 3. **A tie-break mistaken for a signal.** When two entities rank equally, some
 *    deterministic rule has to break the tie — and `ambiguous` records that it
 *    happened, exactly as `ConceptSelection.ambiguous` does. Lexicographic order
 *    is not better than array order; saying out loud that a fallback was used is.
 */

import type { GuardDecision } from "../types/query.ts"
import type { ReductionWarning } from "../types/evidence.ts"

/**
 * What to profile, stated as enterprise facts.
 *
 * Every field here is an INPUT, not a resolution. The engine validates these
 * against the live environment profile and refuses when they do not hold; it
 * never invents an index, a sourcetype or a field, because all three are facts
 * about the enterprise that only observation establishes — the same rule
 * `SplOptimizer` states for itself.
 *
 * `concept` is carried because the backlog item this run may produce needs it
 * (`HuntBacklogItem.requiredConcepts` is written in the hunt's own concept
 * vocabulary, not in sourcetype names), and because a reader of the profile
 * should be able to tell WHAT was profiled from what was found.
 */
export interface BaselineRequest {
  /** The telemetry concept being profiled, e.g. `process creation`. */
  concept: string
  /** The index to scope to. Required: an unscoped profile is an all-index scan. */
  index: string
  /** The sourcetype whose events are profiled. */
  sourcetype: string
  /** The identity dimension — the thing an outlier is an outlier OF, e.g. `host_name`. */
  entityField: string
  /**
   * The dimension whose SPREAD is profiled, e.g. `process_command_line`.
   *
   * This is the column whose values are compared across entities. A value carried
   * by one entity and no other is the raw material of a finding.
   */
  valueField: string
  /** Bounded window. The guard refuses an unbounded search, and so does this. */
  lookbackSeconds: number
}

/**
 * One entity's repertoire, as observed.
 *
 * `distinctValues` and `exclusiveValues` are computed from SET MEMBERSHIP —
 * which (entity, value) pairs exist — and never from counts. `totalEvents` is
 * carried alongside so a reader can see the volume, and it is deliberately not
 * an input to any ranking decision.
 */
export interface EntityProfile {
  /** The entity value, e.g. `host-014`. */
  entity: string
  /** How many distinct values of `valueField` this entity was seen carrying. */
  distinctValues: number
  /**
   * The values seen on this entity and on NO other entity in the estate.
   *
   * Bounded, and the bound is reported in `BaselineRun.warnings` when it binds —
   * a silently truncated list would make "this host does three unique things"
   * and "this host does three hundred" the same sentence.
   */
  exclusiveValues: readonly string[]
  /** `exclusiveValues.length / distinctValues`, in 0..1. Scale-free on purpose. */
  exclusiveShare: number
  /** REPORTED, never ranked on. See this module's header, point 1. */
  totalEvents: number
}

/**
 * An entity that departs from the estate's shared repertoire.
 *
 * `exclusiveShare` rather than a raw count is what keeps "busiest" from winning:
 * an entity with 3 values and 3 exclusive ones outranks one with 300 values and
 * 3 exclusive ones. That is the whole ranking policy, and it is stated here
 * rather than in the ranker so a reader of a report can check it.
 */
export interface BaselineOutlier extends EntityProfile {
  entityField: string
  valueField: string
  /**
   * Why this ranked where it did, in deterministic prose derived from the
   * numbers above. Never model-written, so two runs over the same estate produce
   * the same sentence.
   */
  reason: string
}

/**
 * How the run ended.
 *
 * Five members, and the ones that look similar are the ones worth keeping apart:
 *
 *   `no-data`                  — the search ran and the estate had nothing to
 *                                say. A genuine negative.
 *   `insufficient-environment` — we could not look. The estate may be loud; we
 *                                are blind, and those are opposite findings.
 *   `refused`                  — the guard denied the query, so nothing ran.
 *                                Distinct from both: the estate was never asked.
 *   `profiled`                 — the search ran and returned rows.
 *   `unverified`               — TW-01: the search returned nothing AND the
 *                                transport could not account for the run. It is
 *                                the one case where "no rows" may not be read as
 *                                "no data", and it needed its own member because
 *                                every other one asserts something we do not
 *                                know: `no-data` asserts the window was searched,
 *                                `refused` asserts nobody asked, and
 *                                `insufficient-environment` asserts the estate
 *                                lacked something. Folding this into any of them
 *                                would be a confident statement built from an
 *                                unreadable response.
 */
export type BaselineStatus =
  | "profiled"
  | "no-data"
  | "refused"
  | "insufficient-environment"
  | "unverified"

/** The result of one baseline run. */
export interface BaselineRun {
  id: string
  request: BaselineRequest
  status: BaselineStatus
  /**
   * The guard's verdict, present whenever the guard was consulted — ALLOW and
   * DENY alike. A run that recorded only its successes would make "we were
   * refused" indistinguishable from "we never asked".
   */
  guardDecision?: GuardDecision
  /** The SPL that was built, present even when the guard refused it. */
  spl?: string
  /**
   * The id minted for this run's `QueryIntent`.
   *
   * Exposed because `QueryIntent.hypothesisId` is a required field that a
   * baseline run has no honest value for — the engine sets it to this id, and a
   * reader of the audit trail should be able to see that the value is a baseline
   * scope rather than a hypothesis. See the engine's header.
   */
  intentId?: string
  /** EVERY entity seen, ranked. The outliers are the head of this list. */
  profiles: readonly EntityProfile[]
  /** The entities that carry at least one exclusive value, best first. */
  outliers: readonly BaselineOutlier[]
  /**
   * Entities whose order was decided by a tie-break rather than by
   * `exclusiveShare` alone. Empty means the ranking was decided by signal.
   */
  ambiguous: readonly string[]
  /** Bounds that actually bound, so "nothing found" is distinguishable from "all cut". */
  warnings: readonly ReductionWarning[]
  /** One sentence a reader can act on, deterministic for a given estate. */
  reason: string
}

/**
 * A field the estate could support a profile on, as offered by
 * `EstateProfiler.candidates()`.
 *
 * Exists so the coverage floor is VISIBLE rather than implicit: a caller
 * choosing a value field can see that `parent_process_name` was offered at 12%
 * and excluded, instead of silently picking it and profiling one eighth of the
 * estate while the result looks complete.
 */
export interface BaselineFieldCandidate {
  name: string
  /** 0..1, as observed live. */
  coverage: number
  /** Whether this field may be used as a grouping dimension. */
  usable: boolean
  /** Why not, when `usable` is false. Always stated. */
  reason: string
}
