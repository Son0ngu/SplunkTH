/**
 * PEAK-02: the outlier ranker.
 *
 * This is the whole of PEAK's "rank what is unusual", and it is a PURE function
 * over set membership with no I/O, no provider and no model. That is what makes
 * the milestone's central claim testable in isolation: two estates that differ
 * only in their event volumes must rank identically, and a test can assert it
 * without a Splunk anywhere near it.
 *
 * WHY THE COUNTS ARRIVE IN A SEPARATE ARGUMENT
 *
 * `pairs` carries only (entity, value) membership. The per-entity event totals
 * arrive in a SECOND argument, and they are used for exactly one thing: filling
 * `EntityProfile.totalEvents` so a reader can see them. They are not one row type
 * with a `count` field, and that is structural rather than stylistic — a row type
 * carrying a count is a standing invitation to sort by it, and the failure that
 * would cause is silent, plausible, and precisely what
 * `AUTONOMOUS-HUNTING.md` §3 warns about: the busiest host in an estate is a
 * domain controller, a build agent or a backup server, and a ranker that reads
 * volume files a finding about it every time, on every threat.
 *
 * Split into two arguments, a future author who wants to rank on volume has to
 * reach for a parameter documented as report-only. That is not a guarantee — no
 * signature is — but it moves the mistake from invisible to conspicuous, which is
 * the same trade `GuardedSearch` makes for `DENY`.
 *
 * WHAT AN OUTLIER IS, AND WHAT IT IS NOT
 *
 * An outlier here is an ENTITY whose repertoire of values is largely unseen
 * elsewhere. The score is `exclusiveShare` — the fraction of an entity's distinct
 * values that no other entity carries — so it is scale-free: an entity with 3
 * values and 3 exclusive ones outranks one with 300 values and 3 exclusive ones,
 * and "busiest" cannot win. `distinctValues` breaks ties, and the entity name
 * breaks those, because a total order is required for two runs to agree.
 *
 * An outlier is a LEAD. PEAK's own warning is that abnormal is not malicious, and
 * nothing here contradicts it: the ranker has no notion of suspicion, cannot
 * acquire one from this input, and on a real estate will happily put a benign
 * software-deployment host at the top. That is the correct output of an EDA
 * ranker, and the milestone documents it rather than tuning it away.
 */

import type { ReductionWarning } from "../types/evidence.ts"
import type { BaselineOutlier, EntityProfile } from "./types.ts"

/** One observed (entity, value) pair. Membership only — no counts, by design. */
export interface CrossTabPair {
  entity: string
  value: string
}

export interface RankerOptions {
  /** Cap on the reported outlier list. Defaults to `DEFAULT_MAX_OUTLIERS`. */
  maxOutliers?: number
  /** Cap on `exclusiveValues` kept per entity. Defaults to `DEFAULT_MAX_EXCLUSIVE_VALUES`. */
  maxExclusiveValues?: number
  /** Distinct-value count above which exclusivity is weak evidence. */
  highCardinalityThreshold?: number
}

export interface RankingResult {
  /** Every entity seen, ranked best first. Complete — never capped. */
  profiles: readonly EntityProfile[]
  /** The head of `profiles`: entities carrying at least one exclusive value. */
  outliers: readonly BaselineOutlier[]
  /**
   * Entities whose order the NAME tie-break decided — i.e. more than one outlier
   * shared the winning `(exclusiveShare, distinctValues)` pair. Empty means the
   * order came from signal. Mirrors `ConceptSelection.ambiguous`, for the same
   * reason: a fallback that is not recorded reads as a decision that was made.
   */
  ambiguous: readonly string[]
  /** Bounds that actually bound. See `no silent caps`. */
  warnings: readonly ReductionWarning[]
}

export const DEFAULT_MAX_OUTLIERS = 25
export const DEFAULT_MAX_EXCLUSIVE_VALUES = 10

/**
 * Above this many distinct values, "seen on no other entity" stops discriminating:
 * a column whose values are effectively unique per event makes EVERY entity look
 * wholly exclusive, and the ranking then reports the estate's cardinality rather
 * than its behaviour. The reducer uses the same figure for the same judgement.
 */
export const DEFAULT_HIGH_CARDINALITY = 100

/**
 * Rank the entities of an estate by how much of their repertoire is unseen
 * elsewhere.
 *
 * Total: it never throws and never returns `undefined`. A ranker that could fail
 * would turn a profiling question into an error path, and the caller would then
 * have to invent a fallback — which is how an arbitrary rule gets reintroduced
 * without anyone recording that it was arbitrary.
 *
 * An estate with fewer than two entities produces NO outliers. Every value is
 * vacuously exclusive when there is only one entity, so reporting them would be
 * a finding manufactured from the absence of a population rather than from the
 * behaviour of one. The empty list is the honest answer, and `BaselineRun.reason`
 * says why.
 */
export function rankOutliers(
  pairs: readonly CrossTabPair[],
  totals: ReadonlyMap<string, number> = new Map(),
  options: RankerOptions = {},
): RankingResult {
  const maxOutliers = options.maxOutliers ?? DEFAULT_MAX_OUTLIERS
  const maxExclusiveValues = options.maxExclusiveValues ?? DEFAULT_MAX_EXCLUSIVE_VALUES
  const highCardinality = options.highCardinalityThreshold ?? DEFAULT_HIGH_CARDINALITY

  // ── membership, in both directions ────────────────────────────────────────
  const valuesByEntity = new Map<string, Set<string>>()
  const entitiesByValue = new Map<string, Set<string>>()
  for (const pair of pairs) {
    const values = valuesByEntity.get(pair.entity) ?? new Set<string>()
    values.add(pair.value)
    valuesByEntity.set(pair.entity, values)

    const entities = entitiesByValue.get(pair.value) ?? new Set<string>()
    entities.add(pair.entity)
    entitiesByValue.set(pair.value, entities)
  }

  const entityCount = valuesByEntity.size

  // ── one profile per entity ────────────────────────────────────────────────
  const profiles: EntityProfile[] = [...valuesByEntity].map(([entity, values]) => {
    const distinctValues = values.size
    // A value is exclusive when exactly one entity carries it. With a single
    // entity in the estate that is true of everything and means nothing, so the
    // exclusivity test is gated on there being a population to depart from.
    const exclusive =
      entityCount < 2
        ? []
        : [...values].filter((value) => entitiesByValue.get(value)?.size === 1).sort(compare)
    return {
      entity,
      distinctValues,
      exclusiveValues: exclusive.slice(0, maxExclusiveValues),
      exclusiveShare:
        entityCount < 2 || distinctValues === 0
          ? 0
          : round3(exclusive.length / distinctValues),
      totalEvents: totals.get(entity) ?? 0,
    }
  })

  // A total order, so two runs over one estate agree exactly. `exclusiveShare`
  // first (the signal), then `distinctValues` (diversity, as a tie-break), then
  // the name — which is arbitrary, and is recorded as such below.
  const ranked = [...profiles].sort(
    (left, right) =>
      right.exclusiveShare - left.exclusiveShare ||
      right.distinctValues - left.distinctValues ||
      compare(left.entity, right.entity),
  )

  const warnings: ReductionWarning[] = []

  // ── the outlier list, capped and said so ──────────────────────────────────
  const withExclusive = ranked.filter((profile) => profile.exclusiveValues.length > 0)
  const kept = withExclusive.slice(0, maxOutliers)
  if (kept.length < withExclusive.length) {
    warnings.push({
      code: "distribution-truncated",
      message:
        `${withExclusive.length} entities carry at least one value seen on no other entity; ` +
        `the ${kept.length} highest-ranked were kept`,
    })
  }

  // ── the tie-break, recorded rather than assumed ───────────────────────────
  const ambiguous = topRankIsTied(kept)

  // ── the caveat that matters most on real data ─────────────────────────────
  const distinctValuesInEstate = entitiesByValue.size
  if (distinctValuesInEstate > highCardinality) {
    warnings.push({
      code: "high-cardinality",
      message:
        `${distinctValuesInEstate} distinct values were observed, so "seen on no other entity" ` +
        "is weak evidence at this cardinality: a value that is nearly unique per event makes every entity look exclusive",
    })
  }

  const outliers: BaselineOutlier[] = kept.map((profile) => ({
    ...profile,
    entityField: "",
    valueField: "",
    reason: outlierReason(profile, entityCount),
  }))

  return { profiles: ranked, outliers, ambiguous, warnings }
}

/**
 * Fill in the field names an outlier was computed against.
 *
 * Separate from `rankOutliers` because the ranker does not know them: they are
 * properties of the REQUEST, and threading them through a pure function that
 * never reads them would be ceremony. The profiler, which holds the request,
 * stamps them.
 */
export function stampFields(
  outliers: readonly BaselineOutlier[],
  entityField: string,
  valueField: string,
): readonly BaselineOutlier[] {
  return outliers.map((outlier) => ({ ...outlier, entityField, valueField }))
}

// ── helpers ─────────────────────────────────────────────────────────────────

/**
 * The entities the NAME tie-break decided between.
 *
 * Only the top rank is examined, exactly as `selectConcept` examines only the
 * winning rank: the question is "was the WINNER chosen by signal?", and a tie
 * further down the list does not change the answer. A caller that needs every
 * tie can compare `exclusiveShare` across `profiles` itself.
 */
function topRankIsTied(kept: readonly EntityProfile[]): readonly string[] {
  const first = kept[0]
  if (first === undefined) return []
  const tied = kept.filter(
    (profile) =>
      profile.exclusiveShare === first.exclusiveShare &&
      profile.distinctValues === first.distinctValues,
  )
  return tied.length > 1 ? tied.map((profile) => profile.entity) : []
}

function outlierReason(profile: EntityProfile, entityCount: number): string {
  const share = Math.round(profile.exclusiveShare * 100)
  const values = profile.exclusiveValues.length
  return (
    `${profile.entity} carries ${values} of ${profile.distinctValues} values seen on no other entity ` +
    `(${share}% of its repertoire, against ${entityCount} entities in the estate). ` +
    "This is a lead, not a verdict: a value unique to one entity is unusual, and unusual is not malicious."
  )
}

/** Codepoint order, so the order is the same on every machine and locale. */
function compare(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0
}

function round3(value: number): number {
  return Math.round(value * 1000) / 1000
}
