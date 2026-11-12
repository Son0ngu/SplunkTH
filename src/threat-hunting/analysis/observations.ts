/**
 * Measured observations: the facts an aggregate establishes about one entity.
 *
 * An aggregate over a whole population says how each entity compares with its
 * peers. When one entity stands far above the median, that is recorded as an
 * observation on a dimension: `volume` for a count of events, `breadth` for a
 * count of different values. The analyzer may support a hypothesis that claims
 * those dimensions from the observations and the raw events together, with no
 * list of known-bad names, so the rule holds on telemetry nobody has seen.
 */

import { BlockList, isIP } from "node:net"

import type { MeasuredObservation, ReducedEvidence } from "../types/evidence.ts"
import type { QueryIntent } from "../types/query.ts"

/** An entity is an outlier when its measure is at least this many times the median. */
export const OUTLIER_RATIO = 10
/** A ranking of fewer entities than this has no shape to stand out from. */
export const MIN_POPULATION = 5

export function observationsFrom(reduced: ReducedEvidence, intent: QueryIntent): MeasuredObservation[] {
  if (intent.stage !== "AGGREGATION" || intent.groupBy.length !== 1) return []
  const field = intent.groupBy[0]
  // Narrowed to values of the ranked field itself, the result is those
  // entities alone and says nothing about their peers. Narrowed on OTHER
  // fields, it ranks the same population inside that filter, and says so.
  if ((intent.entities ?? []).some((entity) => entity.field === field)) return []
  const within = populationFilter(intent)
  const dimension = intent.aggregate?.kind === "distinct" ? "breadth" : "volume"
  const observations: MeasuredObservation[] = []
  for (const entity of reduced.entities) {
    const standing = entity.standing
    if (entity.field !== field || standing === undefined) continue
    if (standing.distinctValues < MIN_POPULATION) continue
    if (standing.ratioToMedian === undefined || standing.ratioToMedian < OUTLIER_RATIO) continue
    observations.push({
      dimension,
      field: entity.field,
      value: entity.value,
      measure: entity.count,
      ratioToMedian: standing.ratioToMedian,
      population: standing.distinctValues,
      queryId: reduced.queryId,
      ...(intent.aggregate?.kind === "distinct" ? { measuredField: intent.aggregate.field } : {}),
      ...(within === "" ? {} : { within }),
    })
  }
  return observations
}

/** The filter an aggregate ranked inside, in words a reader can check against its query. */
export function populationFilter(intent: QueryIntent): string {
  return [
    ...(intent.entities ?? []).map((entity) => `${entity.field}="${entity.value}"`),
    ...(intent.terms ?? []).map((term) => `"${term.value}"`),
  ].join(" and ")
}

/** One bucket of a sourcetype's time profile. */
export interface ActivityBucket {
  readonly startMs: number
  readonly count: number
  /** The `windowEndOffsetSeconds` of the search window that holds this bucket. */
  readonly offsetSeconds: number
}

export interface ActivityPeak extends ActivityBucket {
  readonly ratioToMedian: number
}

/**
 * The buckets that stand above the median bucket as far as an outlier entity
 * stands above its peers, heaviest first. Time is ranked by the same rule as
 * any other field, so "when" needs no knowledge of the estate either.
 */
export function activityPeaks(buckets: readonly ActivityBucket[]): ActivityPeak[] {
  if (buckets.length < MIN_POPULATION) return []
  const counts = buckets.map((bucket) => bucket.count).sort((left, right) => left - right)
  const middle = counts.length >> 1
  const median = counts.length % 2 === 1 ? counts[middle]! : (counts[middle - 1]! + counts[middle]!) / 2
  if (median <= 0) return []
  return buckets
    .map((bucket) => ({ ...bucket, ratioToMedian: Math.round((bucket.count / median) * 100) / 100 }))
    .filter((bucket) => bucket.ratioToMedian >= OUTLIER_RATIO)
    .sort((left, right) => right.count - left.count)
}

const PRIVATE_ADDRESSES = new BlockList()
for (const [network, prefix] of [
  ["10.0.0.0", 8],
  ["172.16.0.0", 12],
  ["192.168.0.0", 16],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["100.64.0.0", 10],
] as const) {
  PRIVATE_ADDRESSES.addSubnet(network, prefix, "ipv4")
}
PRIVATE_ADDRESSES.addAddress("::1", "ipv6")
PRIVATE_ADDRESSES.addSubnet("fc00::", 7, "ipv6")
PRIVATE_ADDRESSES.addSubnet("fe80::", 10, "ipv6")

/**
 * Where an address sits: inside private or local address space, outside it, or
 * unknown when the value is not an address. Address space is a fact of the
 * protocol, the same on every estate.
 */
export function addressScope(value: string): "internal" | "external" | undefined {
  const family = isIP(value)
  if (family === 0) return undefined
  return PRIVATE_ADDRESSES.check(value, family === 4 ? "ipv4" : "ipv6") ? "internal" : "external"
}
