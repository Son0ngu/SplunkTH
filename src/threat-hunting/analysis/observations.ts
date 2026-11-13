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
import { POPULATION_SIZE, populationMedianColumn, type QueryIntent } from "../types/query.ts"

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
  const shape = intent.aggregate
  // A describe aggregate ranks nothing; a profile's variety columns are read by `profileObservations`.
  if (shape?.kind === "describe" || shape?.kind === "timeline" || shape?.kind === "rare") return []
  const dimension = shape?.kind === "distinct" ? "breadth" : shape?.kind === "max-length" ? "length" : "volume"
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
      ...(shape?.kind === "distinct" || shape?.kind === "max-length" ? { measuredField: shape.field } : {}),
      ...(within === "" ? {} : { within }),
    })
  }
  return observations
}

/**
 * The filter an aggregate ranked inside, in words a reader can check against
 * its query. Grouped as the query builder groups it: values of one field, and
 * literals of one origin, are alternatives, so an event with any of them
 * matches and "and" would say more than the search asked.
 */
export function populationFilter(intent: QueryIntent): string {
  const alternatives = (parts: readonly (readonly [group: string, text: string])[]): string[] => {
    const groups = new Map<string, string[]>()
    for (const [group, text] of parts) {
      const texts = groups.get(group) ?? []
      if (!texts.includes(text)) texts.push(text)
      groups.set(group, texts)
    }
    return [...groups.values()].map((texts) => (texts.length === 1 ? texts[0]! : `(${texts.join(" or ")})`))
  }
  return [
    ...alternatives((intent.entities ?? []).map((entity) => [entity.field, `${entity.field}="${entity.value}"`])),
    ...alternatives((intent.terms ?? []).map((term) => [term.origin, `"${term.value}"`])),
    ...(intent.exclude ?? []).map((entity) => `not ${entity.field}="${entity.value}"`),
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

type Row = Readonly<Record<string, string | number>>

function medianOf(values: readonly number[]): number {
  const sorted = [...values].sort((left, right) => left - right)
  const middle = sorted.length >> 1
  return sorted.length % 2 === 1 ? sorted[middle]! : (sorted[middle - 1]! + sorted[middle]!) / 2
}

/**
 * The variety columns of a profile aggregate, ranked like any other measure:
 * a group whose number of different values of a field is far above the median
 * group's is a breadth observation on that field.
 */
export function profileObservations(rows: readonly Row[], intent: QueryIntent, queryId: string): MeasuredObservation[] {
  const shape = intent.aggregate
  const field = intent.groupBy[0]
  if (shape?.kind !== "profile" || field === undefined || intent.groupBy.length !== 1) return []
  if ((intent.entities ?? []).some((entity) => entity.field === field) || rows.length < MIN_POPULATION) return []
  const within = populationFilter(intent)
  const observations: MeasuredObservation[] = []
  // More groups than came back: the rows are the busiest few, and their median variety is not
  // the population's. The search wrote the population's own median for each column; it is used
  // when every row carries it, as the count's is.
  const size = Number(rows[0]?.[POPULATION_SIZE])
  const clipped = Number.isFinite(size) && size > rows.length && rows.every((row) => Number(row[POPULATION_SIZE]) === size)
  shape.fields.forEach((measured, index) => {
    const column = `dc_${index + 1}`
    const written = Number(rows[0]?.[populationMedianColumn(column)])
    const whole = clipped && Number.isFinite(written) && rows.every((row) => Number(row[populationMedianColumn(column)]) === written)
    const median = whole ? written : medianOf(rows.map((row) => Number(row[column]) || 0))
    if (median <= 0) return
    for (const row of rows) {
      const measure = Number(row[column]) || 0
      const ratio = Math.round((measure / median) * 100) / 100
      if (ratio < OUTLIER_RATIO) continue
      observations.push({
        dimension: "breadth",
        field,
        value: String(row[field] ?? ""),
        measure,
        ratioToMedian: ratio,
        population: whole ? size : rows.length,
        queryId,
        measuredField: measured,
        ...(within === "" ? {} : { within }),
      })
    }
  })
  return observations
}

/** One group's own numbers from a profile aggregate, beside its event count. */
export function profileMeasures(row: Row, intent: QueryIntent): Record<string, number | string> {
  const shape = intent.aggregate
  if (shape?.kind !== "profile") return {}
  const measures: Record<string, number | string> = {}
  shape.fields.forEach((measured, index) => {
    measures[`distinct ${measured}`] = Number(row[`dc_${index + 1}`]) || 0
  })
  const first = Number(row["first_seen"])
  const last = Number(row["last_seen"])
  if (Number.isFinite(first) && Number.isFinite(last) && first > 0) {
    measures["firstSeen"] = new Date(first * 1000).toISOString()
    measures["lastSeen"] = new Date(last * 1000).toISOString()
    measures["activeSeconds"] = Math.round(last - first)
  }
  return measures
}

/** One field of a describe aggregate: how many values it takes and which lead. */
export interface DescribedField {
  readonly field: string
  readonly events: number
  readonly distinct: number
  readonly top: readonly { readonly value: string; readonly count: number }[]
}

/** Read a describe aggregate's rows (`field`, `count`, `distinct_count`, `values`). */
export function describedFields(rows: readonly Row[]): DescribedField[] {
  return rows
    .map((row) => {
      let top: { value: string; count: number }[] = []
      try {
        const parsed: unknown = JSON.parse(String(row["values"] ?? "[]"))
        if (Array.isArray(parsed)) {
          top = parsed
            .filter((entry): entry is { value: unknown; count: unknown } => entry !== null && typeof entry === "object")
            .map((entry) => ({ value: String(entry.value ?? ""), count: Number(entry.count) || 0 }))
        }
      } catch {
        // A values column that is not the documented JSON carries no leading values.
      }
      return { field: String(row["field"] ?? ""), events: Number(row["count"]) || 0, distinct: Number(row["distinct_count"]) || 0, top }
    })
    .filter((entry) => entry.field !== "" && entry.events > 0)
}
