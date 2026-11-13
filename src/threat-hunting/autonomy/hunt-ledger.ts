/**
 * The investigation ledger of a hunt: every entity a ranking measured and
 * every entity the hunt aimed a search at, with what was measured and what was
 * done. The summary shows the dozen that stood out most; the ledger keeps the
 * rest, so an analyst can see who ranked behind them and order their
 * investigation.
 *
 * Built once, at the end of a hunt, from what the hunt holds in memory: the
 * trace keeps a dozen entities per search, so a ledger cannot be rebuilt
 * afterwards. Pure: no I/O.
 */

import { populationFilter } from "../analysis/observations.ts"
import type { MeasuredObservation, ObservedEntity } from "../types/evidence.ts"
import type { QueryRecord } from "../types/query.ts"
import { searchIds } from "./hunt-summary.ts"

/** What the hunt itself did to an entity, beyond ranking it among its peers. */
export const LEDGER_STEPS = ["narrowed", "described", "raw-read", "followed"] as const
export type LedgerStep = (typeof LEDGER_STEPS)[number]

/** The most entities one ledger keeps, strongest first; past it they are counted. */
export const MAX_LEDGER_ENTRIES = 5_000

export interface LedgerEntry {
  readonly entityId: string
  readonly field: string
  readonly value: string
  /** The strongest measurement a ranking gave it; 0 for an entity no ranking held. */
  readonly count: number
  readonly ratioToMedian?: number
  readonly shareOfTotal?: number
  /** How many entities it was ranked among. */
  readonly population?: number
  /**
   * The filter that ranking ran inside (`src_ip="…"`), when it had one: the
   * numbers then describe that filter's population, not the entity among all
   * its peers. Absent: measured among every entity of its field.
   */
  readonly within?: string
  /** The search that gave that measurement, and where and when it looked. */
  readonly searchId?: string
  readonly source?: string
  readonly window?: { readonly earliest: string; readonly latest: string }
  /** The dimensions on which it stood ten times above the median of its peers. */
  readonly outlierOn: readonly string[]
  /** The searches the hunt aimed at it. Empty: measured among its peers, and no more. */
  readonly steps: readonly { readonly searchId: string; readonly step: LedgerStep }[]
  /** The label an analyst's approval put on it in this hunt. */
  readonly label?: string
}

export interface HuntLedger {
  readonly version: 1
  /** Entities measured among all their peers first, then those measured inside a filter; in each, strongest ratio first, then the largest count. */
  readonly entries: readonly LedgerEntry[]
  /** Entities left out past `MAX_LEDGER_ENTRIES`. */
  readonly omitted: number
  /** The sources the hunt searched: where a later investigation may look for a value. */
  readonly sources: readonly { readonly index: string; readonly sourcetype?: string }[]
  /** Values a whitelist rule names and a search of this hunt found outside the rule's condition: not whitelisted here, with why. */
  readonly unlabelled?: readonly { readonly value: string; readonly reason: string }[]
  /** The fields of its entries the estate's profile showed holding addresses: where an address rule written later may label. */
  readonly addressFields?: readonly string[]
}

type Ranked = { readonly queryId: string; readonly entities: readonly ObservedEntity[]; readonly ranked?: readonly ObservedEntity[] }

export function buildHuntLedger(input: {
  readonly records: readonly QueryRecord[]
  /** Per search: the entities it surfaced and, for a ranking, every row it returned. */
  readonly surfaced: readonly Ranked[]
  readonly observations: readonly MeasuredObservation[]
  /** The label each entity carried in the hunt, by entity id. */
  readonly labels: ReadonlyMap<string, string>
  readonly unlabelled?: readonly { readonly value: string; readonly reason: string }[]
  /** Whether the estate's profile shows a field holding addresses. */
  readonly holdsAddresses?: (field: string) => boolean
}): HuntLedger {
  const ids = searchIds(input.records)
  const ran = (record: QueryRecord): boolean => record.executionStatus === "ok" || record.executionStatus === "rewritten"
  const entries = new Map<string, { entry: LedgerEntry; steps: { searchId: string; step: LedgerStep }[] }>()
  const touch = (field: string, value: string) => {
    const entityId = `${field}:${value}`
    let known = entries.get(entityId)
    if (known === undefined) {
      known = { entry: { entityId, field, value, count: 0, outlierOn: [], steps: [] }, steps: [] }
      entries.set(entityId, known)
    }
    return known
  }

  // What each ranking measured. A ranking of one field over everything measures
  // the entity among all its peers and wins over one made inside a filter,
  // whose numbers describe that filter; between two of a kind the stronger wins.
  const filtered = new Map<string, boolean>()
  for (const surfaced of input.surfaced) {
    const record = input.records.find((candidate) => candidate.id === surfaced.queryId)
    const searchId = ids.get(surfaced.queryId)
    const within = record === undefined ? "" : populationFilter(record.intent)
    const inside = within !== "" || (record?.intent.groupBy.length ?? 1) !== 1
    for (const entity of surfaced.ranked ?? surfaced.entities) {
      const known = touch(entity.field, entity.value)
      const ratio = entity.standing?.ratioToMedian
      const measured = known.entry.searchId !== undefined
      const before = filtered.get(known.entry.entityId) ?? true
      if (measured && (inside && !before ? true : inside === before && (known.entry.ratioToMedian ?? 0) >= (ratio ?? 0))) continue
      filtered.set(known.entry.entityId, inside)
      const { within: _dropped, ratioToMedian: _ratio, shareOfTotal: _share, population: _population, ...kept } = known.entry
      known.entry = {
        ...kept,
        count: entity.count,
        ...(ratio === undefined ? {} : { ratioToMedian: ratio }),
        ...(entity.standing === undefined ? {} : { shareOfTotal: entity.standing.shareOfTotal, population: entity.standing.distinctValues }),
        ...(within === "" ? {} : { within }),
        ...(searchId === undefined ? {} : { searchId }),
        ...(record === undefined
          ? {}
          : {
              source: `${record.intent.indexes[0] ?? ""}/${record.intent.sourcetypes?.[0] ?? ""}`,
              window: { earliest: record.window.earliest, latest: record.window.latest },
            }),
      }
    }
  }

  // What the hunt aimed at an entity: a search narrowed to it or one that followed its value.
  // Only one that returned something: a search that read nothing investigated nothing.
  for (const record of input.records) {
    const searchId = ids.get(record.id)
    if (searchId === undefined || !ran(record)) continue
    if ((record.resultSummary?.totalEvents ?? 0) <= 0 && (record.resultSummary?.returnedRows ?? 0) <= 0) continue
    const step: LedgerStep = record.stage !== "AGGREGATION" ? "raw-read" : record.intent.aggregate?.kind === "describe" ? "described" : "narrowed"
    for (const own of record.intent.entities ?? []) touch(own.field, own.value).steps.push({ searchId, step })
    for (const term of record.intent.terms ?? []) touch(term.origin, term.value).steps.push({ searchId, step: record.stage !== "AGGREGATION" ? "raw-read" : "followed" })
  }

  const outliers = new Map<string, Set<string>>()
  for (const observation of input.observations) {
    if (observation.dimension === "linkage") continue
    const entityId = `${observation.field}:${observation.value}`
    outliers.set(entityId, (outliers.get(entityId) ?? new Set<string>()).add(observation.dimension))
  }

  const all = [...entries.values()]
    .map(({ entry, steps }) => {
      const label = input.labels.get(entry.entityId)
      return {
        ...entry,
        outlierOn: [...(outliers.get(entry.entityId) ?? [])].sort(),
        steps,
        ...(label === undefined ? {} : { label }),
      }
    })
    .sort(
      (left, right) =>
        Number(left.within !== undefined) - Number(right.within !== undefined) ||
        (right.ratioToMedian ?? 0) - (left.ratioToMedian ?? 0) ||
        right.count - left.count ||
        left.entityId.localeCompare(right.entityId),
    )
  const addressFields = input.holdsAddresses === undefined ? [] : [...new Set(all.map((entry) => entry.field))].filter(input.holdsAddresses).sort()
  const sources = new Map<string, { index: string; sourcetype?: string }>()
  for (const record of input.records.filter(ran)) {
    const index = record.intent.indexes[0]
    if (index === undefined) continue
    const sourcetype = record.intent.sourcetypes?.[0]
    sources.set(`${index}/${sourcetype ?? ""}`, { index, ...(sourcetype === undefined ? {} : { sourcetype }) })
  }
  return {
    version: 1,
    entries: all.slice(0, MAX_LEDGER_ENTRIES),
    omitted: Math.max(0, all.length - MAX_LEDGER_ENTRIES),
    sources: [...sources.values()],
    ...(input.unlabelled === undefined || input.unlabelled.length === 0 ? {} : { unlabelled: input.unlabelled }),
    ...(addressFields.length === 0 ? {} : { addressFields }),
  }
}
