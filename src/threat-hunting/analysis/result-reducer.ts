/**
 * `ResultReducer` — brief §19.
 *
 * §19 is stated as a prohibition because the failure it prevents is a scaling
 * one that is invisible at small scale:
 *
 *   "DO NOT SEND LARGE RAW RESULT SETS DIRECTLY TO THE MODEL."
 *
 * On the synthetic environment every result is small, so nothing here would
 * appear to matter. That is exactly why it is written now rather than when it
 * bites: an AGGREGATION over a real endpoint index returns tens of thousands of
 * rows, and the two bad outcomes are both silent — either the payload is
 * truncated by size (which cuts the TAIL of a distribution, i.e. precisely the
 * rare values a hunt is looking for) or it is passed whole and the consumer's
 * context is spent on rows that say the same thing as their neighbours.
 *
 * So reduction is deterministic, bounded, and shape-aware:
 *
 *   topValues        — the head of each distribution, which is where the mass is
 *   distributions    — per-field spread, with an explicit `truncated` flag
 *   entities         — the identity dimensions, so "where" and "who" survive
 *   representativeSamples — a BOUNDED, SPREAD selection rather than the first N
 *   warnings         — so a caller can tell "nothing found" from "all cut"
 *
 * The last point is the one most easily got wrong. A reducer that silently drops
 * rows makes an empty result and a truncated result indistinguishable, and those
 * two mean opposite things in a hunt.
 */

import type {
  Distribution,
  EvidenceSample,
  ObservedEntity,
  ReducedEvidence,
  ReductionWarning,
  ValueCount,
} from "../types/evidence.ts"
import type {
  AggregateSearchResult,
  EvidenceSearchResult,
  SearchOutcome,
} from "../splunk/splunk-provider.ts"
import { accountsForEmptyResult } from "../splunk/splunk-provider.ts"
import { isPopulationColumn, isRankingColumn, POPULATION_MEDIAN, POPULATION_SIZE, POPULATION_TOTAL, type QueryBudget } from "../types/query.ts"
import { OUTLIER_RATIO } from "./observations.ts"

/** Fields that identify WHERE and WHO, in priority order. */
const ENTITY_FIELDS = ["host_name", "user_name", "src_ip", "dest_host", "process_name"] as const

/** Fields never worth showing as a distribution — high cardinality, no signal. */
const NOISY_FIELDS = new Set(["process_command_line", "file_path", "url", "_raw", "count", "counts"])

/**
 * Why an empty result establishes nothing, per outcome.
 *
 * The counterpart to `accountsForEmptyResult` (which lives beside
 * `SearchOutcome`, because other call sites in three layers need it): the
 * boolean is for a branch and this is for the sentence a reader sees. Recorded
 * rather than generic — "the search was inconclusive" tells an operator nothing
 * about whether to widen collection, re-read a malformed response, or raise a
 * result cap.
 *
 * Every entry here is reached only with ZERO rows in hand, because
 * `accountsForEmptyResult` accepts `complete` when a summary row arrived. So
 * `complete`'s reason below is exactly the disagreement TW-07 named, and it is
 * no longer over-broad: a `complete` run that returned a `{count: 0}` summary
 * row never gets here.
 */
const UNESTABLISHED_REASON: Readonly<Record<Exclude<SearchOutcome, "no-data">, string>> = {
  complete:
    "the response reported a non-zero result count yet no row reached the reducer, so the transport and the reduction disagree about what came back",
  partial:
    "the server reported its result set was clipped at a limit, so rows may exist that were never read",
  "search-failed": "the search never completed",
  "insufficient-environment":
    "the estate lacks what this query needs, so the search could not have found anything either way",
  unknown:
    "the response could not be read as a search result, so nothing is known about the searched window",
}

/**
 * The empty-result warning, chosen by the RUN and the SHAPE rather than by the
 * row count alone.
 *
 * `establishing` is the message used when the run genuinely accounts for the
 * emptiness; the caller supplies it because an aggregate and an evidence search
 * describe their emptiness differently. When the run accounts for nothing, the
 * message names the outcome's reason instead of asserting an absence.
 *
 * `rowsInHand` is passed because the outcome cannot answer alone — see
 * `accountsForEmptyResult`. A bare `| stats count` over a quiet window returns
 * one row reporting zero, which `complete` describes truthfully and which is a
 * genuine negative; the same `complete` with no rows at all is a contradiction.
 */
function emptyResultWarning(
  outcome: SearchOutcome,
  rowsInHand: number,
  establishing: string,
  what: string,
): ReductionWarning {
  if (accountsForEmptyResult(outcome, rowsInHand)) {
    return { code: "no-rows", message: establishing }
  }
  // `no-data` cannot reach here — it accounts for an empty result whatever the
  // shape — but TypeScript cannot see that through a boolean, so the guard is
  // what lets the per-outcome table stay exhaustive over its own union.
  const reason = outcome === "no-data" ? "" : UNESTABLISHED_REASON[outcome]
  return {
    code: "negative-unestablished",
    message: `${what} matched nothing readable, but ${reason}. This is NOT a negative result for the searched window and scope: the run did not establish one.`,
  }
}

export interface ResultReducerOptions {
  /** Cap on distributions reported. Defaults to the budget-derived value. */
  maxDistributions?: number
}

export class ResultReducer {
  #maxDistributions?: number

  constructor(options: ResultReducerOptions = {}) {
    this.#maxDistributions = options.maxDistributions
  }

  /**
   * §19: aggregate result -> reduced evidence.
   *
   * `budget` bounds the output. The samples bound is
   * `Math.min(maxEvidenceSamples, maxResultRows)` because either cap can be the
   * binding one and honouring only the larger would exceed the enterprise's
   * stated allowance.
   */
  reduceAggregate(
    result: AggregateSearchResult,
    budget: QueryBudget,
    context: {
      queryId: string
      hypothesisId: string
      lookbackSeconds: number
      /**
       * The PHYSICAL group-by columns, from the intent the controller built.
       * `ENTITY_FIELDS` below is the synthetic vocabulary; a real estate groups
       * by `ComputerName` / `new_process_name`, and without this the aggregate
       * surfaces counts and NO candidate entities — so the evidence step can
       * never become legal.
       */
      entityFields?: readonly string[]
    },
  ): ReducedEvidence {
    const rows = result.rows
    const warnings: ReductionWarning[] = []
    const sampleLimit = Math.min(budget.maxEvidenceSamples, budget.maxResultRows)
    const distributionLimit = this.#maxDistributions ?? Math.max(1, Math.min(6, budget.maxResultRows))

    // The gate fires on EITHER question being empty, because they are two
    // different questions: `totalEvents === 0` is "the estate matched nothing"
    // and `rows.length === 0` is "nothing reached me". A bare `| stats count`
    // over a quiet window answers the first with zero and the second with one
    // summary row — the case that reached this function with NO warning at all
    // until TW-08, because the gate read only the row count.
    if (result.meta.totalEvents === 0 || rows.length === 0) {
      warnings.push(
        emptyResultWarning(
          result.meta.outcome,
          rows.length,
          "the search matched no events over the searched window and scope. This is a genuine negative result, not a reduction artefact.",
          "the search",
        ),
      )
    }

    // ── numeric columns become top values; categorical columns become distributions ──
    const numericFields = columnsOfType(rows, "number")
    // What the ranking search itself says about every group, when it carried it.
    const population = context.entityFields?.length === 1 ? populationOf(rows) : undefined
    const topValues: ValueCount[] = []
    for (const field of numericFields) {
      // A statistic of the population repeats on every row: its sum is no total.
      if (isPopulationColumn(field)) continue
      // A single summary row (`stats count`) is a total, not a distribution —
      // reporting it as a top value would present the score as a finding.
      const total = rows.reduce((sum, row) => sum + toNumber(row[field]), 0)
      topValues.push({ value: field, count: total })
    }

    const distributions: Distribution[] = []
    // A live row is all strings, so the columns a ranking's own commands write are left out by name.
    const categorical = result.columns.filter(
      (column) => !numericFields.includes(column) && !NOISY_FIELDS.has(column) && !isRankingColumn(column),
    )
    for (const field of categorical.slice(0, distributionLimit)) {
      const counts = new Map<string, number>()
      for (const row of rows) {
        const raw = row[field]
        if (raw === undefined) continue
        const key = String(raw)
        counts.set(key, (counts.get(key) ?? 0) + toNumber(row["count"] ?? row["counts"] ?? 1))
      }
      const sorted = [...counts.entries()]
        .map(([value, count]) => ({ value, count }))
        .sort((a, b) => b.count - a.count || a.value.localeCompare(b.value))

      const kept = sorted.slice(0, budget.maxResultRows)
      const total = sorted.reduce((sum, entry) => sum + entry.count, 0)
      const truncated = kept.length < sorted.length
      if (truncated) {
        warnings.push({
          code: "distribution-truncated",
          message: `field ${field} had ${sorted.length} distinct values; the ${kept.length} most frequent were kept`,
        })
      }
      // High cardinality on an identity field is itself a finding worth
      // reporting: a field with hundreds of values is not a useful group-by.
      if (sorted.length > 100) {
        warnings.push({
          code: "high-cardinality",
          message: `field ${field} has ${sorted.length} distinct values, so it is a poor grouping dimension`,
        })
      }
      distributions.push({
        field,
        total,
        topValues: kept,
        truncated,
        ...(population !== undefined && field === context.entityFields?.[0] && population.size >= kept.length ? { population } : {}),
      })
    }

    // ── entities ────────────────────────────────────────────────────────────
    const entities: ObservedEntity[] = []
    const everyRow: ObservedEntity[] = []
    const entityFields = [
      ...new Set([...(context.entityFields ?? []), ...ENTITY_FIELDS]),
    ]
    for (const field of entityFields) {
      const distribution = distributions.find((candidate) => candidate.field === field)
      if (distribution === undefined) continue
      // The population statistics are computed from the WHOLE distribution the
      // reducer built (which is already the full column, capped only at
      // `maxResultRows`), not from the truncated `topValues` slice below.
      // Computing them off the slice would make the median a property of the
      // reporting cap rather than of the estate — and a cap that changes would
      // silently move every ratio.
      const returned = distributionStatistics(distribution.topValues)
      // The rows are at most the heaviest `maxResultRows` groups. When the search
      // counted more groups than came back, its own median and sum are the
      // population's; when every group came back, the local median is exact
      // (the search's is approximate past about a thousand distinct values).
      const whole = distribution.population
      const stats =
        whole !== undefined && whole.size > distribution.topValues.length
          ? { total: whole.total, median: whole.median, largest: returned.largest, distinctValues: whole.size }
          : returned
      // The head of the ranking, and past it every value that still stands ten
      // times above the median: an outlier ranked eleventh is an entity too.
      const ranked = distribution.topValues
      const outlier = (count: number): boolean => stats.median > 0 && stats.distinctValues >= 3 && round2(count / stats.median) >= OUTLIER_RATIO
      let keep = Math.min(ranked.length, HEAD_ENTITIES)
      while (keep < Math.min(ranked.length, MAX_RANKED_ENTITIES) && outlier(ranked[keep]!.count)) keep += 1
      const standingOf = (entry: ValueCount): ObservedEntity => ({
        field,
        value: entry.value,
        count: entry.count,
        standing: {
          shareOfTotal: stats.total === 0 ? 0 : round4(entry.count / stats.total),
          distinctValues: stats.distinctValues,
          isLargest: stats.largest !== undefined && entry.count >= stats.largest,
          ...(stats.median > 0 && stats.distinctValues >= 3
            ? { ratioToMedian: round2(entry.count / stats.median) }
            : {}),
        },
      })
      for (const entry of ranked.slice(0, keep)) entities.push(standingOf(entry))
      // Every row of a field the search grouped by, for the ledger: who ranked behind the entities.
      if ((context.entityFields ?? []).includes(field)) for (const entry of ranked) everyRow.push(standingOf(entry))
    }

    // ── samples: SPREAD, not first-N ─────────────────────────────────────────
    const samples = spreadSamples(rows, sampleLimit, context.queryId)
    const samplesDropped = Math.max(0, rows.length - samples.length)
    if (samplesDropped > 0) {
      warnings.push({
        code: "samples-truncated",
        message: `${rows.length} rows reduced to ${samples.length} representative samples`,
      })
    }
    // Two truncations, kept as two questions. `preCapRows > returnedRows` is
    // the ADAPTER clamping the backend's answer — the case `returnedRows >
    // rows.length` cannot see, because both counts agree after the cap. The
    // second condition stays for rows lost between adapter and reducer.
    const adapterCapped =
      result.meta.preCapRows !== undefined && result.meta.preCapRows > result.meta.returnedRows
    if (adapterCapped || result.meta.returnedRows > rows.length) {
      warnings.push({
        code: "rows-truncated",
        message: `${
          adapterCapped
            ? `the backend reported ${result.meta.preCapRows} rows and the adapter returned ${result.meta.returnedRows}`
            : `the provider returned ${result.meta.returnedRows} rows`
        }; ${rows.length} were passed to the reducer`,
      })
    }

    // A ranking of more groups than came back: the search itself counted all of them, so the
    // total is the population's, and the rows in hand are its head, said to be one.
    const clipped = population !== undefined && population.size > rows.length
    if (clipped) {
      warnings.push({
        code: "rows-truncated",
        message: `the ranking holds ${population.size} groups and its ${rows.length} largest came back; the median, the size and the total are the whole ranking's`,
      })
    }

    return {
      queryId: context.queryId,
      hypothesisId: context.hypothesisId,
      totalEvents: clipped ? Math.max(population.total, result.meta.totalEvents) : result.meta.totalEvents,
      returnedRows: result.meta.returnedRows,
      timeRangeSeconds: context.lookbackSeconds,
      outcome: result.meta.outcome,
      topValues,
      distributions,
      entities,
      ...(everyRow.length > entities.length ? { ranked: everyRow } : {}),
      representativeSamples: samples,
      warnings,
      reduction: {
        inputRows: rows.length,
        outputTopValues: topValues.length,
        samplesKept: samples.length,
        samplesDropped,
      },
    }
  }

  /**
   * §19 for the EVIDENCE stage.
   *
   * Raw events are the one place a sample IS the payload, so the bound is the
   * budget's raw-event cap and the spread logic is the same. Every event kept is
   * a whole event — truncating an event's fields would make it unreadable to the
   * analyst whose review is the entire purpose of this stage.
   */
  reduceEvidence(
    result: EvidenceSearchResult,
    budget: QueryBudget,
    context: { queryId: string; hypothesisId: string; lookbackSeconds: number },
  ): ReducedEvidence {
    const warnings: ReductionWarning[] = []
    const limit = Math.min(budget.maxRawEvents, budget.maxEvidenceSamples, budget.maxResultRows)

    // Same two questions as the aggregate path, and the same gate — though for
    // raw events they usually answer together, since a raw event IS a row and
    // the provider derives `totalEvents` from the event array (`splunk-mcp-provider.ts:437`).
    // Written as the pair anyway so the two paths cannot drift apart.
    if (result.meta.totalEvents === 0 || result.events.length === 0) {
      warnings.push(
        emptyResultWarning(
          result.meta.outcome,
          result.events.length,
          "the evidence search matched no events for the narrowed scope. For a CANDIDATE/EVIDENCE stage this is a refuting observation, not an absence of data.",
          "the evidence search",
        ),
      )
    }

    const samples: EvidenceSample[] = result.events.slice(0, limit).map((event) => ({
      queryId: context.queryId,
      fields: { ...event },
      selectedBecause: "raw event retained within the evidence budget",
    }))

    if (result.events.length > samples.length) {
      warnings.push({
        code: "samples-truncated",
        message: `${result.events.length} events reduced to the ${samples.length} the budget allows`,
      })
    }

    // Entities from the raw events, so a hunt report can name the hosts involved
    // without re-reading the samples.
    const entities: ObservedEntity[] = []
    for (const field of ENTITY_FIELDS) {
      const counts = new Map<string, number>()
      for (const event of result.events) {
        const value = event[field]
        if (value === undefined) continue
        counts.set(value, (counts.get(value) ?? 0) + 1)
      }
      for (const [value, count] of [...counts.entries()].sort((a, b) => b[1] - a[1])) {
        entities.push({ field, value, count })
      }
    }

    return {
      queryId: context.queryId,
      hypothesisId: context.hypothesisId,
      totalEvents: result.meta.totalEvents,
      returnedRows: result.meta.returnedRows,
      timeRangeSeconds: context.lookbackSeconds,
      outcome: result.meta.outcome,
      topValues: [],
      distributions: [],
      entities,
      representativeSamples: samples,
      warnings,
      reduction: {
        inputRows: result.events.length,
        outputTopValues: 0,
        samplesKept: samples.length,
        samplesDropped: Math.max(0, result.events.length - samples.length),
      },
    }
  }
}

// ── helpers ─────────────────────────────────────────────────────────────────

function toNumber(value: unknown): number {
  if (typeof value === "number") return value
  if (typeof value === "string") {
    const parsed = Number(value)
    return Number.isNaN(parsed) ? 0 : parsed
  }
  return 0
}

function round2(value: number): number {
  return Math.round(value * 100) / 100
}

function round4(value: number): number {
  return Math.round(value * 10_000) / 10_000
}

/**
 * The population shape of one entity field, from its distribution.
 *
 * Kept as a small named function rather than inline arithmetic so the median
 * rule is stated once and can be argued with in isolation. The median is taken
 * over DISTINCT VALUES, not over events: a field where one value holds 90% of
 * the events has a median of that one value, and the question "is this entity
 * unusual among its peers" is about peers, not about mass.
 */
function distributionStatistics(values: readonly ValueCount[]): {
  total: number
  median: number
  largest: number | undefined
  distinctValues: number
} {
  const total = values.reduce((sum, entry) => sum + entry.count, 0)
  const sorted = [...values].map((entry) => entry.count).sort((a, b) => a - b)
  if (sorted.length === 0) {
    return { total, median: 0, largest: undefined, distinctValues: 0 }
  }
  const middle = Math.floor(sorted.length / 2)
  const median =
    sorted.length % 2 === 0
      ? (sorted[middle - 1]! + sorted[middle]!) / 2
      : sorted[middle]!
  return {
    total,
    median,
    largest: sorted[sorted.length - 1],
    distinctValues: sorted.length,
  }
}

/** How many values of a field become entities whatever their standing: the head of the ranking. */
export const HEAD_ENTITIES = 10
/** The most entities one field of one search yields: the head, then outliers past it. The rest stay in the distribution. */
export const MAX_RANKED_ENTITIES = 25

/**
 * The population statistics a ranking search wrote on its rows, or undefined
 * when any row lacks them: a search that ran out of memory returns rows
 * without the columns, and then the rows in hand are all that is known.
 */
function populationOf(rows: readonly Readonly<Record<string, string | number>>[]): { size: number; median: number; total: number } | undefined {
  const read = (row: Readonly<Record<string, string | number>>, name: string): number | undefined => {
    const raw = row[name]
    if (raw === undefined || raw === "") return undefined
    const value = Number(raw)
    return Number.isFinite(value) && value >= 0 ? value : undefined
  }
  const first = rows[0]
  if (first === undefined) return undefined
  const size = read(first, POPULATION_SIZE)
  const median = read(first, POPULATION_MEDIAN)
  const total = read(first, POPULATION_TOTAL)
  if (size === undefined || median === undefined || total === undefined || size < 1) return undefined
  return rows.every((row) => read(row, POPULATION_SIZE) === size && read(row, POPULATION_MEDIAN) !== undefined && read(row, POPULATION_TOTAL) !== undefined) ? { size, median, total } : undefined
}

function columnsOfType(
  rows: readonly Readonly<Record<string, string | number>>[],
  type: "number",
): string[] {
  if (rows.length === 0) return []
  const first = rows[0]
  if (first === undefined) return []
  return Object.keys(first).filter((key) =>
    rows.every((row) => typeof row[key] === type),
  )
}

/**
 * Select up to `limit` rows that are SPREAD across the result rather than taken
 * from the front.
 *
 * Taking the first N is the obvious implementation and it is biased: rows are
 * usually ordered by time, so the first N over-represent the earliest — and in a
 * hunt, often the quietest — part of the window. Striding through the result
 * costs nothing and makes the samples representative of the whole.
 */
function spreadSamples(
  rows: readonly Readonly<Record<string, string | number>>[],
  limit: number,
  queryId: string,
): EvidenceSample[] {
  if (limit <= 0 || rows.length === 0) return []
  const stride = Math.max(1, Math.floor(rows.length / limit))
  const samples: EvidenceSample[] = []
  for (let index = 0; index < rows.length && samples.length < limit; index += stride) {
    const row = rows[index]
    if (row === undefined) continue
    samples.push({
      queryId,
      fields: Object.fromEntries(
        Object.entries(row).map(([key, value]) => [key, String(value)]),
      ),
      selectedBecause: `evenly spread sample (every ${stride}${ordinal(stride)} row of ${rows.length})`,
    })
  }
  return samples
}

function ordinal(value: number): string {
  if (value % 100 >= 11 && value % 100 <= 13) return "th"
  const last = value % 10
  if (last === 1) return "st"
  if (last === 2) return "nd"
  if (last === 3) return "rd"
  return "th"
}
