import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { profileObservations } from "../../src/threat-hunting/analysis/observations.ts"
import { ResultReducer } from "../../src/threat-hunting/analysis/result-reducer.ts"
import { searchWindow } from "../../src/threat-hunting/planning/search-window.ts"
import { validateAction, validateAgainstState } from "../../src/threat-hunting/autonomy/action-validator.ts"
import type { QueryBudget } from "../../src/threat-hunting/types/query.ts"

const BUDGET: QueryBudget = {
  maxLookbackSeconds: 30 * 24 * 60 * 60,
  maxResultRows: 100,
  maxRawEvents: 20,
  maxConcurrentSearches: 1,
  allowAllIndexes: false,
  allowRawEvidence: true,
  maxEvidenceSamples: 10,
}

describe("entity standing is arithmetic over the distribution, not domain knowledge", () => {
  // The live BOTSv1 shape, but nothing below names HTTP: any field works.
  const counts = [21029, 14204, 1430, 818, 765, 210, 196, 180, 178]
  const rows = counts.map((count, index) => ({ src: `entity-${index}`, count }))
  const reduced = new ResultReducer().reduceAggregate(
    {
      columns: ["src", "count"],
      rows,
      meta: {
        totalEvents: counts.reduce((a, b) => a + b, 0),
        returnedRows: rows.length,
        executedSpl: "search index=x | stats count by src | sort - count",
        window: searchWindow("2026-08-25T00:00:00.000Z", "2026-09-01T00:00:00.000Z"),
        outcome: "complete",
      },
    },
    BUDGET,
    { queryId: "q", hypothesisId: "h", lookbackSeconds: 3600, entityFields: ["src"] },
  )

  it("ranks the heaviest entity first with its ratio to the median", () => {
    const top = reduced.entities[0]!
    assert.equal(top.value, "entity-0")
    assert.equal(top.standing?.isLargest, true)
    assert.equal(top.standing?.ratioToMedian, 27.49) // 21029 / median 765
    assert.equal(top.standing?.distinctValues, 9)
  })

  it("does not call an ordinary entity an outlier", () => {
    const median = reduced.entities.find((entity) => entity.value === "entity-4")!
    assert.equal(median.standing?.ratioToMedian, 1)
    assert.equal(median.standing?.isLargest, false)
  })
})

describe("a ranking measured against its whole population", () => {
  const meta = (rows: number) => ({
    totalEvents: 0,
    returnedRows: rows,
    executedSpl: "search index=x | stats count by src | eventstats … | sort - count",
    window: searchWindow("2026-08-25T00:00:00.000Z", "2026-09-01T00:00:00.000Z"),
    outcome: "complete" as const,
  })
  const context = { queryId: "q", hypothesisId: "h", lookbackSeconds: 3600, entityFields: ["src"] }
  // A live row is all strings. Nine groups came back of 4,000; the population's median is 12.
  const live = [21029, 14204, 1430, 818, 765, 210, 196, 180, 178].map((count, index) => ({
    src: `entity-${index}`,
    count: String(count),
    population_size: "4000",
    population_median: "12",
    population_total: "90000",
  }))
  const columns = ["src", "count", "population_size", "population_median", "population_total"]

  it("takes the median, the size and the sum from the search when more groups exist than came back", () => {
    const reduced = new ResultReducer().reduceAggregate({ columns, rows: live, meta: meta(live.length) }, BUDGET, context)
    const top = reduced.entities[0]!
    assert.equal(top.standing?.ratioToMedian, 1752.42) // 21029 / 12
    assert.equal(top.standing?.distinctValues, 4000)
    assert.equal(top.standing?.shareOfTotal, 0.2337) // 21029 / 90000
    assert.deepEqual(reduced.distributions.find((entry) => entry.field === "src")?.population, { size: 4000, median: 12, total: 90000 })
    // The events counted are the whole ranking's, not the sum of the nine rows in hand, and the rows are said to be its head.
    assert.equal(reduced.totalEvents, 90000)
    assert.deepEqual(reduced.warnings.filter((warning) => warning.code === "rows-truncated").map((warning) => warning.message), [
      "the ranking holds 4000 groups and its 9 largest came back; the median, the size and the total are the whole ranking's",
    ])
  })

  it("keeps the search's own columns out of the distributions and the totals", () => {
    const reduced = new ResultReducer().reduceAggregate({ columns, rows: live, meta: meta(live.length) }, BUDGET, context)
    assert.deepEqual(reduced.distributions.map((entry) => entry.field), ["src"])
    const numbers = live.map((row) => ({ ...row, count: Number(row.count), population_size: 4000, population_median: 12, population_total: 90000 }))
    const typed = new ResultReducer().reduceAggregate({ columns, rows: numbers, meta: meta(numbers.length) }, BUDGET, context)
    assert.deepEqual(typed.topValues.map((entry) => entry.value), ["count"])
  })

  it("uses the exact local median when every group came back", () => {
    const whole = live.map((row) => ({ ...row, population_size: "9", population_median: "800", population_total: "39010" }))
    const reduced = new ResultReducer().reduceAggregate({ columns, rows: whole, meta: meta(whole.length) }, BUDGET, context)
    assert.equal(reduced.entities[0]!.standing?.ratioToMedian, 27.49) // 21029 / 765, the middle of the nine
    assert.equal(reduced.entities[0]!.standing?.distinctValues, 9)
    // Nothing was clipped, so nothing is said to be.
    assert.equal(reduced.warnings.some((warning) => warning.code === "rows-truncated"), false)
  })

  it("falls back to the rows in hand when any row lacks the statistics", () => {
    const partial = live.map((row, index) => (index === 3 ? { src: row.src, count: row.count } : row))
    const reduced = new ResultReducer().reduceAggregate({ columns, rows: partial, meta: meta(partial.length) }, BUDGET, context)
    assert.equal(reduced.entities[0]!.standing?.ratioToMedian, 27.49)
    assert.equal(reduced.distributions[0]?.population, undefined)
  })

  it("makes an entity of every value ten times above the median, past the first ten, up to twenty-five", () => {
    // Twelve stand far above thirty ordinary ones: the eleventh and twelfth are entities too.
    const high = Array.from({ length: 12 }, (_, index) => ({ src: `high-${index}`, count: 9_000 - index * 400 }))
    const ordinary = Array.from({ length: 30 }, (_, index) => ({ src: `ordinary-${index}`, count: 420 - index * 3 }))
    const reduced = new ResultReducer().reduceAggregate({ columns: ["src", "count"], rows: [...high, ...ordinary], meta: meta(42) }, BUDGET, context)
    assert.equal(reduced.entities.length, 12)
    // The median of the 42 is the mean of the 21st and 22nd: 396 and 393.
    assert.equal(reduced.entities[11]!.standing?.ratioToMedian, 11.66) // 4600 / 394.5
    const crowd = Array.from({ length: 40 }, (_, index) => ({ src: `loud-${index}`, count: 50_000 - index }))
    const quiet = Array.from({ length: 60 }, (_, index) => ({ src: `quiet-${index}`, count: 10 + (index % 3) }))
    const capped = new ResultReducer().reduceAggregate({ columns: ["src", "count"], rows: [...crowd, ...quiet], meta: meta(100) }, BUDGET, context)
    assert.equal(capped.entities.length, 25)
  })
})

describe("drill-down aggregate", () => {
  const action = {
    type: "RUN_AGGREGATE_SEARCH",
    hypothesisId: "h1",
    objective: "profile the outlier by another dimension",
    concepts: ["http request"],
    desiredTimeRangeSeconds: 3600,
    groupBy: ["request"],
    candidateEntityIds: ["src:entity-0"],
    reason: "the entity is 27x the median of its field",
  }
  const context = (ids: string[]) => ({
    allowed: ["RUN_AGGREGATE_SEARCH"] as const,
    hypothesisIds: ["h1"],
    candidateEntityIds: ids,
    allowListInput: {} as never,
    hasSupportingEvidence: false,
    evidenceAvailability: "available" as const,
  })

  it("accepts an entity a prior aggregate surfaced", () => {
    const shape = validateAction(action)
    assert.equal(shape.ok, true)
    if (shape.ok) assert.equal(validateAgainstState(shape.action, context(["src:entity-0"])).ok, true)
  })

  it("refuses an invented entity", () => {
    const shape = validateAction(action)
    if (shape.ok) assert.equal(validateAgainstState(shape.action, context([])).ok, false)
  })

  it("refuses a non-array candidateEntityIds", () => {
    assert.equal(validateAction({ ...action, candidateEntityIds: "src:entity-0" }).ok, false)
  })
})

describe("the variety of a profile whose ranking was clipped", () => {
  const profile = { stage: "AGGREGATION", groupBy: ["src"], aggregate: { kind: "profile", fields: ["path"] } } as never
  // The six busiest of 4,000 groups. Half of all groups ask for two paths or fewer; these six ask for twenty and more.
  const variety = [160, 40, 30, 30, 20, 20]
  const rows = (extra: Record<string, string>) => variety.map((paths, index) => ({ src: `entity-${index}`, count: String(9_000 - index), dc_1: String(paths), ...extra }))
  const ratios = (observed: readonly { value: string; ratioToMedian: number; population: number }[]) => observed.map((entry) => [entry.value, entry.ratioToMedian, entry.population])

  it("is measured against the median of every group, which the search wrote beside the rows", () => {
    const observed = profileObservations(rows({ population_size: "4000", population_median: "12", population_total: "90000", population_median_dc_1: "2" }), profile, "q")
    // Against the six rows in hand the median is 30 and nothing stands ten times above it: every one of these would be missed.
    assert.deepEqual(ratios(observed), [["entity-0", 80, 4000], ["entity-1", 20, 4000], ["entity-2", 15, 4000], ["entity-3", 15, 4000], ["entity-4", 10, 4000], ["entity-5", 10, 4000]])
    assert.ok(observed.every((entry) => entry.dimension === "breadth" && entry.measuredField === "path"))
  })

  it("is measured against the rows in hand when every group came back, or when the statistic is missing", () => {
    // Every group came back: the local median is exact. 160 against 30 is 5.33 times, no outlier.
    assert.deepEqual(profileObservations(rows({ population_size: "6", population_median: "8997", population_total: "53985", population_median_dc_1: "30" }), profile, "q"), [])
    // A clipped ranking whose rows do not carry the column's median: nothing is assumed about the other groups.
    assert.deepEqual(profileObservations(rows({ population_size: "4000", population_median: "12", population_total: "90000" }), profile, "q"), [])
  })
})
