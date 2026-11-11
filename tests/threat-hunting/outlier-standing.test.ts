import assert from "node:assert/strict"
import { describe, it } from "node:test"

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
