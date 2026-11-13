/** One number sets how many searches a hunt's planner may order, and what follows from it. */

import assert from "node:assert/strict"
import { describe, test } from "node:test"

import { huntSearchBudget } from "../src/cli/hunt-run.ts"

describe("the hunt's search budget", () => {
  test("defaults to fifteen searches: ten rankings, five raw reads, thirty turns", () => {
    assert.deepEqual(huntSearchBudget({}), { maxTotalQueries: 15, maxAggregateSearches: 10, maxEvidenceSearches: 5, maxPlannerTurns: 30, maxTelemetryVerifications: 6 })
  })

  test("scales with SPLUNKTH_HUNT_MAX_SEARCHES, up to fifty", () => {
    assert.deepEqual(huntSearchBudget({ SPLUNKTH_HUNT_MAX_SEARCHES: "50" }), { maxTotalQueries: 50, maxAggregateSearches: 34, maxEvidenceSearches: 16, maxPlannerTurns: 100, maxTelemetryVerifications: 9 })
    assert.deepEqual(huntSearchBudget({ SPLUNKTH_HUNT_MAX_SEARCHES: " 5 " }), { maxTotalQueries: 5, maxAggregateSearches: 4, maxEvidenceSearches: 3, maxPlannerTurns: 10, maxTelemetryVerifications: 6 })
  })

  test("refuses a value that is not a whole number in range: a typo is not 'unlimited'", () => {
    for (const bad of ["0", "4", "51", "many", "12.5", "-3"]) {
      assert.throws(() => huntSearchBudget({ SPLUNKTH_HUNT_MAX_SEARCHES: bad }), /must be a whole number from 5 to 50/, bad)
    }
  })
})
