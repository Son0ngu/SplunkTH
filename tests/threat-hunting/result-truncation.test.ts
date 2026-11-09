/**
 * §19 / TASK 1.5: truncation the adapter performed is REPORTED.
 *
 * WHAT THIS FILE IS DEFENDING AGAINST
 *
 * `rows-truncated` used to fire only when `returnedRows > rows.length` — that is,
 * when rows disappeared between the adapter and the reducer. But the adapter
 * itself caps at the budget, and a backend that answers with 500 rows against a
 * 3-row budget is clamped before the reducer ever sees it. In that case
 * `returnedRows` and `rows.length` agree, so the old condition was silent about
 * exactly the truncation most likely to matter: the hunt looked at three rows and
 * said nothing about the other 497.
 *
 * `preCapRows` is the backend's own count before the adapter's cap, so the two
 * questions stay separate and both are answered:
 *
 *   preCapRows > returnedRows   — the ADAPTER clamped the backend's answer
 *   returnedRows > rows.length  — rows were lost between adapter and reducer
 *
 * The absence case is the other half of the contract: a backend that reports no
 * count leaves `preCapRows` undefined, and absence is not zero. Warning on an
 * unreported count would turn every quiet search into a truncation finding.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { ResultReducer } from "../../src/threat-hunting/analysis/result-reducer.ts"
import { searchWindow } from "../../src/threat-hunting/planning/search-window.ts"
import type { AggregateSearchResult, SearchResultMeta } from "../../src/threat-hunting/splunk/splunk-provider.ts"
import type { QueryBudget } from "../../src/threat-hunting/types/query.ts"

// ── fixtures ────────────────────────────────────────────────────────────────

const BUDGET: QueryBudget = {
  maxLookbackSeconds: 30 * 24 * 60 * 60,
  maxResultRows: 100,
  maxRawEvents: 20,
  maxConcurrentSearches: 1,
  allowAllIndexes: false,
  allowRawEvidence: true,
  maxEvidenceSamples: 10,
}

const WINDOW = searchWindow("2026-08-25T00:00:00.000Z", "2026-09-01T00:00:00.000Z")

function meta(overrides: Partial<SearchResultMeta> = {}): SearchResultMeta {
  return {
    totalEvents: 500,
    returnedRows: 100,
    executedSpl: "search index=endpoint | stats count by host_name",
    window: WINDOW,
    outcome: "complete",
    ...overrides,
  }
}

function result(metaOverrides: Partial<SearchResultMeta>, rowCount = 100): AggregateSearchResult {
  return {
    meta: meta(metaOverrides),
    columns: ["host_name", "count"],
    rows: Array.from({ length: rowCount }, (_, index) => ({
      host_name: `host-${index}`,
      count: 1,
    })),
  }
}

function reduce(aggregate: AggregateSearchResult) {
  return new ResultReducer().reduceAggregate(aggregate, BUDGET, {
    queryId: "q",
    hypothesisId: "h",
    lookbackSeconds: 7 * 24 * 60 * 60,
  })
}

// ── the pre-cap count ───────────────────────────────────────────────────────

describe("reduceAggregate — a cap the adapter applied is visible", () => {
  it("warns when the backend reported more rows than the adapter returned", () => {
    // 500 rows existed; the adapter's 100-row budget kept 100. Without
    // `preCapRows`, `returnedRows === rows.length` and nothing would be said.
    const reduced = reduce(result({ preCapRows: 500, returnedRows: 100 }, 100))

    assert.ok(
      reduced.warnings.some((warning) => warning.code === "rows-truncated"),
      `expected a rows-truncated warning, got ${reduced.warnings.map((w) => w.code).join(", ") || "none"}`,
    )
    assert.match(
      reduced.warnings.find((warning) => warning.code === "rows-truncated")?.message ?? "",
      /500/,
      "the warning must state the backend's own count, or the reader cannot tell how much was missed",
    )
  })

  it("does not warn when no pre-cap count was reported", () => {
    // Absence is not zero: a backend that reports nothing must not be read as
    // one that reported a truncation.
    const reduced = reduce(result({ returnedRows: 100 }, 100))

    assert.ok(
      !reduced.warnings.some((warning) => warning.code === "rows-truncated"),
      `expected no rows-truncated warning, got ${reduced.warnings.map((w) => w.code).join(", ")}`,
    )
  })

  it("does not warn when the pre-cap count equals what was returned", () => {
    const reduced = reduce(result({ preCapRows: 100, returnedRows: 100 }, 100))

    assert.ok(
      !reduced.warnings.some((warning) => warning.code === "rows-truncated"),
      `expected no rows-truncated warning, got ${reduced.warnings.map((w) => w.code).join(", ")}`,
    )
  })

  it("still warns when rows disappear after the adapter, even with no pre-cap count", () => {
    // The original condition is not replaced by the new one — both remain
    // separate questions about the same warning code.
    const reduced = reduce(result({ returnedRows: 100 }, 40))

    assert.ok(
      reduced.warnings.some((warning) => warning.code === "rows-truncated"),
      `expected a rows-truncated warning, got ${reduced.warnings.map((w) => w.code).join(", ") || "none"}`,
    )
  })
})
