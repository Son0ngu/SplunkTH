/**
 * TW-07 (§28) — an empty result is not a negative until the RUN says so.
 *
 * The defect this file pins was one line of reasoning applied in five places:
 * "the result set was empty, so the answer is no." An empty set is produced by
 * at least three different situations and they mean opposite things —
 *
 *   the search ran and the estate was quiet   -> a finding, and a refuting one
 *   the search ran and the server clipped it  -> rows exist that we never read
 *   the response was not readable at all      -> nothing is known either way
 *
 * — and before this, all three were recorded as the first. The transport was
 * already honest: `SearchOutcome` carries six values precisely so the difference
 * survives. What was missing was anybody downstream reading it. `ReducedEvidence`
 * had no outcome field, so the reducer, the analyzer, the evidence ledger, the
 * query ledger and the baseline profiler each decided on `totalEvents === 0`.
 *
 * So these tests are written to fail in a specific way if the field is dropped
 * again: every case constructs the SAME empty reduction and varies only the
 * outcome. A test that varied the row count instead would pass against the old
 * code, which is exactly what the old code did.
 *
 * The rule under test has one member, and the interesting cases are the ones
 * that are NOT it — above all `complete`, which sounds like the strongest
 * evidence that a search ran and is deliberately excluded because the transport
 * emits it only for a non-zero count. Zero rows beside `complete` is the
 * transport and the reduction disagreeing about what came back, which is an
 * unexplained absence, not a quiet Monday.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { ResultReducer } from "../../src/threat-hunting/analysis/result-reducer.ts"
import {
  establishesNegative,
  type AggregateSearchResult,
  type EvidenceSearchResult,
  type SearchOutcome,
} from "../../src/threat-hunting/splunk/splunk-provider.ts"
import { searchWindow } from "../../src/threat-hunting/planning/search-window.ts"
import { gapsInExecution } from "../../src/threat-hunting/program/gap-register.ts"
import type { HuntExecution } from "../../src/threat-hunting/types/program.ts"
import type { QueryBudget } from "../../src/threat-hunting/types/query.ts"
import type { ReductionWarning } from "../../src/threat-hunting/types/evidence.ts"

const DAY = 24 * 60 * 60
const WINDOW = searchWindow("2016-08-01T00:00:00.000Z", "2016-08-01T01:00:00.000Z")

/** Every value of the union, so a seventh cannot be added without a decision. */
const ALL_OUTCOMES: readonly SearchOutcome[] = [
  "complete",
  "no-data",
  "partial",
  "search-failed",
  "insufficient-environment",
  "unknown",
]

const CONTEXT = { queryId: "q-1", hypothesisId: "hypothesis-h", lookbackSeconds: 3600 }

function budget(overrides: Partial<QueryBudget> = {}): QueryBudget {
  return {
    maxLookbackSeconds: 7 * DAY,
    maxResultRows: 100,
    maxRawEvents: 20,
    maxConcurrentSearches: 1,
    allowAllIndexes: false,
    allowRawEvidence: true,
    maxEvidenceSamples: 10,
    ...overrides,
  }
}

/** An aggregate search that returned NOTHING, with only the outcome varied. */
function emptyAggregate(outcome: SearchOutcome): AggregateSearchResult {
  return {
    meta: {
      totalEvents: 0,
      returnedRows: 0,
      executedSpl: "index=endpoint | stats count by host_name",
      window: WINDOW,
      outcome,
    },
    columns: ["host_name", "count"],
    rows: [],
  }
}

/** The same emptiness on the raw-event path. */
function emptyEvidence(outcome: SearchOutcome): EvidenceSearchResult {
  return {
    meta: {
      totalEvents: 0,
      returnedRows: 0,
      executedSpl: "index=endpoint | table host_name process_name",
      window: WINDOW,
      outcome,
    },
    events: [],
  }
}

function codesOf(warnings: readonly ReductionWarning[]): string[] {
  return warnings.map((warning) => warning.code)
}

function messageOf(warnings: readonly ReductionWarning[], code: string): string {
  const found = warnings.find((warning) => warning.code === code)
  assert.ok(found !== undefined, `expected a ${code} warning, got ${codesOf(warnings).join(", ") || "none"}`)
  return found.message
}

// ── the rule itself ─────────────────────────────────────────────────────────

describe("TW-07 — exactly one outcome establishes a negative", () => {
  it("answers yes for `no-data` and no for every other outcome", () => {
    // The whole fix is this one line of policy, so it is asserted over the union
    // rather than sampled. A table rather than six assertions because the point
    // is the SHAPE: one true, five false.
    const verdicts = Object.fromEntries(ALL_OUTCOMES.map((outcome) => [outcome, establishesNegative(outcome)]))

    assert.deepEqual(verdicts, {
      "no-data": true,
      complete: false,
      partial: false,
      "search-failed": false,
      "insufficient-environment": false,
      unknown: false,
    })
  })

  it("excludes `complete` even though `complete` means the search ran", () => {
    // The exclusion a reader is most likely to think is a mistake, so it gets
    // its own test and its own sentence. `complete` is emitted only for a
    // NON-ZERO result count (`classifySearchOutcome`), so a `complete` run that
    // reached the reducer empty is a contradiction between two components —
    // and a contradiction is not a reading of the enterprise.
    assert.equal(establishesNegative("complete"), false)
  })
})

// ── the reducer: the aggregate path ─────────────────────────────────────────

describe("TW-07 — the aggregate reducer warns by outcome, not by row count", () => {
  it("records `no-data` as a genuine negative", () => {
    const reduced = new ResultReducer().reduceAggregate(emptyAggregate("no-data"), budget(), CONTEXT)

    assert.ok(codesOf(reduced.warnings).includes("no-rows"))
    assert.ok(!codesOf(reduced.warnings).includes("negative-unestablished"))
    assert.match(messageOf(reduced.warnings, "no-rows"), /genuine negative/u)
    // The outcome travels with the reduction, which is what lets the ledger and
    // the analyzer re-read the same judgement instead of re-deriving it.
    assert.equal(reduced.outcome, "no-data")
  })

  it("refuses to call an unreadable response a negative", () => {
    const reduced = new ResultReducer().reduceAggregate(emptyAggregate("unknown"), budget(), CONTEXT)

    assert.ok(!codesOf(reduced.warnings).includes("no-rows"))
    assert.match(messageOf(reduced.warnings, "negative-unestablished"), /could not be read/u)
    // The word "genuine negative" must not appear anywhere on this reduction:
    // it is the phrase downstream readers keyed off, and leaving it in a
    // message whose code changed is how the old reading comes back.
    assert.ok(!reduced.warnings.some((warning) => /genuine negative/u.test(warning.message)))
    assert.equal(reduced.outcome, "unknown")
  })

  it("refuses to call a clipped result a negative", () => {
    const reduced = new ResultReducer().reduceAggregate(emptyAggregate("partial"), budget(), CONTEXT)

    assert.match(messageOf(reduced.warnings, "negative-unestablished"), /clipped/u)
  })

  it("refuses to call an estate that lacks the data a negative", () => {
    // AUTONOMOUS-HUNTING.md: "An evidence outage is not a refutation. The hunt
    // settles on `insufficient-environment`, never `refuted`."
    const reduced = new ResultReducer().reduceAggregate(
      emptyAggregate("insufficient-environment"),
      budget(),
      CONTEXT,
    )

    assert.ok(!codesOf(reduced.warnings).includes("no-rows"))
    assert.match(messageOf(reduced.warnings, "negative-unestablished"), /lacks what this query needs/u)
  })

  it("refuses to call a search that never completed a negative", () => {
    const reduced = new ResultReducer().reduceAggregate(emptyAggregate("search-failed"), budget(), CONTEXT)

    assert.match(messageOf(reduced.warnings, "negative-unestablished"), /never completed/u)
  })

  it("names the contradiction when `complete` arrives with no rows", () => {
    const reduced = new ResultReducer().reduceAggregate(emptyAggregate("complete"), budget(), CONTEXT)

    const message = messageOf(reduced.warnings, "negative-unestablished")
    assert.match(message, /non-zero result count/u)
    assert.match(message, /disagree/u)
  })

  it("carries the outcome on a NON-empty reduction without inventing a warning", () => {
    // The control. The fix must not fire on a result that has rows — a warning
    // that appeared whenever the outcome was not `no-data` would be noise on
    // every ordinary hunt, and noise is how a real warning gets ignored.
    const reduced = new ResultReducer().reduceAggregate(
      {
        meta: {
          totalEvents: 412,
          returnedRows: 2,
          executedSpl: "index=endpoint | stats count by host_name",
          window: WINDOW,
          outcome: "complete",
        },
        columns: ["host_name", "count"],
        rows: [
          { host_name: "host-001", count: 300 },
          { host_name: "host-002", count: 112 },
        ],
      },
      budget(),
      CONTEXT,
    )

    assert.equal(reduced.outcome, "complete")
    assert.deepEqual(codesOf(reduced.warnings), [])
  })
})

// ── the reducer: the raw-evidence path ──────────────────────────────────────

describe("TW-07 — the evidence reducer applies the same rule", () => {
  it("keeps the two paths in step for every outcome", () => {
    // Derived rather than listed, so the two reducers cannot drift apart: if a
    // future outcome is handled on one path and not the other, this fails on the
    // outcome that disagrees rather than on a hard-coded expectation.
    const reducer = new ResultReducer()
    for (const outcome of ALL_OUTCOMES) {
      const aggregate = reducer.reduceAggregate(emptyAggregate(outcome), budget(), CONTEXT)
      const evidence = reducer.reduceEvidence(emptyEvidence(outcome), budget(), CONTEXT)

      assert.deepEqual(
        codesOf(evidence.warnings).filter((code) => code === "no-rows" || code === "negative-unestablished"),
        codesOf(aggregate.warnings).filter((code) => code === "no-rows" || code === "negative-unestablished"),
        `the two reducers disagree about \`${outcome}\``,
      )
      assert.equal(evidence.outcome, outcome)
    }
  })

  it("says a genuine negative only for `no-data`, on the evidence path too", () => {
    const reducer = new ResultReducer()

    assert.match(
      messageOf(reducer.reduceEvidence(emptyEvidence("no-data"), budget(), CONTEXT).warnings, "no-rows"),
      /refuting observation/u,
    )
    assert.match(
      messageOf(
        reducer.reduceEvidence(emptyEvidence("unknown"), budget(), CONTEXT).warnings,
        "negative-unestablished",
      ),
      /NOT a negative result/u,
    )
  })
})

// ── the gap register: the new code is a gap, and the old one is not ─────────

describe("TW-07 — the gap register reads the new code as bounding", () => {
  it("counts an unestablished negative as a gap and a real negative as none", () => {
    // The map in `gap-register.ts` is typed over the warning-code union, so the
    // compiler already refused to accept `negative-unestablished` without a
    // decision — this is that decision, asserted. The pair is the whole point:
    // `no-rows` is a result and must not inflate the register, while
    // `negative-unestablished` means the hunt could not see and must not be
    // filed as a non-gap. A register that counted the first would report a gap
    // on every quiet hunt; one that ignored the second would report a hunt that
    // read the estate when it only read an unreadable response.
    const unestablished = gapsInExecution(
      execution({ reductionWarnings: [{ code: "negative-unestablished", message: "unreadable response" }] }),
    )
    const realNegative = gapsInExecution(
      execution({ reductionWarnings: [{ code: "no-rows", message: "no events matched" }] }),
    )

    assert.deepEqual(
      unestablished.map((gap) => [gap.kind, gap.subject]),
      [["bounding-gap", "negative-unestablished"]],
    )
    assert.deepEqual(realNegative, [])
  })
})

const ALL_SOURCES = { mapping: true, reconciliation: true, overlap: true, reduction: true }

function execution(overrides: Partial<HuntExecution> = {}): HuntExecution {
  return {
    huntId: "hunt-1",
    objective: "determine whether PowerShell downloads are visible",
    startedAt: "2016-08-01T00:00:00.000Z",
    finishedAt: "2016-08-01T00:01:00.000Z",
    finalStatus: "inconclusive",
    termination: "planner-concluded",
    knowledgeAvailability: "available",
    evidenceAvailability: "available",
    snapshotId: "snap-1",
    reductionWarnings: [],
    reconciliationRecords: [],
    sources: ALL_SOURCES,
    ...overrides,
  }
}
