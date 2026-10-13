/**
 * TW-07 / TW-08 (§28) — an empty result is not a negative until the RUN says so.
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
 * TW-08 then found TW-07's fix over-broad, for a reason that is a UNIT. TW-07
 * required the outcome to be `no-data`, because it read `complete` as "a row
 * came back reporting events, so zero rows beside it is the transport and the
 * reduction disagreeing". But `SearchOutcome` is derived from the transport's
 * `Results: N` line (`classifySearchOutcome`), and `N` counts ROWS. A bare
 * `| stats count` over a quiet window returns exactly ONE row — `{count: 0}` —
 * which Splunk reports as `Results: 1`, so the run is `complete` while
 * `totalEvents` is zero. That is the ordinary shape of a completed search that
 * found nothing, and the old rule stanced it `neutral` while saying the query
 * "returned nothing readable" about a response that had been read perfectly.
 *
 * So the rule now takes the SHAPE as well as the run. Two questions, not one:
 *
 *   totalEvents === 0      did the estate match anything?
 *   rowsInHand === 0       did anything reach me?
 *
 * The tests below are therefore written over the PAIR. Every case constructs the
 * same emptiness and varies only the outcome — or holds the outcome fixed and
 * varies only the shape — so a regression to row-count-only reasoning fails on
 * the case that differs rather than on a hard-coded expectation.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { ResultReducer } from "../../src/threat-hunting/analysis/result-reducer.ts"
import {
  accountsForEmptyResult,
  guardedSearch,
  type AggregateSearchResult,
  type EvidenceSearchResult,
  type SearchOutcome,
} from "../../src/threat-hunting/splunk/splunk-provider.ts"
import { FakeSplunkProvider } from "../../src/threat-hunting/splunk/fake-splunk-provider.ts"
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

/**
 * TW-08's case, and the one the offline suite could not previously produce: a
 * bare `| stats count` over a quiet window.
 *
 * ONE row comes back carrying zero events, which is what Splunk actually does
 * (`Results: 1` for a `{count: 0}` summary row). So `totalEvents` is 0 and
 * `rowsInHand` is 1 — the pair that used to fall between the two gates: the
 * reducer's warning fired only on zero ROWS, and the ledger's negative required
 * the `no-data` outcome, which a `complete` run never has.
 */
function summaryRowAggregate(outcome: SearchOutcome): AggregateSearchResult {
  return {
    meta: {
      totalEvents: 0,
      returnedRows: 1,
      executedSpl: "index=endpoint | stats count",
      window: WINDOW,
      outcome,
    },
    columns: ["count"],
    rows: [{ count: 0 }],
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

describe("TW-08 — the outcome AND the shape decide whether a negative is established", () => {
  it("answers from the pair, over the whole union crossed with both shapes", () => {
    // The whole fix is this one function, so it is asserted over outcome × shape
    // rather than sampled. A table rather than twelve assertions because the
    // point is the SHAPE of the answer: `no-data` establishes a negative whatever
    // arrived; `complete` establishes one only when a row arrived to report the
    // zero; nothing else ever does.
    const verdicts = Object.fromEntries(
      ALL_OUTCOMES.map((outcome) => [
        outcome,
        {
          noRows: accountsForEmptyResult(outcome, 0),
          oneRow: accountsForEmptyResult(outcome, 1),
        },
      ]),
    )

    assert.deepEqual(verdicts, {
      "no-data": { noRows: true, oneRow: true },
      complete: { noRows: false, oneRow: true },
      partial: { noRows: false, oneRow: false },
      "search-failed": { noRows: false, oneRow: false },
      "insufficient-environment": { noRows: false, oneRow: false },
      unknown: { noRows: false, oneRow: false },
    })
  })

  it("establishes a negative for `complete` ONLY when a row came back to say so", () => {
    // The row a reader is most likely to think is a mistake, so it gets its own
    // test and its own sentence, in both directions.
    //
    // WITH a row (TW-08): the transport's count and the reduction agree — one
    // arrived, and it reported zero events. A finished search that found nothing.
    //
    // With NO row (TW-07, preserved): the transport said rows came back and none
    // arrived. That is a contradiction between two components, and a
    // contradiction is not a reading of the enterprise.
    assert.equal(accountsForEmptyResult("complete", 1), true)
    assert.equal(accountsForEmptyResult("complete", 0), false)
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

// ── TW-08: the shape, with the outcome that made it invisible ───────────────

describe("TW-08 — a `{count: 0}` summary row is a genuine negative", () => {
  it("warns on the EVENT question, not only on the row question", () => {
    // THE DEFECT. `complete` + one row + zero events reached the reducer and got
    // NO warning at all, because the gate read `rows.length === 0` and this run
    // has a row. Downstream that meant a completed, perfectly readable search
    // that found nothing was recorded as `neutral` — and the ledger's sentence
    // said the query "returned nothing readable" about a response that had been
    // read without difficulty.
    const reduced = new ResultReducer().reduceAggregate(summaryRowAggregate("complete"), budget(), CONTEXT)

    assert.ok(codesOf(reduced.warnings).includes("no-rows"))
    assert.ok(!codesOf(reduced.warnings).includes("negative-unestablished"))
    // The message has to speak in EVENTS. The old text — "the search returned no
    // rows" — is literally false here: one row came back. A warning whose
    // sentence contradicts the result it describes is how a reader learns to
    // stop trusting the warning.
    const message = messageOf(reduced.warnings, "no-rows")
    assert.match(message, /matched no events/u)
    assert.ok(!/no rows/u.test(message), `the message claims no rows arrived: ${message}`)
  })

  it("still refuses the negative when the summary row's run could not be read", () => {
    // The control that keeps TW-07's rule alive through TW-08's: the shape is
    // now satisfied and the outcome is not, so the negative is still refused.
    // Without this, "the gate also fires on a row" could be satisfied by
    // believing every summary row regardless of what the run reported.
    const reduced = new ResultReducer().reduceAggregate(summaryRowAggregate("unknown"), budget(), CONTEXT)

    assert.ok(!codesOf(reduced.warnings).includes("no-rows"))
    assert.match(messageOf(reduced.warnings, "negative-unestablished"), /could not be read/u)
  })

  it("is produced by the offline provider, which is why the suite could not see it", () => {
    // The fidelity fix that makes the two tests above reachable at all. The fake
    // used to return `[]` for a bare `| stats count` over an empty run — which is
    // the zero-ROW shape, a different situation with a different meaning — while
    // its own comment stated the live rule ("a bare `stats count` returns one row
    // with one column"). The comment was right and the code was its opposite, so
    // every downstream case that turns on the distinction was untestable offline.
    const provider = new FakeSplunkProvider()
    // Inside the synthetic estate's own domain (2026-08-02 onwards). A window
    // outside it is a different case with a different meaning — the fake returns
    // no rows for a period the estate has no data in — and using one here would
    // make this test pass for the wrong reason.
    const search = guardedSearch(
      'search index=endpoint sourcetype=acme:process host_name="host-999" | stats count',
      budget(),
      { status: "ALLOW", reasons: [] },
      searchWindow("2026-08-10T00:00:00.000Z", "2026-08-10T01:00:00.000Z"),
    )

    return provider.runAggregateSearch(search).then((result) => {
      assert.deepEqual(result.rows, [{ count: 0 }], "a summary row must come back even when the total is zero")
      assert.equal(result.meta.totalEvents, 0)
      assert.equal(result.meta.returnedRows, 1)
      // `complete`, not `no-data`: the run finished and one row reported the zero.
      // This is the exact pair that TW-07's outcome-only rule mis-read.
      assert.equal(result.meta.outcome, "complete")
    })
  })

  it("answers the RAW path from the run too, not from the budget's cap", () => {
    // The same fix on the sibling path, which had been left behind. The fake
    // derived the evidence outcome from `returned` — the list AFTER the cap —
    // while `totalEvents` beside it counted the run. With either cap at 0 the
    // two disagree on every match, and the old reading called an estate full of
    // matching events `no-data`. `| head 0` is what `query-guard.ts` renders for
    // a zero-sample budget, so this is the composed query a real caller would
    // have executed rather than a shape invented here.
    const provider = new FakeSplunkProvider()
    const search = guardedSearch(
      "search index=endpoint sourcetype=acme:process | head 0",
      budget({ maxEvidenceSamples: 0, maxRawEvents: 0 }),
      { status: "ALLOW", reasons: [] },
      searchWindow("2026-08-10T00:00:00.000Z", "2026-08-10T01:00:00.000Z"),
    )

    return provider.runEvidenceSearch(search).then((result) => {
      assert.equal(result.meta.returnedRows, 0)
      assert.deepEqual(result.events, [])
      assert.ok(
        result.meta.totalEvents > 0,
        "the fixture estate must have matching events, or this test would pass for the wrong reason",
      )
      // The cap is OURS; `no-data` is a claim about the estate.
      assert.equal(result.meta.outcome, "complete")
    })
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
