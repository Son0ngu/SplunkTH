/**
 * A summary read back from the trace of a run that never wrote one.
 *
 * Fixture: a trace with one time-profile search, two aggregates (one failed),
 * one raw-event read, a refused action and a planner call without an answer.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { summaryFromTrace } from "../src/threat-hunting/runtime/run-summary.ts"

const TRACE = [
  "threat        t-1 (idea) — A title",
  "mcp-spl       query-spl-intent-time-0-0 — | tstats count where index=web sourcetype=web:access earliest=1000 latest=2000 by _time span=86400s",
  "mcp-query     query-spl-intent-time-0-0 — discovery guard=ALLOW status=pending",
  "mcp-result    query-spl-intent-time-0-0 — status=ok events=900 rows=7 elapsed=10ms",
  "action        turn 1: VERIFY_TELEMETRY — ok; profiled 1 sourcetype(s)",
  "mcp-spl       query-spl-intent-agg-1-1 — search index=web sourcetype=web:access earliest=1000 latest=2000 | stats count by src_ip | sort - count",
  "mcp-query     query-spl-intent-agg-1-1 — aggregation guard=ALLOW status=pending",
  "action        turn 2: RUN_AGGREGATE_SEARCH — ok; aggregate returned 4482 event(s)",
  "mcp-result    query-spl-intent-agg-1-1 — status=ok events=4482 rows=7 elapsed=1111ms",
  "mcp-spl       query-spl-intent-agg-2-2 — search index=web sourcetype=web:access earliest=400 latest=1000 | stats dc(uri_path) as count by src_ip | sort - count",
  "action        turn 3: RUN_AGGREGATE_SEARCH — error; provider error: timeout",
  "mcp-result    query-spl-intent-agg-2-2 — status=error",
  "action        turn 4: (planner call) — refused; planner call did not return an action (provider-error)",
  "action        turn 5: CONCLUDE_HUNT — refused; invalid action (1/4): conclusion-not-justified",
  'mcp-spl       query-spl-intent-ev-3-3 — search index=web sourcetype=web:access src_ip="203.0.113.7" earliest=1000 latest=2000 | fields src_ip uri_path | head 10',
  "action        turn 6: RUN_EVIDENCE_SEARCH — ok; evidence returned 10 event(s)",
  "analysis      ev-0 — neutral confidence=35%; The 10 raw event(s) retrieved are a capped sample.",
  "mcp-result    query-spl-intent-ev-3-3 — status=ok events=10 rows=10 elapsed=2197ms",
  "action        turn 7: CONCLUDE_HUNT — ok; concluded inconclusive",
  "verdict       inconclusive (concluded) — the planner concluded `inconclusive`",
]

describe("a summary read back from a trace", () => {
  it("is nothing for a run without a verdict", () => {
    assert.equal(summaryFromTrace(TRACE.slice(0, -1)), undefined)
    assert.equal(summaryFromTrace([]), undefined)
  })

  it("counts the searches, events and planner turns the trace states", () => {
    const summary = summaryFromTrace(TRACE)
    assert.equal(summary?.basis, "trace")
    assert.deepEqual(summary?.verdict, { status: "inconclusive", termination: "concluded", detail: "the planner concluded `inconclusive`" })
    assert.deepEqual(summary?.statistics.searches, { timeProfile: 1, aggregate: 1, evidence: 1, failed: 1, notRun: 0 })
    assert.equal(summary?.statistics.eventsCounted, 4482)
    assert.equal(summary?.statistics.rawEventsRead, 10)
    assert.deepEqual(summary?.statistics.sources, ["web/web:access"])
    assert.deepEqual(summary?.statistics.covered, { earliest: "1970-01-01T00:16:40.000Z", latest: "1970-01-01T00:33:20.000Z" })
    assert.equal(summary?.statistics.plannerTurns, 7)
    assert.equal(summary?.statistics.refusedActions, 1)
    assert.equal(summary?.statistics.plannerFailures, 1)
  })

  it("lists the planner's searches and the evidence readings, and claims nothing else", () => {
    const summary = summaryFromTrace(TRACE)
    assert.deepEqual(summary?.traced.searches.map((search) => [search.id, search.kind, search.status, search.question, search.events]), [
      ["s1", "aggregate", "ok", "stats count by src_ip | sort - count", 4482],
      ["s2", "aggregate", "error", "stats dc(uri_path) as count by src_ip | sort - count", undefined],
      ["s3", "evidence", "ok", "fields src_ip uri_path | head 10", 10],
    ])
    assert.deepEqual(summary?.traced.evidence, [{ id: "ev-0", stance: "neutral", confidence: 0.35, finding: "The 10 raw event(s) retrieved are a capped sample." }])
    assert.deepEqual(summary?.traced.observations, [])
    assert.deepEqual(summary?.traced.entities, [])
    assert.equal(summary?.finding, undefined)
  })
})
