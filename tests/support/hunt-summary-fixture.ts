/**
 * A hand-written hunt summary with a proposed finding, and a way to put it on
 * a run's trace the way the hunt runner does.
 *
 * Numbers: the entity sent 412 of the 426 requests one search counted and 412
 * different form values in another; only two sources were ranked, so neither
 * search has a ratio to a median.
 */

import type { HuntSummary } from "../../src/threat-hunting/autonomy/hunt-summary.ts"
import { HuntEventStore } from "../../src/threat-hunting/runtime/event-store.ts"
import type { JsonValue } from "../../src/types/json.ts"

const WINDOW = { earliest: "2026-08-10T00:00:00.000Z", latest: "2026-08-11T00:00:00.000Z" }

export function summaryWithFinding(): HuntSummary {
  return {
    verdict: {
      status: "inconclusive",
      termination: "concluded",
      detail: "the planner proposed a finding; the evidence rules did not carry `supported`",
      analyzerReason: "Only two sources were ranked, which is too few to stand out from.",
    },
    finding: {
      entityId: "src_ip:203.0.113.7",
      field: "src_ip",
      value: "203.0.113.7",
      conclusion: "supported",
      carriedByEvidence: false,
      statement: "One source sent every login request with a different password.",
      measurements: [
        { searchId: "s2", source: "web/web:access", question: 'count by src_ip within uri_path="/login"', window: WINDOW, value: 412, population: 2, shareOfTotal: 0.97 },
        { searchId: "s3", source: "web/web:access", question: 'distinct form_data by src_ip within uri_path="/login"', window: WINDOW, value: 412, population: 2, shareOfTotal: 0.96 },
      ],
    },
    statistics: {
      plannerTurns: 7,
      refusedActions: 1,
      plannerFailures: 0,
      searches: { timeProfile: 4, aggregate: 3, evidence: 1, failed: 0, notRun: 0 },
      eventsCounted: 24_498,
      rawEventsRead: 10,
      sources: ["web/web:access"],
      covered: WINDOW,
    },
    traced: {
      peaks: [{ source: "http request", start: "2026-08-10T00:00:00.000Z", count: 23_000, ratioToMedian: 46, covered: true }],
      searches: [
        { id: "s1", kind: "aggregate", source: "web/web:access", question: "count by uri_path", window: WINDOW, status: "ok", events: 23_646, rows: 10 },
        { id: "s2", kind: "aggregate", source: "web/web:access", question: 'count by src_ip within uri_path="/login"', window: WINDOW, status: "ok", events: 426, rows: 2 },
        { id: "s3", kind: "aggregate", source: "web/web:access", question: 'distinct form_data by src_ip within uri_path="/login"', window: WINDOW, status: "ok", events: 426, rows: 2 },
        { id: "s4", kind: "evidence", source: "web/web:access", question: 'raw events within src_ip="203.0.113.7"', window: WINDOW, status: "ok", events: 412, rows: 10 },
      ],
      observations: [{ entityId: "uri_path:/login", dimension: "volume", ratioToMedian: 213, population: 12 }],
      entities: [{ entityId: "src_ip:203.0.113.7", count: 412, shareOfTotal: 0.97 }],
      evidence: [{ id: "ev-0", stance: "neutral", confidence: 0.35, finding: "The 10 raw event(s) retrieved are a capped sample." }],
    },
    open: ["the brief claims volume, which no aggregate over a population of five or more has measured"],
  }
}

/** Writes the summary on the run's trace as `hunt-run.ts` does: one `summary` line carrying it as data. */
export function appendSummary(stateRoot: string, runId: string, summary: HuntSummary, at: string): void {
  new HuntEventStore(stateRoot).append(runId, {
    type: "run.summarized",
    at,
    payload: { kind: "summary", summary: summary as unknown as JsonValue, line: "summary       hand-written for a test" },
  })
}
