/**
 * The scripted estate, exercised end to end.
 *
 * This is the reference example for tests that need a specific search result
 * rather than the whole synthetic estate: a controller, a scripted planner, a
 * `ScriptedSplunkProvider`, and assertions on both the verdict and the SPL
 * the pipeline built.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { HuntController } from "../../src/threat-hunting/autonomy/hunt-controller.ts"
import type { HuntAction } from "../../src/threat-hunting/autonomy/actions.ts"
import { DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import { RecordingPlanner } from "../support/recording-planner.ts"
import { FakeHuntPlanner } from "../support/scripted-planner.ts"
import { ScriptedSplunkProvider, type ScriptedReply } from "../support/scripted-splunk-provider.ts"
import {
  WEB_NOW,
  WEB_SCAN_HYPOTHESIS_ID,
  WEB_SCAN_THREAT,
  webEstate,
  webKnowledge,
} from "../support/web-estate.ts"

const WEEK = 7 * 24 * 60 * 60
const OUTLIER = "203.0.113.7"

/** One source far above its peers; the rest look alike. */
const BY_SOURCE: ScriptedReply = {
  match: /\| stats count by src_ip/,
  rows: [
    { src_ip: OUTLIER, count: 21_000 },
    { src_ip: "10.0.0.5", count: 320 },
    { src_ip: "10.0.0.6", count: 300 },
    { src_ip: "10.0.0.7", count: 290 },
    { src_ip: "10.0.0.8", count: 280 },
    { src_ip: "10.0.0.9", count: 270 },
  ],
}

/** Raw requests from the outlier, two of them to administrative paths. */
/** The same source asks for far more different paths than its peers. */
const BY_BREADTH: ScriptedReply = {
  match: /\| stats dc\(uri_path\) as count by src_ip/,
  rows: [
    { src_ip: OUTLIER, count: 180 },
    { src_ip: "10.0.0.5", count: 6 },
    { src_ip: "10.0.0.6", count: 5 },
    { src_ip: "10.0.0.7", count: 5 },
    { src_ip: "10.0.0.8", count: 4 },
    { src_ip: "10.0.0.9", count: 4 },
  ],
}

const OUTLIER_EVENTS: ScriptedReply = {
  match: /src_ip="203\.0\.113\.7".*\| head/,
  events: [
    "/app/administrator/index.php",
    "/admin/login",
    "/app/index.php/component/search/",
    "/app/images/logo.png",
    "/app/index.php?option=com_users",
    "/robots.txt",
  ].map((uri_path) => ({
    src_ip: OUTLIER,
    dest_ip: "10.0.0.40",
    uri_path,
    method: "GET",
    user_agent: "Mozilla/5.0",
    site: "shop.example.test",
  })),
}

const SCRIPT: readonly HuntAction[] = [
  {
    type: "VERIFY_TELEMETRY",
    hypothesisId: WEB_SCAN_HYPOTHESIS_ID,
    concepts: ["http request"],
    reason: "confirm the estate carries HTTP request telemetry",
  },
  {
    type: "RUN_AGGREGATE_SEARCH",
    hypothesisId: WEB_SCAN_HYPOTHESIS_ID,
    objective: "rank request sources by volume",
    concepts: ["http request"],
    desiredTimeRangeSeconds: WEEK,
    groupBy: ["source"],
    reason: "find the source that stands out from its population",
  },
  {
    type: "RUN_AGGREGATE_SEARCH",
    hypothesisId: WEB_SCAN_HYPOTHESIS_ID,
    objective: "rank request sources by how many different paths they ask for",
    concepts: ["http request"],
    desiredTimeRangeSeconds: WEEK,
    groupBy: ["source"],
    measure: "distinct",
    measureField: "uri_path",
    reason: "the brief claims breadth as well as volume",
  },
  {
    type: "RUN_EVIDENCE_SEARCH",
    hypothesisId: WEB_SCAN_HYPOTHESIS_ID,
    objective: "retrieve raw requests from the outlier source",
    candidateEntityIds: [`src_ip:${OUTLIER}`],
    desiredTimeRangeSeconds: WEEK,
    maxSamplesRequested: 10,
    reason: "inspect the outlier",
  },
  {
    type: "CONCLUDE_HUNT",
    hypothesisId: WEB_SCAN_HYPOTHESIS_ID,
    conclusion: "supported",
    reason: "the analyzer found reconnaissance paths in the raw evidence",
  },
]

function run(replies: readonly ScriptedReply[], script: readonly HuntAction[] = SCRIPT) {
  const splunk = new ScriptedSplunkProvider(webEstate(), replies)
  const planner = new RecordingPlanner(new FakeHuntPlanner(script))
  const controller = new HuntController({
    knowledge: webKnowledge(),
    splunk,
    planner,
    queryBudget: DEFAULT_HUNT_BUDGET,
    now: WEB_NOW,
  })
  return { splunk, planner, controller, outcome: controller.run(WEB_SCAN_THREAT) }
}

describe("a hunt over the scripted web estate", () => {
  it("maps the brief to the HTTP sourcetype and reaches a supported verdict", async () => {
    const { splunk, outcome } = run([BY_SOURCE, BY_BREADTH, OUTLIER_EVENTS])
    const result = await outcome

    assert.equal(result.termination, "concluded")
    assert.equal(result.finalStatus, "supported")
    assert.equal(result.hypotheses[0]?.id, WEB_SCAN_HYPOTHESIS_ID)

    const aggregate = splunk.seen.find((spl) => spl.includes("| stats count"))
    assert.match(aggregate ?? "", /^search index=web sourcetype=web:access /)
    assert.match(aggregate ?? "", /\| stats count by src_ip \| eventstats count as population_size median\(count\) as population_median sum\(count\) as population_total \| sort - count$/)

    const evidence = splunk.seen.find((spl) => spl.includes("| head"))
    assert.match(evidence ?? "", /src_ip="203\.0\.113\.7"/)
    assert.match(evidence ?? "", /\| dedup uri_path \| head \d+$/)
  })

  it("ranks the outlier first and tells the planner how far it stands out", async () => {
    const { planner, controller, outcome } = run([BY_SOURCE, BY_BREADTH, OUTLIER_EVENTS])
    await outcome

    const aggregate = controller.queryLedger.all().find((record) => record.stage === "AGGREGATION")
    assert.equal(aggregate?.executionStatus, "ok")
    assert.equal(aggregate?.resultSummary?.returnedRows, 6)

    // The state shown on the turn after the aggregate carries the ranking.
    const afterAggregate = planner.states.find((state) => state.evidence.candidateEntities.length > 0)
    const first = afterAggregate?.evidence.candidateEntities[0]
    assert.equal(first?.id, `src_ip:${OUTLIER}`)
    assert.equal(first?.standing?.isLargest, true)
    // 21,000 against a median of 295 (the mean of 290 and 300).
    assert.equal(first?.standing?.ratioToMedian, 71.19)
    assert.equal(first?.standing?.distinctValues, 6)
  })

  it("does not call an unanswered search a negative finding", async () => {
    // No reply matches, so every search returns nothing.
    const { outcome } = run([], SCRIPT.slice(0, 2).concat({
      type: "CONCLUDE_HUNT",
      hypothesisId: WEB_SCAN_HYPOTHESIS_ID,
      conclusion: "inconclusive",
      reason: "the aggregate surfaced no candidate",
    }))
    const result = await outcome

    assert.equal(result.termination, "concluded")
    assert.equal(result.finalStatus, "inconclusive")
  })
})
