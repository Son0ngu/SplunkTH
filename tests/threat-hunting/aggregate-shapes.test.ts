/**
 * The aggregate shapes that measure more than one thing per search:
 * `profile` (events, the variety of several fields, first and last seen),
 * `describe` (every field of an entity's events) and `max-length`.
 *
 * Fixture: one source sends 21,000 requests over 160 paths with 1 user agent
 * between 08:00 and 09:00; five peers send 300 each over 5 paths with 2 agents.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { describedFields, profileMeasures, profileObservations } from "../../src/threat-hunting/analysis/observations.ts"
import { validateAction } from "../../src/threat-hunting/autonomy/action-validator.ts"
import type { HuntAction } from "../../src/threat-hunting/autonomy/actions.ts"
import { HuntController } from "../../src/threat-hunting/autonomy/hunt-controller.ts"
import { DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import type { QueryIntent } from "../../src/threat-hunting/types/query.ts"
import { derived } from "../../src/threat-hunting/types/provenance.ts"
import { RecordingPlanner } from "../support/recording-planner.ts"
import { FakeHuntPlanner } from "../support/scripted-planner.ts"
import { ScriptedSplunkProvider, type ScriptedReply } from "../support/scripted-splunk-provider.ts"
import { WEB_NOW, WEB_SCAN_HYPOTHESIS_ID, WEB_SCAN_THREAT, webEstate, webKnowledge } from "../support/web-estate.ts"

const WEEK = 7 * 24 * 60 * 60
const H = WEB_SCAN_HYPOTHESIS_ID
const LOUD = "203.0.113.7"
const PEERS = [5, 6, 7, 8, 9].map((host) => `10.0.0.${host}`)
const FIRST = Date.parse("2026-08-24T08:00:00Z") / 1000
const PROFILE_ROWS = [
  { src_ip: LOUD, count: 21_000, dc_1: 160, dc_2: 1, first_seen: FIRST, last_seen: FIRST + 3600 },
  ...PEERS.map((peer) => ({ src_ip: peer, count: 300, dc_1: 5, dc_2: 2, first_seen: FIRST - 86_400, last_seen: FIRST + 86_400 })),
]
const PROFILE: ScriptedReply = { match: /\| stats count dc\(uri_path\) as dc_1 dc\(user_agent\) as dc_2 min\(_time\) as first_seen max\(_time\) as last_seen by src_ip \| eventstats count as population_size median\(count\) as population_median sum\(count\) as population_total median\(dc_1\) as population_median_dc_1 median\(dc_2\) as population_median_dc_2 \| sort - count$/, rows: PROFILE_ROWS }
const DESCRIBE: ScriptedReply = {
  match: /src_ip="203\.0\.113\.7".*\| fieldsummary maxvals=5 \| fields field count distinct_count values$/,
  rows: [
    { field: "dest_ip", count: 21_000, distinct_count: 1, values: JSON.stringify([{ value: "10.0.0.40", count: 21_000 }]) },
    { field: "method", count: 21_000, distinct_count: 2, values: JSON.stringify([{ value: "POST", count: 14_000 }, { value: "GET", count: 7_000 }]) },
    { field: "date_hour", count: 21_000, distinct_count: 1, values: JSON.stringify([{ value: "8", count: 21_000 }]) },
    { field: "broken", count: 5, distinct_count: 1, values: "not json" },
  ],
}
const LENGTHS: ScriptedReply = { match: /\| eval measured_length=len\('uri_path'\) \| stats max\(measured_length\) as count by src_ip \| eventstats count as population_size median\(count\) as population_median sum\(count\) as population_total \| sort - count$/, rows: [{ src_ip: LOUD, count: 4_490 }, ...PEERS.map((peer) => ({ src_ip: peer, count: 40 }))] }

const VERIFY: HuntAction = { type: "VERIFY_TELEMETRY", hypothesisId: H, concepts: ["http request"], reason: "confirm HTTP telemetry" }
const aggregate = (patch: Partial<Extract<HuntAction, { type: "RUN_AGGREGATE_SEARCH" }>>): HuntAction => ({
  type: "RUN_AGGREGATE_SEARCH", hypothesisId: H, objective: "measure", concepts: ["http request"], desiredTimeRangeSeconds: WEEK, groupBy: ["src_ip"], reason: "measure", ...patch,
})
const INCONCLUSIVE: HuntAction = { type: "CONCLUDE_HUNT", hypothesisId: H, conclusion: "inconclusive", reason: "done" }

function hunt(script: readonly HuntAction[]) {
  const splunk = new ScriptedSplunkProvider(webEstate(), [PROFILE, DESCRIBE, LENGTHS])
  const planner = new RecordingPlanner(new FakeHuntPlanner(script))
  const controller = new HuntController({ knowledge: webKnowledge(), splunk, planner, queryBudget: DEFAULT_HUNT_BUDGET, now: WEB_NOW })
  return { splunk, planner, controller, outcome: controller.run(WEB_SCAN_THREAT) }
}
const intent = (patch: Partial<QueryIntent> = {}): QueryIntent => ({
  id: "i", hypothesisId: H, purpose: "p", concept: "http request", stage: "AGGREGATION", indexes: ["web"], groupBy: ["src_ip"], requiredFields: [],
  aggregate: { kind: "profile", fields: ["uri_path", "user_agent"] }, provenance: derived("test", 1), ...patch,
})

describe("a profile aggregate", () => {
  it("measures volume and the variety of each field in one search", async () => {
    const { splunk, planner, outcome } = hunt([VERIFY, aggregate({ measure: "profile", measureFields: ["request", "user_agent"] }), INCONCLUSIVE])
    await outcome
    assert.equal(splunk.seen.length, 1)
    // 21,000 against a median of 300; 160 paths against a median of 5. One agent against a median of 2 is no outlier.
    assert.deepEqual(planner.states.at(-1)?.evidence.observations, [
      { entityId: `src_ip:${LOUD}`, dimension: "volume", ratioToMedian: 70, population: 6 },
      { entityId: `src_ip:${LOUD}`, dimension: "breadth", ratioToMedian: 32, population: 6, measuredField: "uri_path" },
    ])
  })

  it("closes both claimed dimensions, and carries each group's own numbers", async () => {
    const { planner, outcome } = hunt([VERIFY, aggregate({ measure: "profile", measureFields: ["request", "user_agent"] }), INCONCLUSIVE])
    await outcome
    const last = planner.states.at(-1)
    assert.ok(!last?.unresolvedQuestions.some((line) => line.includes("the brief claims")))
    assert.deepEqual(last?.evidence.candidateEntities.find((entity) => entity.id === `src_ip:${LOUD}`)?.measures, {
      "distinct uri_path": 160, "distinct user_agent": 1,
      firstSeen: "2026-08-24T08:00:00.000Z", lastSeen: "2026-08-24T09:00:00.000Z", activeSeconds: 3600,
    })
  })

  it("ranks nothing among fewer than five groups, or when narrowed to the ranked field", () => {
    assert.deepEqual(profileObservations(PROFILE_ROWS.slice(0, 4), intent(), "q"), [])
    assert.deepEqual(profileObservations(PROFILE_ROWS, intent({ entities: [{ field: "src_ip", value: LOUD }] }), "q"), [])
    assert.equal(profileObservations(PROFILE_ROWS, intent({ entities: [{ field: "method", value: "POST" }] }), "q")[0]?.within, 'method="POST"')
    assert.deepEqual(profileMeasures(PROFILE_ROWS[0]!, intent({ aggregate: { kind: "count" } })), {})
  })

  it("refuses a field that is both grouped by and measured, gives the search back, and the hunt goes on", async () => {
    const { splunk, planner, controller, outcome } = hunt([VERIFY, aggregate({ measure: "profile", measureFields: ["source"] }), INCONCLUSIVE])
    const result = await outcome
    assert.equal(result.termination, "concluded")
    assert.equal(splunk.seen.length, 0)
    assert.match(controller.plannerLedger.all()[1]?.execution.detail ?? "", /this search cannot be built: a profile aggregate cannot measure a field it groups by/)
    assert.equal(planner.states.at(-1)?.budgetRemaining.aggregateSearchesRemaining, planner.states[0]?.budgetRemaining.aggregateSearchesRemaining)
  })

  it("needs a group-by field and one to four measured fields", () => {
    assert.equal(validateAction(aggregate({ measure: "profile", measureFields: ["request"] })).ok, true)
    assert.equal(validateAction(aggregate({ measure: "profile" })).ok, false)
    assert.equal(validateAction(aggregate({ measure: "profile", measureFields: ["a", "b", "c", "d", "e"] })).ok, false)
    assert.equal(validateAction(aggregate({ measure: "profile", measureFields: ["request"], groupBy: [] })).ok, false)
    assert.equal(validateAction(aggregate({ measure: "count", measureFields: ["request"] })).ok, false)
    assert.equal(validateAction(aggregate({ measure: "profile", measureFields: ["uri | delete"] })).ok, false)
  })
})

describe("a describe aggregate", () => {
  const steps = [VERIFY, aggregate({ measure: "profile", measureFields: ["request", "user_agent"] }), aggregate({ measure: "describe", groupBy: [], candidateEntityIds: [`src_ip:${LOUD}`] }), INCONCLUSIVE]

  it("returns every field of the entity's events, without the platform's own fields", async () => {
    const { planner, outcome } = hunt(steps)
    const result = await outcome
    assert.deepEqual(planner.states.at(-1)?.evidence.profiles, [
      {
        of: `src_ip="${LOUD}"`, source: "web/web:access",
        fields: [
          { field: "dest_ip", distinct: 1, top: ["10.0.0.40 (21000)"] },
          { field: "method", distinct: 2, top: ["POST (14000)", "GET (7000)"] },
          { field: "broken", distinct: 1, top: [] },
        ],
      },
    ])
    assert.equal(result.summary.traced.profiles?.length, 1)
    assert.equal(result.summary.traced.searches.at(-1)?.question, `every field within src_ip="${LOUD}"`)
  })

  it("makes each leading value a candidate entity the planner can narrow to", async () => {
    const { planner, outcome } = hunt(steps)
    await outcome
    const ids = planner.states.at(-1)?.evidence.candidateEntities.map((entity) => entity.id) ?? []
    for (const id of ["dest_ip:10.0.0.40", "method:POST", "method:GET"]) assert.ok(ids.includes(id), id)
  })

  it("takes entities and no group-by", () => {
    assert.equal(validateAction(aggregate({ measure: "describe", groupBy: [], candidateEntityIds: ["src_ip:x"] })).ok, true)
    assert.equal(validateAction(aggregate({ measure: "describe", groupBy: [] })).ok, false)
    assert.equal(validateAction(aggregate({ measure: "describe", candidateEntityIds: ["src_ip:x"] })).ok, false)
  })

  it("reads a values column that is not the documented JSON as no leading values", () => {
    assert.deepEqual(describedFields([{ field: "f", count: 3, distinct_count: 2, values: "{oops" }, { field: "", count: 1, distinct_count: 1, values: "[]" }, { field: "empty", count: 0, distinct_count: 0, values: "[]" }]), [
      { field: "f", events: 3, distinct: 2, top: [] },
    ])
  })
})

describe("a max-length aggregate", () => {
  it("ranks groups by the longest value of a field, as a length observation", async () => {
    const { planner, outcome } = hunt([VERIFY, aggregate({ measure: "max-length", measureField: "request" }), INCONCLUSIVE])
    await outcome
    // 4,490 characters against a median of 40.
    assert.deepEqual(planner.states.at(-1)?.evidence.observations, [
      { entityId: `src_ip:${LOUD}`, dimension: "length", ratioToMedian: 112.25, population: 6, measuredField: "uri_path" },
    ])
  })

  it("needs the field to measure", () => {
    assert.equal(validateAction(aggregate({ measure: "max-length" })).ok, false)
    assert.equal(validateAction(aggregate({ measure: "max-length", measureField: "request" })).ok, true)
  })
})
