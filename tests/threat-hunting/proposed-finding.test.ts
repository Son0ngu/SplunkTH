/**
 * A conclusion about one entity, and the summary of a hunt.
 *
 * The planner may name the entity its conclusion is about and cite the
 * searches that measured it. It writes no number: every number in the finding
 * is read from the cited searches. Where the evidence rules cannot rank (too
 * few peers) the planner may so propose `supported`; the hunt's status stays
 * what the rules carry, and a person decides on the proposal.
 *
 * Fixture: three sources send POST requests. One sends 412 of them with 412
 * different form values; the others send 14 and 3. Three sources are fewer
 * than the five a ranking needs, so no outlier observation exists.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { validateAction } from "../../src/threat-hunting/autonomy/action-validator.ts"
import { actionFingerprint, type HuntAction } from "../../src/threat-hunting/autonomy/actions.ts"
import { HuntController } from "../../src/threat-hunting/autonomy/hunt-controller.ts"
import { summaryLines } from "../../src/threat-hunting/autonomy/hunt-summary.ts"
import { decodeAction } from "../../src/threat-hunting/autonomy/model/decode.ts"
import { actionJsonSchema } from "../../src/threat-hunting/autonomy/model/schema.ts"
import { DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import { RecordingPlanner } from "../support/recording-planner.ts"
import { FakeHuntPlanner } from "../support/scripted-planner.ts"
import { ScriptedSplunkProvider, type ScriptedEstate, type ScriptedReply } from "../support/scripted-splunk-provider.ts"
import {
  WEB_ESTATE_WINDOW,
  WEB_NOW,
  WEB_SCAN_HYPOTHESIS_ID,
  WEB_SCAN_THREAT,
  WEB_SOURCETYPE,
  webEstate,
  webKnowledge,
} from "../support/web-estate.ts"

const WEEK = 7 * 24 * 60 * 60
const H = WEB_SCAN_HYPOTHESIS_ID
const ACTOR = "203.0.113.7"
const ACTOR_ID = `src_ip:${ACTOR}`
const POST = "method:POST"

function estate(): ScriptedEstate {
  const base = webEstate()
  return {
    ...base,
    fields: [
      ...base.fields,
      { name: "form_data", type: "string", coverage: 1, sampleValues: ["observed"], sourcetype: WEB_SOURCETYPE, verifiedAt: WEB_ESTATE_WINDOW.latest },
    ],
  }
}

const rows = (field: string, values: readonly (readonly [string, number])[]) => values.map(([value, count]) => ({ [field]: value, count }))
const BY_METHOD: ScriptedReply = { match: /\| stats count by method/, rows: rows("method", [["GET", 9_000], ["POST", 429]]) }
const POSTS: ScriptedReply = { match: /method="POST".*\| stats count by src_ip/, rows: rows("src_ip", [[ACTOR, 412], ["198.51.100.4", 14], ["10.0.0.5", 3]]) }
const FORMS: ScriptedReply = { match: /method="POST".*\| stats dc\(form_data\) as count by src_ip/, rows: rows("src_ip", [[ACTOR, 412], ["198.51.100.4", 14], ["10.0.0.5", 1]]) }
const EVENTS: ScriptedReply = {
  match: /src_ip="203\.0\.113\.7".*\| head/,
  events: Array.from({ length: 10 }, (_, index) => ({ src_ip: ACTOR, dest_ip: "10.0.0.40", uri_path: "/login", method: "POST", user_agent: "client/1.0", site: "shop.example.test", form_data: `f${index}` })),
}
const REPLIES = [FORMS, POSTS, BY_METHOD, EVENTS]

const VERIFY: HuntAction = { type: "VERIFY_TELEMETRY", hypothesisId: H, concepts: ["http request"], reason: "confirm HTTP telemetry" }
const aggregate = (patch: Partial<Extract<HuntAction, { type: "RUN_AGGREGATE_SEARCH" }>>): HuntAction => ({
  type: "RUN_AGGREGATE_SEARCH", hypothesisId: H, objective: "rank", concepts: ["http request"], desiredTimeRangeSeconds: WEEK, groupBy: ["src_ip"], reason: "rank", ...patch,
})
const METHODS = aggregate({ groupBy: ["method"] })
const COUNT_IN_POST = aggregate({ candidateEntityIds: [POST] })
const FORMS_IN_POST = aggregate({ candidateEntityIds: [POST], measure: "distinct", measureField: "form_data" })
const READ: HuntAction = { type: "RUN_EVIDENCE_SEARCH", hypothesisId: H, objective: "read", candidateEntityIds: [ACTOR_ID], desiredTimeRangeSeconds: WEEK, maxSamplesRequested: 10, reason: "read what it sent" }
const conclude = (patch: Partial<Extract<HuntAction, { type: "CONCLUDE_HUNT" }>>): HuntAction => ({
  type: "CONCLUDE_HUNT", hypothesisId: H, conclusion: "supported", reason: "one source sends every request with a different form value", ...patch,
})
const INCONCLUSIVE = conclude({ conclusion: "inconclusive", reason: "not carried" })
// s1 methods, s2 count inside POST, s3 distinct forms inside POST, s4 the raw events.
const INVESTIGATION = [VERIFY, METHODS, COUNT_IN_POST, FORMS_IN_POST, READ]

function hunt(script: readonly HuntAction[], replies: readonly ScriptedReply[] = REPLIES) {
  const splunk = new ScriptedSplunkProvider(estate(), replies)
  const planner = new RecordingPlanner(new FakeHuntPlanner(script))
  const controller = new HuntController({
    knowledge: webKnowledge(), splunk, planner, queryBudget: DEFAULT_HUNT_BUDGET, estateSources: true, now: WEB_NOW,
    huntBudget: { maxPlannerTurns: 12, maxHypotheses: 3, maxKnowledgeLookups: 4, maxTelemetryVerifications: 4, maxAggregateSearches: 6, maxEvidenceSearches: 3, maxTotalQueries: 9, maxRefinements: 3, maxRepeatedActions: 2, maxInvalidActions: 3, maxActivityProfileSearches: 0, maxPlannerFailures: 2 },
  })
  return { planner, controller, outcome: controller.run(WEB_SCAN_THREAT) }
}

describe("a conclusion about one entity", () => {
  it("shows the planner its searches under the ids a conclusion cites", async () => {
    const { planner, outcome } = hunt([...INVESTIGATION, INCONCLUSIVE])
    await outcome
    const searches = planner.states.at(-1)?.evidence.searches ?? []
    assert.deepEqual(searches.map((search) => [search.id, search.kind, search.question]), [
      ["s1", "aggregate", "count by method"],
      ["s2", "aggregate", 'count by src_ip within method="POST"'],
      ["s3", "aggregate", 'distinct form_data by src_ip within method="POST"'],
      ["s4", "evidence", `raw events within src_ip="${ACTOR}"`],
    ])
    assert.equal(searches[1]?.source, "web/web:access")
    assert.equal(searches[1]?.events, 429)
  })

  it("is a proposal where peers are too few to rank: recorded, with the status the rules carry", async () => {
    const { outcome } = hunt([...INVESTIGATION, conclude({ entityId: ACTOR_ID, measurementIds: ["s2", "s3", "s4"] })])
    const result = await outcome
    assert.equal(result.termination, "concluded")
    assert.equal(result.finalStatus, "inconclusive")
    assert.match(result.terminationDetail, /proposed `supported` on src_ip:203\.0\.113\.7 from 3 recorded measurement\(s\); the evidence rules do not carry it, so a person decides/)
    const finding = result.summary.findings?.[0]
    assert.equal(finding?.entityId, ACTOR_ID)
    assert.equal(finding?.conclusion, "supported")
    assert.equal(finding?.carriedByEvidence, false)
    assert.equal(finding?.statement, "one source sends every request with a different form value")
  })

  it("reads every number from the cited searches, none from the planner", async () => {
    const { outcome } = hunt([...INVESTIGATION, conclude({ entityId: ACTOR_ID, measurementIds: ["s2", "s3", "s4"] })])
    const measurements = (await outcome).summary.findings?.[0]?.measurements ?? []
    // 412 requests and 412 different form values inside POST; 10 raw events read.
    assert.deepEqual(measurements.map((measurement) => [measurement.searchId, measurement.question, measurement.value]), [
      ["s2", 'count by src_ip within method="POST"', 412],
      ["s3", 'distinct form_data by src_ip within method="POST"', 412],
      ["s4", `raw events within src_ip="${ACTOR}"`, 10],
    ])
    assert.equal(measurements[0]?.population, 3)
    // 412 of the 429 POST requests.
    assert.equal(measurements[0]?.shareOfTotal, 0.9604)
  })

  it("refuses a search that did not measure the entity, and says which did", async () => {
    const { planner, outcome } = hunt([...INVESTIGATION, conclude({ entityId: ACTOR_ID, measurementIds: ["s1", "s2"] }), INCONCLUSIVE])
    const result = await outcome
    assert.equal(result.summary.findings?.[0], undefined)
    assert.match(
      planner.states.at(-1)?.rejectedConclusions[0]?.reason ?? "",
      /search\(es\) s1 did not measure `src_ip:203\.0\.113\.7`\. The searches that did: s2, s3, s4/,
    )
  })

  it("refuses `supported` on an entity whose raw events were not read", async () => {
    const { planner, outcome } = hunt([VERIFY, METHODS, COUNT_IN_POST, conclude({ entityId: ACTOR_ID, measurementIds: ["s2"] }), INCONCLUSIVE])
    const result = await outcome
    assert.equal(result.summary.findings?.[0], undefined)
    assert.match(planner.states.at(-1)?.rejectedConclusions[0]?.reason ?? "", /no evidence-ledger entry has a `supporting` stance/)
  })

  it("refuses an entity no search measured", async () => {
    const { controller, outcome } = hunt([...INVESTIGATION, conclude({ entityId: "src_ip:192.0.2.99", measurementIds: ["s2"] }), INCONCLUSIVE])
    await outcome
    const refused = controller.plannerLedger.all().find((record) => record.chosenAction?.type === "CONCLUDE_HUNT" && !record.validation.accepted)
    assert.ok(refused?.validation.violations.some((violation) => violation.code === "unknown-entity" && violation.field === "entityId"))
  })

  it("names the entity on an honest `inconclusive` too", async () => {
    const { outcome } = hunt([...INVESTIGATION, conclude({ conclusion: "inconclusive", entityId: ACTOR_ID, measurementIds: ["s3"] })])
    const result = await outcome
    assert.equal(result.finalStatus, "inconclusive")
    assert.equal(result.summary.findings?.[0]?.conclusion, "inconclusive")
    assert.deepEqual(result.summary.findings?.[0]?.measurements.map((measurement) => measurement.value), [412])
  })

  it("is carried by the evidence when the rules support that entity", async () => {
    const peers = [5, 6, 7, 8, 9].map((host) => `10.0.0.${host}`)
    const volume: ScriptedReply = { match: /\| stats count by src_ip/, rows: rows("src_ip", [[ACTOR, 21_000], ...peers.map((peer) => [peer, 300] as const)]) }
    const breadth: ScriptedReply = { match: /\| stats dc\(uri_path\) as count by src_ip/, rows: rows("src_ip", [[ACTOR, 160], ...peers.map((peer) => [peer, 5] as const)]) }
    const { outcome } = hunt(
      [VERIFY, aggregate({}), aggregate({ measure: "distinct", measureField: "uri_path" }), READ, conclude({ entityId: ACTOR_ID, measurementIds: ["s1", "s2", "s3"] })],
      [breadth, volume, EVENTS],
    )
    const result = await outcome
    assert.equal(result.finalStatus, "supported")
    assert.equal(result.summary.findings?.[0]?.carriedByEvidence, true)
    assert.match(result.terminationDetail, /concluded `supported` on src_ip:203\.0\.113\.7/)
    // 21,000 against a median of 300.
    assert.equal(result.summary.findings?.[0]?.measurements[0]?.ratioToMedian, 70)
  })

  it("takes the entity and its searches together or not at all", () => {
    const whole = conclude({ entityId: ACTOR_ID, measurementIds: ["s2"] })
    assert.equal(validateAction(whole).ok, true)
    assert.equal(decodeAction(JSON.stringify(whole)).ok, true)
    for (const broken of [{ entityId: ACTOR_ID }, { measurementIds: ["s2"] }, { entityId: ACTOR_ID, measurementIds: [] }, { entityId: ACTOR_ID, measurementIds: ["412"] }, { entityId: "", measurementIds: ["s2"] }]) {
      assert.equal(validateAction({ ...INCONCLUSIVE, ...broken }).ok, false, JSON.stringify(broken))
    }
    assert.notEqual(actionFingerprint(conclude({})), actionFingerprint(whole))
  })

  it("offers the entity and the search ids in the schema only once there is something to name", async () => {
    const { planner, outcome } = hunt([...INVESTIGATION, INCONCLUSIVE])
    await outcome
    const concluding = (state: (typeof planner.states)[number]) =>
      (actionJsonSchema(state) as { anyOf: { properties: Record<string, any> }[] }).anyOf.find((entry) => entry.properties["type"]?.const === "CONCLUDE_HUNT")
    assert.equal(concluding(planner.states[0]!)?.properties["entityId"], undefined)
    const last = concluding(planner.states.at(-1)!)
    assert.ok(last?.properties["entityId"].enum.includes(ACTOR_ID))
    assert.deepEqual(last?.properties["measurementIds"].items.enum, ["s1", "s2", "s3", "s4"])
  })
})

describe("the summary of a hunt", () => {
  it("counts what was searched and read, from the hunt's own records", async () => {
    const { outcome } = hunt([...INVESTIGATION, INCONCLUSIVE])
    const summary = (await outcome).summary
    assert.deepEqual(summary.statistics.searches, { timeProfile: 0, samples: 0, aggregate: 3, evidence: 1, failed: 0, notRun: 0 })
    // 9,429 by method, then 429 and 427 inside POST.
    assert.equal(summary.statistics.eventsCounted, 9_429 + 429 + 427)
    assert.equal(summary.statistics.rawEventsRead, 10)
    assert.deepEqual(summary.statistics.sources, ["web/web:access"])
    assert.equal(summary.statistics.plannerTurns, 6)
    assert.equal(summary.statistics.refusedActions, 0)
    assert.equal(summary.verdict.status, "inconclusive")
    assert.deepEqual(summary.traced.searches.map((search) => search.id), ["s1", "s2", "s3", "s4"])
    assert.equal(summary.traced.evidence.length, 1)
    assert.ok(summary.traced.entities.some((entity) => entity.entityId === ACTOR_ID && entity.count === 412))
  })

  it("lists what was not established, and a refused action is counted", async () => {
    // Volume was ranked inside POST; breadth never was.
    const { outcome } = hunt([VERIFY, METHODS, COUNT_IN_POST, conclude({}), INCONCLUSIVE])
    const summary = (await outcome).summary
    assert.equal(summary.statistics.refusedActions, 1)
    assert.ok(summary.open.some((line) => line.includes("the brief claims")))
  })

  it("reads as a few plain lines, the proposal marked as the planner's", async () => {
    const { outcome } = hunt([...INVESTIGATION, conclude({ entityId: ACTOR_ID, measurementIds: ["s2", "s3"] })])
    const lines = summaryLines((await outcome).summary)
    assert.match(lines[0] ?? "", /^searched 1 source\(s\) with 3 aggregate and 1 raw-event search\(es\); 10285 event\(s\) counted, 10 raw event\(s\) read/)
    assert.ok(lines.some((line) => line.startsWith("finding proposed by the planner (its judgement of the measurements; a person decides): supported on src_ip:203.0.113.7")))
    // 412 against a median of 14 is 29.43; the line says how few peers that is among.
    assert.ok(lines.some((line) => line === '  s3: 412 in distinct form_data by src_ip within method="POST" on web/web:access, 29.43 times the median across 3 entities'))
  })
})

describe("a conclusion about several entities", () => {
  const OTHER_ID = "src_ip:198.51.100.4"
  it("records a finding per named entity, each with the numbers its own searches measured", async () => {
    const both = conclude({ entityId: ACTOR_ID, measurementIds: ["s2", "s3"], findings: [{ entityId: OTHER_ID, measurementIds: ["s2"] }] })
    const ran = hunt([...INVESTIGATION, both, INCONCLUSIVE])
    const result = await ran.outcome
    assert.deepEqual(result.summary.findings?.map((finding) => finding.entityId), [ACTOR_ID, OTHER_ID])
    assert.deepEqual(result.summary.findings?.[1]?.measurements.map((measurement) => measurement.value), [14])
    assert.ok(summaryLines(result.summary).filter((line) => line.startsWith("finding proposed by the planner")).length === 2)
  })

  it("refuses a finding on an address on the other side of the estate than the brief places the actor", async () => {
    // The brief is about external sources. 10.0.0.5 was ranked beside them, and is one of the estate's own.
    const INSIDE_ID = "src_ip:10.0.0.5"
    const withInsider = conclude({ entityId: ACTOR_ID, measurementIds: ["s2", "s3", "s4"], findings: [{ entityId: INSIDE_ID, measurementIds: ["s2"] }] })
    const alone = conclude({ entityId: ACTOR_ID, measurementIds: ["s2", "s3", "s4"] })
    const { planner, outcome } = hunt([...INVESTIGATION, withInsider, alone])
    const result = await outcome
    assert.equal(
      planner.states.at(-1)?.rejectedConclusions[0]?.reason,
      "`src_ip:10.0.0.5` cannot be the finding: it is an internal address, and the brief describes an external source. Leave it out, and name an entity on the side the brief describes.",
    )
    // The planner is shown the refusal, drops the insider, and its proposal on the outside source is recorded.
    assert.match(planner.states.at(-1)?.recentActions.at(-1)?.outcome ?? "", /^refused: `src_ip:10\.0\.0\.5` cannot be the finding/)
    assert.deepEqual(result.summary.findings?.map((finding) => finding.entityId), [ACTOR_ID])
    // A value that is no address is never judged by the side it is on.
    const withMethod = conclude({ entityId: ACTOR_ID, measurementIds: ["s2", "s3", "s4"], findings: [{ entityId: POST, measurementIds: ["s1"] }] })
    assert.deepEqual((await hunt([...INVESTIGATION, withMethod, INCONCLUSIVE]).outcome).summary.findings?.map((finding) => finding.entityId), [ACTOR_ID, POST])
  })

  it("refuses a conclusion naming an entity no search measured, and a malformed list", async () => {
    const stranger = conclude({ entityId: ACTOR_ID, measurementIds: ["s2"], findings: [{ entityId: "src_ip:10.9.9.9", measurementIds: ["s2"] }] })
    const { controller, outcome } = hunt([...INVESTIGATION, stranger, INCONCLUSIVE])
    await outcome
    const refused = controller.plannerLedger.all().find((record) => record.chosenAction?.type === "CONCLUDE_HUNT" && !record.validation.accepted)
    assert.match(refused?.validation.violations.map((violation) => violation.message).join(" ") ?? "", /`src_ip:10\.9\.9\.9` is not an entity any search of this hunt measured/)
    const malformed = validateAction({ type: "CONCLUDE_HUNT", hypothesisId: H, conclusion: "inconclusive", reason: "r", findings: [{ entityId: ACTOR_ID }] })
    assert.equal(malformed.ok, false)
    assert.match(JSON.stringify(malformed), /`findings` is an array of objects/)
    const repeated = validateAction({ type: "CONCLUDE_HUNT", hypothesisId: H, conclusion: "inconclusive", reason: "r", entityId: ACTOR_ID, measurementIds: ["s1"], findings: [{ entityId: ACTOR_ID, measurementIds: ["s2"] }] })
    assert.equal(repeated.ok, false)
    const six = Array.from({ length: 5 }, (_, index) => ({ entityId: `src_ip:10.0.0.${index}`, measurementIds: ["s1"] }))
    assert.equal(validateAction({ type: "CONCLUDE_HUNT", hypothesisId: H, conclusion: "inconclusive", reason: "r", entityId: ACTOR_ID, measurementIds: ["s1"], findings: six }).ok, false)
  })

  it("does not read the same entity's raw events twice: the budget goes to the next entity", async () => {
    const again: HuntAction = { ...READ, desiredTimeRangeSeconds: 24 * 60 * 60, reason: "read it again in a day" }
    const { planner, controller, outcome } = hunt([...INVESTIGATION, again, INCONCLUSIVE])
    await outcome
    const refused = controller.plannerLedger.all().find((record) => record.execution.status === "refused" && /already read/.test(record.execution.detail))
    assert.match(refused?.execution.detail ?? "", /^the raw events of src_ip=203\.0\.113\.7 were already read in query-/)
    assert.equal(controller.queryLedger.all().filter((record) => record.stage === "EVIDENCE").length, 1)
    assert.equal(planner.states.at(-1)?.budgetRemaining.evidenceSearchesRemaining, 2)
  })

  it("reads the same entity again in another source: following a value is how stages are linked", async () => {
    const proxy = (): ScriptedEstate => {
      const base = estate()
      return {
        ...base,
        sourcetypes: [...base.sourcetypes, { name: "proxy:log", index: "web", eventCount: 900, lastSeen: WEB_ESTATE_WINDOW.latest }],
        fields: [...base.fields, ...["src_ip", "url"].map((name) => ({ name, type: "string", coverage: 1, sampleValues: ["observed"], sourcetype: "proxy:log", verifiedAt: WEB_ESTATE_WINDOW.latest }))],
      }
    }
    const elsewhere = { ...READ, concepts: ["proxy:log"], reason: "follow the address into the proxy" } as HuntAction
    const splunk = new ScriptedSplunkProvider(proxy(), REPLIES)
    const controller = new HuntController({
      knowledge: webKnowledge(), splunk, planner: new FakeHuntPlanner([...INVESTIGATION, elsewhere, INCONCLUSIVE]), queryBudget: DEFAULT_HUNT_BUDGET, estateSources: true, now: WEB_NOW,
      huntBudget: { maxPlannerTurns: 12, maxHypotheses: 3, maxKnowledgeLookups: 4, maxTelemetryVerifications: 4, maxAggregateSearches: 6, maxEvidenceSearches: 3, maxTotalQueries: 9, maxRefinements: 3, maxRepeatedActions: 2, maxInvalidActions: 3, maxActivityProfileSearches: 0, maxPlannerFailures: 2 },
    })
    await controller.run(WEB_SCAN_THREAT)
    const reads = controller.queryLedger.all().filter((record) => record.stage === "EVIDENCE").map((record) => record.intent.sourcetypes?.[0])
    assert.deepEqual(reads, [WEB_SOURCETYPE, "proxy:log"])
    assert.ok(!controller.plannerLedger.all().some((record) => /already read/.test(record.execution.detail)))
  })
})
