/**
 * Breadth as a measure, and a verdict that rests on measurement.
 *
 * The case behind these tests is a live web-scanning hunt: the engine had
 * measured one source at sixty times the median with 162 different paths, and
 * still called the hunt inconclusive, because nothing in ten sampled events
 * matched a list of known-bad names. Here the brief claims volume and breadth,
 * both are measured against the population, the raw events are plain, and the
 * analyzer supports the hypothesis from the numbers.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { observationsFrom, populationFilter } from "../../src/threat-hunting/analysis/observations.ts"
import { validateAction } from "../../src/threat-hunting/autonomy/action-validator.ts"
import { actionFingerprint, type HuntAction } from "../../src/threat-hunting/autonomy/actions.ts"
import { HuntController } from "../../src/threat-hunting/autonomy/hunt-controller.ts"
import { decodeAction } from "../../src/threat-hunting/autonomy/model/decode.ts"
import { DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import { entityClauses, termClauses } from "../../src/threat-hunting/planning/spl-optimizer.ts"
import { ThreatInterpreter } from "../../src/threat-hunting/planning/threat-interpreter.ts"
import type { ReducedEvidence } from "../../src/threat-hunting/types/evidence.ts"
import type { QueryIntent } from "../../src/threat-hunting/types/query.ts"
import { derived } from "../../src/threat-hunting/types/provenance.ts"
import { RecordingPlanner } from "../support/recording-planner.ts"
import { FakeHuntPlanner } from "../support/scripted-planner.ts"
import { ScriptedSplunkProvider, type ScriptedReply } from "../support/scripted-splunk-provider.ts"
import { WEB_NOW, WEB_SCAN_HYPOTHESIS_ID, WEB_SCAN_THREAT, webEstate, webKnowledge } from "../support/web-estate.ts"

const WEEK = 7 * 24 * 60 * 60
const OUTLIER = "203.0.113.7"
const H = WEB_SCAN_HYPOTHESIS_ID
const PEERS = [5, 6, 7, 8, 9]

const VOLUME: ScriptedReply = {
  match: /\| stats count by src_ip/,
  rows: [{ src_ip: OUTLIER, count: 21_000 }, ...PEERS.map((host, index) => ({ src_ip: `10.0.0.${host}`, count: 320 - index * 10 }))],
}
const BREADTH: ScriptedReply = {
  match: /\| stats dc\(uri_path\) as count by src_ip/,
  rows: [{ src_ip: OUTLIER, count: 162 }, ...PEERS.map((host, index) => ({ src_ip: `10.0.0.${host}`, count: 6 - (index % 3) }))],
}
/** Raw requests with nothing in them that a list of known-bad names would match. */
const PLAIN_EVENTS: ScriptedReply = {
  match: /src_ip="203\.0\.113\.7".*\| head/,
  events: Array.from({ length: 10 }, (_, index) => ({
    src_ip: OUTLIER, dest_ip: "10.0.0.40", uri_path: `/catalog/item-${index}`, method: "GET", user_agent: "Mozilla/5.0", site: "shop.example.test",
  })),
}

const VERIFY: HuntAction = { type: "VERIFY_TELEMETRY", hypothesisId: H, concepts: ["http request"], reason: "confirm HTTP telemetry" }
const BY_VOLUME: HuntAction = {
  type: "RUN_AGGREGATE_SEARCH", hypothesisId: H, objective: "rank request sources by volume", concepts: ["http request"], desiredTimeRangeSeconds: WEEK, groupBy: ["source"], reason: "who sends the most",
}
const BY_BREADTH: HuntAction = { ...BY_VOLUME, objective: "rank request sources by how many different paths they ask for", measure: "distinct", measureField: "request", reason: "who asks for the most different things" }
const EVIDENCE: HuntAction = {
  type: "RUN_EVIDENCE_SEARCH", hypothesisId: H, objective: "read the outlier's requests", candidateEntityIds: [`src_ip:${OUTLIER}`], desiredTimeRangeSeconds: WEEK, maxSamplesRequested: 10, reason: "let a person read what it sent",
}
const SUPPORTED: HuntAction = { type: "CONCLUDE_HUNT", hypothesisId: H, conclusion: "supported", reason: "measured on every claimed dimension" }
const INCONCLUSIVE: HuntAction = { type: "CONCLUDE_HUNT", hypothesisId: H, conclusion: "inconclusive", reason: "not carried by the evidence" }

function hunt(script: readonly HuntAction[]) {
  const splunk = new ScriptedSplunkProvider(webEstate(), [BREADTH, VOLUME, PLAIN_EVENTS])
  const planner = new RecordingPlanner(new FakeHuntPlanner(script))
  const controller = new HuntController({ knowledge: webKnowledge(), splunk, planner, queryBudget: DEFAULT_HUNT_BUDGET, now: WEB_NOW })
  return { splunk, planner, controller, outcome: controller.run(WEB_SCAN_THREAT) }
}

describe("aggregate shape — distinct", () => {
  it("the controller builds a distinct count through the one query builder", async () => {
    const { splunk, outcome } = hunt([VERIFY, BY_BREADTH, INCONCLUSIVE])
    await outcome
    const spl = splunk.seen.find((entry) => entry.includes("dc("))
    assert.match(spl ?? "", /^search index=web sourcetype=web:access /)
    assert.match(spl ?? "", /\| stats dc\(uri_path\) as count by src_ip \| eventstats count as population_size median\(count\) as population_median sum\(count\) as population_total \| sort - count$/)
  })

  it("a distinct result ranks entities by breadth, in the same standing the planner already reads", async () => {
    const { planner, outcome } = hunt([VERIFY, BY_BREADTH, INCONCLUSIVE])
    await outcome
    const state = planner.states.find((entry) => entry.evidence.candidateEntities.length > 0)
    const first = state?.evidence.candidateEntities[0]
    assert.equal(first?.id, `src_ip:${OUTLIER}`)
    assert.equal(first?.count, 162)
    assert.equal(first?.standing?.isLargest, true)
  })

  it("refuses a measure field the mapping does not expose, without searching", async () => {
    const { splunk, controller, outcome } = hunt([VERIFY, { ...BY_BREADTH, measureField: "nope" } as HuntAction, INCONCLUSIVE])
    await outcome
    assert.equal(splunk.seen.some((entry) => entry.includes("dc(")), false)
    const record = controller.plannerLedger.all().find((entry) => entry.chosenAction?.type === "RUN_AGGREGATE_SEARCH")
    assert.match(record?.execution.detail ?? "", /measured field\(s\) are not exposed by the http request mapping: nope/)
  })

  it("the validator requires a measure field for distinct and refuses one without it", () => {
    const missing = validateAction({ ...BY_BREADTH, measureField: undefined })
    assert.equal(missing.ok, false)
    assert.ok(!missing.ok && missing.violations.some((violation) => violation.code === "missing-field" && violation.field === "measureField"))
    const stray = validateAction({ ...BY_VOLUME, measureField: "request" })
    assert.ok(!stray.ok && stray.violations.some((violation) => violation.code === "wrong-field-type" && violation.field === "measureField"))
    const unknown = validateAction({ ...BY_VOLUME, measure: "median" })
    assert.ok(!unknown.ok && unknown.violations.some((violation) => violation.field === "measure"))
    const injected = validateAction({ ...BY_BREADTH, measureField: "uri_path | delete" })
    assert.ok(!injected.ok && injected.violations.some((violation) => violation.code === "invalid-identifier" && violation.field === "measureField"))
    assert.equal(validateAction(BY_BREADTH).ok, true)
    assert.equal(validateAction({ ...BY_VOLUME, measure: "count" }).ok, true)
  })

  it("the decoder accepts the measure on an aggregate only", () => {
    assert.equal(decodeAction(JSON.stringify(BY_BREADTH)).ok, true)
    assert.equal(decodeAction(JSON.stringify({ ...EVIDENCE, measure: "distinct" })).ok, false)
  })

  it("the same grouping with another measure is another action", () => {
    assert.notEqual(actionFingerprint(BY_VOLUME), actionFingerprint({ ...BY_VOLUME, measure: "distinct", measureField: "request" }))
    assert.equal(actionFingerprint(BY_VOLUME), actionFingerprint({ ...BY_VOLUME, measure: "count" }))
  })
})

describe("measured observations", () => {
  const intent = (patch: Partial<QueryIntent> = {}): QueryIntent => ({
    id: "intent", hypothesisId: H, purpose: "rank", concept: "http request", stage: "AGGREGATION", indexes: ["web"], groupBy: ["src_ip"], requiredFields: ["src_ip"], provenance: derived("test", 1), ...patch,
  })
  const reduced = (population: number): ReducedEvidence => ({
    queryId: "q-1", hypothesisId: H, totalEvents: 22_000, returnedRows: population, timeRangeSeconds: WEEK, outcome: "complete" as ReducedEvidence["outcome"],
    topValues: [], distributions: [], representativeSamples: [], warnings: [],
    reduction: { inputRows: population, outputTopValues: 0, samplesKept: 0, samplesDropped: 0 },
    entities: [
      { field: "src_ip", value: OUTLIER, count: 21_000, standing: { ratioToMedian: 71.19, shareOfTotal: 0.93, distinctValues: population, isLargest: true } },
      { field: "src_ip", value: "10.0.0.5", count: 320, standing: { ratioToMedian: 1.08, shareOfTotal: 0.01, distinctValues: population, isLargest: false } },
    ],
  })

  it("a count over the population yields a volume observation for the outlier only", () => {
    assert.deepEqual(observationsFrom(reduced(6), intent()), [
      { dimension: "volume", field: "src_ip", value: OUTLIER, measure: 21_000, ratioToMedian: 71.19, population: 6, queryId: "q-1" },
    ])
  })

  it("a distinct count yields a breadth observation", () => {
    const observations = observationsFrom(reduced(6), intent({ aggregate: { kind: "distinct", field: "uri_path" } }))
    assert.deepEqual(observations.map((observation) => observation.dimension), ["breadth"])
  })

  it("a narrowed aggregate, a two-field grouping and a tiny population say nothing about peers", () => {
    assert.deepEqual(observationsFrom(reduced(6), intent({ entities: [{ field: "src_ip", value: OUTLIER }] })), [])
    assert.deepEqual(observationsFrom(reduced(6), intent({ groupBy: ["src_ip", "uri_path"] })), [])
    assert.deepEqual(observationsFrom(reduced(4), intent()), [])
    assert.deepEqual(observationsFrom(reduced(6), intent({ stage: "EVIDENCE" })), [])
  })

  it("words a filter as the search is built: values of one field, and literals of one origin, are alternatives", () => {
    const narrowed = intent({
      entities: [{ field: "uri_path", value: "/a" }, { field: "uri_path", value: "/b" }, { field: "method", value: "POST" }],
      terms: [{ origin: "observable", value: "x" }, { origin: "observable", value: "y" }, { origin: "marker", value: "z" }],
      exclude: [{ field: "src_ip", value: "10.0.0.5" }, { field: "src_ip", value: "10.0.0.6" }],
    })
    // What the search asks, from the one query builder.
    assert.deepEqual(entityClauses(narrowed.entities), ['(uri_path="/a" OR uri_path="/b")', 'method="POST"'])
    assert.deepEqual(termClauses(narrowed.terms), ['("x" OR "y")', '"z"'])
    // What a person and the planner are told it asked: an event with either literal matches, so "and" would overstate it.
    assert.equal(
      populationFilter(narrowed),
      '(uri_path="/a" or uri_path="/b") and method="POST" and ("x" or "y") and "z" and not src_ip="10.0.0.5" and not src_ip="10.0.0.6"',
    )
    assert.equal(populationFilter(intent({ terms: [{ origin: "observable", value: "x" }] })), '"x"')
    assert.equal(populationFilter(intent()), "")
  })
})

describe("the measured verdict", () => {
  const interpreter = new ThreatInterpreter()

  it("the scanning brief claims breadth and volume; a brief without such words claims nothing", () => {
    assert.deepEqual(interpreter.interpret(WEB_SCAN_THREAT).claimedDimensions, ["breadth", "volume"])
    const other = interpreter.interpret({ id: "ps", kind: "idea", title: "Encoded PowerShell download", text: "powershell.exe downloads a payload with an encoded command line." })
    assert.deepEqual(other.claimedDimensions, [])
  })

  it("supports a source measured as an outlier on volume and on breadth once its raw events were read", async () => {
    const { controller, outcome } = hunt([VERIFY, BY_VOLUME, BY_BREADTH, EVIDENCE, SUPPORTED])
    const result = await outcome
    assert.equal(result.finalStatus, "supported")
    assert.equal(result.termination, "concluded")
    const entry = controller.evidenceLedger.all()[0]
    assert.equal(entry?.stance, "supporting")
    assert.equal(entry?.confidence, 0.6)
    assert.match(entry?.finding ?? "", /population outlier on breadth and volume/)
    assert.match(entry?.finding ?? "", /volume 68\.85 times the median across 6 entities/)
  })

  it("does not support from volume alone, and says what is still to measure", async () => {
    const { controller, outcome } = hunt([VERIFY, BY_VOLUME, EVIDENCE, SUPPORTED, INCONCLUSIVE])
    const result = await outcome
    assert.notEqual(result.finalStatus, "supported")
    const entry = controller.evidenceLedger.all()[0]
    assert.equal(entry?.stance, "neutral")
    assert.match(entry?.finding ?? "", /capped sample/)
    const refusedConclusion = controller.plannerLedger.all().find((record) => record.chosenAction?.type === "CONCLUDE_HUNT" && !record.validation.accepted)
    assert.notEqual(refusedConclusion, undefined, "the planner may not conclude supported on its own word")
  })

  it("tells the planner which entities are measured, and what the last verdict still lacks", async () => {
    const { planner, outcome } = hunt([VERIFY, BY_VOLUME, EVIDENCE, BY_BREADTH, INCONCLUSIVE])
    await outcome
    const afterVolume = planner.states.find((state) => state.evidence.observations.length > 0)
    assert.deepEqual(afterVolume?.evidence.observations, [
      { entityId: `src_ip:${OUTLIER}`, dimension: "volume", ratioToMedian: 68.85, population: 6 },
    ])
    const afterEvidence = planner.states.find((state) => state.evidence.lastVerdictReason !== undefined)
    assert.match(afterEvidence?.evidence.lastVerdictReason ?? "", /still to measure: breadth/)
    const last = planner.states.at(-1)
    assert.deepEqual(last?.evidence.observations.map((observation) => observation.dimension).sort(), ["breadth", "volume"])
  })

  it("keeps a claimed dimension among the open questions until an aggregate over the population measures it", async () => {
    const { planner, outcome } = hunt([VERIFY, BY_VOLUME, BY_BREADTH, INCONCLUSIVE])
    await outcome
    const open = planner.states.map((state) => state.unresolvedQuestions.filter((question) => question.includes("the brief claims")))
    const naming = (questions: readonly string[] | undefined): string[] =>
      (questions ?? []).map((question) => /claims (\w+)/.exec(question)?.[1] ?? "").sort()

    // Before any aggregate: both. After the count: breadth only. After the distinct count: none.
    assert.deepEqual(naming(open[1]), ["breadth", "volume"])
    assert.deepEqual(naming(open[2]), ["breadth"])
    assert.match(open[2]?.[0] ?? "", new RegExp(`^${H}: .*measure "distinct"`))
    assert.deepEqual(naming(open[3]), [])
  })

  it("a narrowed aggregate does not close the question: it says nothing about peers", async () => {
    const narrowed: HuntAction = { ...BY_BREADTH, candidateEntityIds: [`src_ip:${OUTLIER}`] } as HuntAction
    const { planner, outcome } = hunt([VERIFY, BY_VOLUME, narrowed, INCONCLUSIVE])
    await outcome
    assert.ok(planner.states.at(-1)?.unresolvedQuestions.some((question) => question.includes("claims breadth")))
  })
})
