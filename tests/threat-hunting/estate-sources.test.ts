/**
 * The estate defines what a hunt can ask.
 *
 * With `estateSources` on, every live sourcetype is a telemetry source under
 * its own name and every field its events were seen to carry can be grouped,
 * measured and narrowed on. A value surfaced in one source is followed into
 * another as a literal, and a ranking inside a filter is still a ranking.
 *
 * Fixture: the neutral web estate plus one sourcetype no concept names
 * (`proc:start`, process starts) and two web fields no role names.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { observationsFrom } from "../../src/threat-hunting/analysis/observations.ts"
import { validateAction } from "../../src/threat-hunting/autonomy/action-validator.ts"
import { actionFingerprint, type HuntAction } from "../../src/threat-hunting/autonomy/actions.ts"
import { HuntController } from "../../src/threat-hunting/autonomy/hunt-controller.ts"
import { decodeAction } from "../../src/threat-hunting/autonomy/model/decode.ts"
import { DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import { termClauses } from "../../src/threat-hunting/planning/spl-optimizer.ts"
import { MAX_SOURCE_FIELDS } from "../../src/threat-hunting/planning/telemetry-mapper.ts"
import type { ReducedEvidence } from "../../src/threat-hunting/types/evidence.ts"
import type { QueryIntent } from "../../src/threat-hunting/types/query.ts"
import { derived } from "../../src/threat-hunting/types/provenance.ts"
import { RecordingPlanner } from "../support/recording-planner.ts"
import { FakeHuntPlanner } from "../support/scripted-planner.ts"
import { ScriptedSplunkProvider, type ScriptedEstate, type ScriptedReply } from "../support/scripted-splunk-provider.ts"
import {
  WEB_ESTATE_WINDOW,
  WEB_INDEX,
  WEB_NOW,
  WEB_SCAN_HYPOTHESIS_ID,
  WEB_SCAN_THREAT,
  WEB_SOURCETYPE,
  webEstate,
  webKnowledge,
} from "../support/web-estate.ts"

const WEEK = 7 * 24 * 60 * 60
const H = WEB_SCAN_HYPOTHESIS_ID
const PROC = "proc:start"
const OUTLIER = "203.0.113.7"

function estate(extraWebFields: readonly string[] = ["form_data", "status"]): ScriptedEstate {
  const base = webEstate()
  const field = (name: string, sourcetype: string, coverage = 1) => ({
    name, type: "string", coverage, sampleValues: ["observed"], sourcetype, verifiedAt: WEB_ESTATE_WINDOW.latest,
  })
  return {
    ...base,
    sourcetypes: [...base.sourcetypes, { name: PROC, index: WEB_INDEX, eventCount: 9_000, lastSeen: WEB_ESTATE_WINDOW.latest }],
    fields: [
      ...base.fields,
      ...extraWebFields.map((name) => field(name, WEB_SOURCETYPE)),
      // Added by the platform to every event, and a field nothing was seen in.
      // A field that happens to be called what a role is called.
      field("source", WEB_SOURCETYPE),
      field("date_hour", WEB_SOURCETYPE),
      field("punct", WEB_SOURCETYPE),
      field("never_seen", WEB_SOURCETYPE, 0),
      ...["host", "image", "parent_image", "command_line", "md5"].map((name) => field(name, PROC)),
      field("rarely", PROC, 0.1),
    ],
  }
}

const VERIFY: HuntAction = { type: "VERIFY_TELEMETRY", hypothesisId: H, concepts: ["http request"], reason: "confirm HTTP telemetry" }
const INCONCLUSIVE: HuntAction = { type: "CONCLUDE_HUNT", hypothesisId: H, conclusion: "inconclusive", reason: "not carried" }
const aggregate = (patch: Partial<Extract<HuntAction, { type: "RUN_AGGREGATE_SEARCH" }>>): HuntAction => ({
  type: "RUN_AGGREGATE_SEARCH", hypothesisId: H, objective: "rank", concepts: ["http request"], desiredTimeRangeSeconds: WEEK, groupBy: ["src_ip"], reason: "rank", ...patch,
})
const evidence = (patch: Partial<Extract<HuntAction, { type: "RUN_EVIDENCE_SEARCH" }>>): HuntAction => ({
  type: "RUN_EVIDENCE_SEARCH", hypothesisId: H, objective: "read", candidateEntityIds: [], desiredTimeRangeSeconds: WEEK, maxSamplesRequested: 10, reason: "read", ...patch,
})

const rows = (field: string, values: readonly (readonly [string, number])[]) => values.map(([value, count]) => ({ [field]: value, count }))
const BY_PATH: ScriptedReply = { match: /\| stats count by uri_path/, rows: rows("uri_path", [["/login", 900], ["/uploads/tool.exe", 3], ["/a", 2], ["/b", 2], ["/c", 2]]) }
const BY_METHOD: ScriptedReply = { match: /\| stats count by method/, rows: rows("method", [["GET", 9_000], ["POST", 1_200]]) }
const BY_IMAGE: ScriptedReply = { match: /\| stats count by image/, rows: rows("image", [["tool.exe", 1], ["svc.exe", 400]]) }
const PEERS = [5, 6, 7, 8, 9].map((host) => `10.0.0.${host}`)
const POSTS_BY_SOURCE: ScriptedReply = { match: /method="POST".*\| stats count by src_ip/, rows: rows("src_ip", [[OUTLIER, 1_100], ...PEERS.map((peer) => [peer, 20] as const)]) }
const PASSWORDS_BY_SOURCE: ScriptedReply = { match: /method="POST".*\| stats dc\(form_data\) as count by src_ip/, rows: rows("src_ip", [[OUTLIER, 410], ...PEERS.map((peer) => [peer, 2] as const)]) }

function hunt(script: readonly HuntAction[], replies: readonly ScriptedReply[], estateSources = true, profile: ScriptedEstate = estate()) {
  const splunk = new ScriptedSplunkProvider(profile, replies)
  const planner = new RecordingPlanner(new FakeHuntPlanner(script))
  const controller = new HuntController({
    knowledge: webKnowledge(), splunk, planner, queryBudget: DEFAULT_HUNT_BUDGET, estateSources, now: WEB_NOW,
    huntBudget: { maxPlannerTurns: 12, maxHypotheses: 3, maxKnowledgeLookups: 4, maxTelemetryVerifications: 4, maxAggregateSearches: 6, maxEvidenceSearches: 3, maxTotalQueries: 9, maxRefinements: 3, maxRepeatedActions: 2, maxInvalidActions: 2, maxActivityProfileSearches: 0, maxPlannerFailures: 2 },
  })
  return { splunk, planner, controller, outcome: controller.run(WEB_SCAN_THREAT) }
}

describe("the estate's own sources", () => {
  it("offers every live sourcetype by its own name, and every populated field by its own name", async () => {
    const { planner, outcome } = hunt([VERIFY, INCONCLUSIVE], [])
    await outcome
    const mappings = planner.states[1]?.mappings ?? []
    assert.deepEqual(mappings.map((mapping) => mapping.concept).sort(), ["http request", PROC])
    const web = mappings.find((mapping) => mapping.concept === "http request")
    assert.ok(web?.usableFields.includes("form_data") && web.usableFields.includes("status"))
    const proc = mappings.find((mapping) => mapping.concept === PROC)
    assert.equal(proc?.sourcetype, PROC)
    assert.equal(proc?.executable, true)
    assert.deepEqual([...(proc?.usableFields ?? [])].sort(), ["command_line", "host", "image", "md5", "parent_image", "rarely"])
  })

  it("leaves out the platform's own fields and fields nothing was seen in", async () => {
    const { planner, outcome } = hunt([VERIFY, INCONCLUSIVE], [])
    await outcome
    const web = planner.states[1]?.mappings.find((mapping) => mapping.concept === "http request")
    for (const name of ["date_hour", "punct", "never_seen"]) assert.ok(!web?.usableFields.includes(name), name)
  })

  it("keeps the fullest fields when a sourcetype carries more than the cap", async () => {
    // Ten more full fields than the cap, plus the six the web estate has and the two extras.
    const many = Array.from({ length: MAX_SOURCE_FIELDS + 10 }, (_, index) => `f${String(index).padStart(3, "0")}`)
    const { planner, outcome } = hunt([VERIFY, INCONCLUSIVE], [], true, estate(many))
    await outcome
    const web = planner.states[1]?.mappings.find((mapping) => mapping.concept === "http request")
    const own = (web?.usableFields ?? []).filter((name) => /^f\d{3}$/.test(name))
    // Equal coverage sorts by name, so the cap keeps the first names and the roles keep their own fields.
    assert.ok(own.length > 0 && own.length <= MAX_SOURCE_FIELDS)
    assert.ok(new Set(web?.usableFields).size <= MAX_SOURCE_FIELDS + 6)
    assert.ok(!web?.usableFields.includes(`f${String(MAX_SOURCE_FIELDS + 9).padStart(3, "0")}`))
  })

  it("is off unless asked for: the named concepts alone", async () => {
    const { planner, outcome } = hunt([VERIFY, INCONCLUSIVE], [], false)
    await outcome
    const mappings = planner.states[1]?.mappings ?? []
    assert.deepEqual(mappings.map((mapping) => mapping.concept), ["http request"])
    assert.ok(!mappings[0]?.usableFields.includes("form_data"))
  })

  it("searches a source no concept names, grouped by one of its fields", async () => {
    const { splunk, planner, outcome } = hunt([VERIFY, aggregate({ concepts: [PROC], groupBy: ["image"] }), INCONCLUSIVE], [BY_IMAGE])
    await outcome
    assert.match(splunk.seen[0] ?? "", /^search index=web sourcetype=proc:start earliest=\d+ latest=\d+ \| stats count by image \| eventstats count as population_size median\(count\) as population_median sum\(count\) as population_total \| sort - count$/)
    assert.ok(planner.states[2]?.evidence.candidateEntities.some((entity) => entity.id === "image:tool.exe"))
  })

  it("a role keeps its field where the sourcetype has a field of the role's name", async () => {
    const { splunk, outcome } = hunt([VERIFY, aggregate({ groupBy: ["source"] }), INCONCLUSIVE], [])
    await outcome
    assert.match(splunk.seen[0] ?? "", /\| stats count by src_ip \| eventstats count as population_size median\(count\) as population_median sum\(count\) as population_total \| sort - count$/)
  })

  it("measures the different values of a field no role names", async () => {
    const { splunk, outcome } = hunt([VERIFY, aggregate({ measure: "distinct", measureField: "form_data" }), INCONCLUSIVE], [])
    await outcome
    assert.match(splunk.seen[0] ?? "", /\| stats dc\(form_data\) as count by src_ip \| eventstats count as population_size median\(count\) as population_median sum\(count\) as population_total \| sort - count$/)
  })
})

describe("following a value into another source", () => {
  const TOOL = "uri_path:/uploads/tool.exe"

  it("narrows by the entity's own field in its own source", async () => {
    const { splunk, outcome } = hunt([VERIFY, aggregate({ groupBy: ["uri_path"] }), aggregate({ candidateEntityIds: [TOOL] }), INCONCLUSIVE], [BY_PATH])
    await outcome
    assert.match(splunk.seen[1] ?? "", /sourcetype=web:access uri_path="\/uploads\/tool\.exe" earliest=/)
  })

  it("searches the value as a literal where the other source has no such field", async () => {
    const { splunk, outcome } = hunt(
      [VERIFY, aggregate({ groupBy: ["uri_path"] }), aggregate({ concepts: [PROC], groupBy: ["image"], candidateEntityIds: [TOOL] }), evidence({ concepts: [PROC], candidateEntityIds: [TOOL] }), INCONCLUSIVE],
      [BY_PATH, BY_IMAGE],
    )
    await outcome
    assert.match(splunk.seen[1] ?? "", /^search index=web sourcetype=proc:start "\/uploads\/tool\.exe" earliest=\d+ latest=\d+ \| stats count by image/)
    assert.match(splunk.seen[2] ?? "", /^search index=web sourcetype=proc:start "\/uploads\/tool\.exe" earliest=\d+ latest=\d+ \| fields .*\| head \d+$/)
    assert.ok(!(splunk.seen[2] ?? "").includes("uri_path="))
  })

  it("reads raw events from the source that surfaced the entity when none is named", async () => {
    const { splunk, outcome } = hunt([VERIFY, aggregate({ concepts: [PROC], groupBy: ["image"] }), evidence({ candidateEntityIds: ["image:tool.exe"] }), INCONCLUSIVE], [BY_IMAGE])
    await outcome
    assert.match(splunk.seen[1] ?? "", /^search index=web sourcetype=proc:start image="tool\.exe" /)
  })

  it("renders literals quoted and escaped: alternatives inside one origin, origins together", () => {
    assert.deepEqual(termClauses(undefined), [])
    assert.deepEqual(
      termClauses([{ origin: "a", value: "x" }, { origin: "a", value: 'y"z' }, { origin: "b", value: "c:\\t" }, { origin: "a", value: "x" }]),
      ['("x" OR "y\\"z")', '"c:\\\\t"'],
    )
  })

  it("accepts a source on an evidence search, and treats it as another question", () => {
    const base = evidence({ candidateEntityIds: [TOOL] })
    const elsewhere = evidence({ candidateEntityIds: [TOOL], concepts: [PROC] })
    assert.equal(validateAction(elsewhere).ok, true)
    assert.equal(decodeAction(JSON.stringify(elsewhere)).ok, true)
    const empty = validateAction({ ...elsewhere, concepts: [] })
    assert.ok(!empty.ok && empty.violations.some((violation) => violation.field === "concepts"))
    assert.notEqual(actionFingerprint(base), actionFingerprint(elsewhere))
  })
})

describe("a ranking inside a filter", () => {
  const intent = (patch: Partial<QueryIntent> = {}): QueryIntent => ({
    id: "intent", hypothesisId: H, purpose: "rank", concept: "http request", stage: "AGGREGATION", indexes: ["web"], groupBy: ["src_ip"], requiredFields: ["src_ip"], provenance: derived("test", 1), ...patch,
  })
  const reduced: ReducedEvidence = {
    queryId: "q-1", hypothesisId: H, totalEvents: 1_200, returnedRows: 6, timeRangeSeconds: WEEK, outcome: "complete" as ReducedEvidence["outcome"],
    topValues: [], distributions: [], representativeSamples: [], warnings: [],
    reduction: { inputRows: 6, outputTopValues: 0, samplesKept: 0, samplesDropped: 0 },
    entities: [{ field: "src_ip", value: OUTLIER, count: 1_100, standing: { ratioToMedian: 55, shareOfTotal: 0.9, distinctValues: 6, isLargest: true } }],
  }

  it("is a ranking of that population, and carries the filter", () => {
    const [observation] = observationsFrom(reduced, intent({ entities: [{ field: "method", value: "POST" }], aggregate: { kind: "distinct", field: "form_data" } }))
    assert.equal(observation?.dimension, "breadth")
    assert.equal(observation?.measuredField, "form_data")
    assert.equal(observation?.within, 'method="POST"')
  })

  it("is not a ranking when the filter is on the ranked field itself", () => {
    assert.deepEqual(observationsFrom(reduced, intent({ entities: [{ field: "src_ip", value: OUTLIER }] })), [])
  })

  it("supports the entity that stands out inside the filter, and says what was measured", async () => {
    const POST = "method:POST"
    const events: ScriptedReply = {
      match: /src_ip="203\.0\.113\.7".*\| head/,
      events: Array.from({ length: 10 }, (_, index) => ({ src_ip: OUTLIER, dest_ip: "10.0.0.40", uri_path: "/login", method: "POST", user_agent: "client/1.0", site: "shop.example.test", form_data: `f${index}` })),
    }
    const { controller, planner, outcome } = hunt(
      [
        VERIFY,
        aggregate({ groupBy: ["method"] }),
        aggregate({ candidateEntityIds: [POST] }),
        aggregate({ candidateEntityIds: [POST], measure: "distinct", measureField: "form_data" }),
        evidence({ candidateEntityIds: [`src_ip:${OUTLIER}`] }),
        { type: "CONCLUDE_HUNT", hypothesisId: H, conclusion: "supported", reason: "measured inside the filter" },
      ],
      [PASSWORDS_BY_SOURCE, POSTS_BY_SOURCE, BY_METHOD, events],
    )
    const result = await outcome
    assert.equal(result.finalStatus, "supported")
    // 1100 against a median of 20 is 55; 410 against a median of 2 is 205.
    assert.deepEqual(planner.states.at(-1)?.evidence.observations, [
      { entityId: `src_ip:${OUTLIER}`, dimension: "volume", ratioToMedian: 55, population: 6, within: 'method="POST"' },
      { entityId: `src_ip:${OUTLIER}`, dimension: "breadth", ratioToMedian: 205, population: 6, measuredField: "form_data", within: 'method="POST"' },
    ])
    assert.match(
      controller.evidenceLedger.all()[0]?.finding ?? "",
      /breadth \(distinct form_data\) 205 times the median across 6 entities within method="POST", volume 55 times the median across 6 entities within method="POST"/,
    )
  })
})

describe("a marker seen in a sample", () => {
  it("does not carry a brief that claims a measure nobody measured", async () => {
    const volume: ScriptedReply = { match: /\| stats count by src_ip/, rows: rows("src_ip", [[OUTLIER, 21_000], ...PEERS.map((peer) => [peer, 300] as const)]) }
    const adminPaths: ScriptedReply = {
      match: /src_ip="203\.0\.113\.7".*\| head/,
      events: ["/admin/login", "/app/administrator/index.php", "/robots.txt", "/a", "/b", "/c"].map((uri_path) => ({
        src_ip: OUTLIER, dest_ip: "10.0.0.40", uri_path, method: "GET", user_agent: "Mozilla/5.0", site: "shop.example.test",
      })),
    }
    const { controller, planner, outcome } = hunt(
      [VERIFY, aggregate({}), evidence({ candidateEntityIds: [`src_ip:${OUTLIER}`] }), { type: "CONCLUDE_HUNT", hypothesisId: H, conclusion: "supported", reason: "admin paths were requested" }, INCONCLUSIVE],
      [volume, adminPaths],
    )
    const result = await outcome
    assert.notEqual(result.finalStatus, "supported")
    assert.equal(controller.evidenceLedger.all()[0]?.stance, "neutral")
    const reason = planner.states.at(-1)?.evidence.lastVerdictReason ?? ""
    assert.match(reason, /still to measure: breadth/)
    assert.match(reason, /as a lead and not as support: multiple reconnaissance\/admin paths observed/)
  })
})

describe("a claim that one stage is linked to another", () => {
  const CHAIN_THREAT = {
    id: "upload-run",
    kind: "threat-intelligence" as const,
    title: "A file sent to a web application is subsequently started on its host",
    text: "Look at HTTP requests for a file that arrives, and correlate it with process starts on the receiving host.",
  }
  const CH = "hypothesis-behavior-upload-run"
  const TOOL = "uri_path:/uploads/tool.exe"
  const verify: HuntAction = { type: "VERIFY_TELEMETRY", hypothesisId: CH, concepts: ["http request"], reason: "confirm HTTP telemetry" }
  const byPath: HuntAction = { type: "RUN_AGGREGATE_SEARCH", hypothesisId: CH, objective: "which paths were requested", concepts: ["http request"], desiredTimeRangeSeconds: WEEK, groupBy: ["uri_path"], reason: "find what arrived" }
  const follow: HuntAction = { type: "RUN_EVIDENCE_SEARCH", hypothesisId: CH, objective: "was it started", concepts: [PROC], candidateEntityIds: [TOOL], desiredTimeRangeSeconds: WEEK, maxSamplesRequested: 10, reason: "follow the file into process starts" }
  const supported: HuntAction = { type: "CONCLUDE_HUNT", hypothesisId: CH, conclusion: "supported", reason: "the file is in both sources" }
  const inconclusive: HuntAction = { type: "CONCLUDE_HUNT", hypothesisId: CH, conclusion: "inconclusive", reason: "not linked" }
  const started: ScriptedReply = {
    match: /sourcetype=proc:start "\/uploads\/tool\.exe".*\| head/,
    events: [{ host: "web-01", image: "c:\\inetpub\\uploads\\tool.exe", parent_image: "w3wp.exe", command_line: "/uploads/tool.exe", md5: "0f0f" }],
  }

  function chain(script: readonly HuntAction[], replies: readonly ScriptedReply[]) {
    const splunk = new ScriptedSplunkProvider(estate(), replies)
    const planner = new RecordingPlanner(new FakeHuntPlanner(script))
    const controller = new HuntController({ knowledge: webKnowledge(), splunk, planner, queryBudget: DEFAULT_HUNT_BUDGET, estateSources: true, now: WEB_NOW })
    return { planner, controller, outcome: controller.run(CHAIN_THREAT) }
  }

  it("is carried by a value found in both sources, once its events there were read", async () => {
    const { planner, controller, outcome } = chain([verify, byPath, follow, supported], [BY_PATH, started])
    const result = await outcome
    assert.equal(result.finalStatus, "supported")
    assert.ok(planner.states[1]?.unresolvedQuestions.some((question) => question.includes("no value has been followed")))
    assert.ok(!planner.states.at(-1)?.unresolvedQuestions.some((question) => question.includes("no value has been followed")))
    // The path ranking also measured /login as the busiest path; that is another fact about another entity.
    assert.deepEqual(planner.states.at(-1)?.evidence.observations.filter((observation) => observation.dimension === "linkage"), [
      { entityId: TOOL, dimension: "linkage", linkedTo: PROC, events: 1 },
    ])
    const entry = controller.evidenceLedger.all()[0]
    assert.equal(entry?.confidence, 0.6)
    assert.match(entry?.finding ?? "", /measured on linkage: linkage: the value is also present in proc:start \(1 event\(s\)\)/)
  })

  it("is not carried by a count of the value in the later stage's source and a read of the first stage's events", async () => {
    // The value is counted in the process source, and the events read are the HTTP requests that first showed it.
    const counted: HuntAction = { type: "RUN_AGGREGATE_SEARCH", hypothesisId: CH, objective: "is it in process starts", concepts: [PROC], candidateEntityIds: [TOOL], desiredTimeRangeSeconds: WEEK, groupBy: ["host"], reason: "follow the file into process starts" }
    const readFirstStage: HuntAction = { type: "RUN_EVIDENCE_SEARCH", hypothesisId: CH, objective: "what was requested", candidateEntityIds: [TOOL], desiredTimeRangeSeconds: WEEK, maxSamplesRequested: 10, reason: "read the requests" }
    const countedThere: ScriptedReply = { match: /sourcetype=proc:start "\/uploads\/tool\.exe".*\| stats count by host/, rows: [{ host: "web-01", count: 1 }] }
    const requests: ScriptedReply = { match: /uri_path="\/uploads\/tool\.exe".*\| head/, events: [{ src_ip: "203.0.113.7", dest_ip: "10.0.0.40", uri_path: "/uploads/tool.exe", method: "POST", user_agent: "x", site: "s" }] }
    const { planner, controller, outcome } = chain([verify, byPath, counted, readFirstStage, supported, follow, supported], [BY_PATH, countedThere, started, requests])
    const result = await outcome
    // After the count and the read of the requests, the link is measured and the hypothesis is not carried.
    const afterFirstRead = controller.evidenceLedger.all()[0]
    assert.equal(afterFirstRead?.stance, "neutral")
    assert.match(
      planner.states[4]?.evidence.lastVerdictReason ?? "",
      /\/uploads\/tool\.exe is measured on linkage: its value was counted in proc:start, and its events there were not read\. Read them in that source \(RUN_EVIDENCE_SEARCH with "concepts": \["proc:start"\]\)/,
    )
    // Once the process events themselves are read, it is.
    assert.equal(controller.evidenceLedger.all()[1]?.stance, "supporting")
    assert.equal(result.finalStatus, "supported")
    const conclusions = controller.plannerLedger.all().filter((record) => record.chosenAction?.type === "CONCLUDE_HUNT")
    assert.deepEqual(conclusions.map((record) => record.validation.accepted), [false, true])
  })

  it("is not carried by the acting source's own address found in the later stage's source", async () => {
    // The busiest client is ranked in HTTP; its address is then found in process starts and those events are read.
    // An address is in every record of what its owner did: that is one actor seen twice, not a file that arrived and ran.
    const ACTOR = "src_ip:203.0.113.7"
    const bySource: HuntAction = { type: "RUN_AGGREGATE_SEARCH", hypothesisId: CH, objective: "who sends requests", concepts: ["http request"], desiredTimeRangeSeconds: WEEK, groupBy: ["source"], reason: "rank the clients" }
    const followActor: HuntAction = { type: "RUN_EVIDENCE_SEARCH", hypothesisId: CH, objective: "is the client in process starts", concepts: [PROC], candidateEntityIds: [ACTOR], desiredTimeRangeSeconds: WEEK, maxSamplesRequested: 10, reason: "follow the client" }
    const clients: ScriptedReply = { match: /\| stats count by src_ip/, rows: rows("src_ip", [["203.0.113.7", 900], ["10.0.0.5", 3], ["10.0.0.6", 2], ["10.0.0.7", 2], ["10.0.0.8", 2]]) }
    const seenThere: ScriptedReply = { match: /sourcetype=proc:start "203\.0\.113\.7".*\| head/, events: [{ host: "web-01", image: "c:\\windows\\system32\\svchost.exe", parent_image: "services.exe", command_line: "netstat 203.0.113.7", md5: "0a0a" }] }
    const { planner, controller, outcome } = chain([verify, bySource, followActor, supported, inconclusive], [clients, seenThere])
    const result = await outcome
    assert.notEqual(result.finalStatus, "supported")
    // The link is recorded as what it is; it does not carry the claim.
    assert.deepEqual(planner.states.at(-1)?.evidence.observations.filter((observation) => observation.dimension === "linkage"), [{ entityId: ACTOR, dimension: "linkage", linkedTo: PROC, events: 1 }])
    assert.equal(controller.evidenceLedger.all()[0]?.stance, "neutral")
    assert.match(
      planner.states.at(-1)?.evidence.lastVerdictReason ?? "",
      /203\.0\.113\.7 is the acting source, and its address was found in proc:start: that is the same actor seen twice, not a later stage\. Follow what it touched/,
    )
    const conclusions = controller.plannerLedger.all().filter((record) => record.chosenAction?.type === "CONCLUDE_HUNT")
    assert.deepEqual(conclusions.map((record) => record.validation.accepted), [false, true])
  })

  it("is not carried when the value was followed and is not there", async () => {
    const { planner, controller, outcome } = chain([verify, byPath, follow, supported, inconclusive], [BY_PATH])
    const result = await outcome
    assert.notEqual(result.finalStatus, "supported")
    assert.deepEqual(planner.states.at(-1)?.evidence.observations.filter((observation) => observation.dimension === "linkage"), [])
    const conclusions = controller.plannerLedger.all().filter((record) => record.chosenAction?.type === "CONCLUDE_HUNT")
    assert.deepEqual(conclusions.map((record) => record.validation.accepted), [false, true])
  })
})

describe("several entities singled out by the same measures", () => {
  it("are all named beside the one whose events were read", async () => {
    const second = "198.51.100.9"
    const volume: ScriptedReply = { match: /\| stats count by src_ip/, rows: rows("src_ip", [[OUTLIER, 21_000], [second, 19_000], ...PEERS.map((peer) => [peer, 300] as const)]) }
    const breadth: ScriptedReply = { match: /\| stats dc\(uri_path\) as count by src_ip/, rows: rows("src_ip", [[OUTLIER, 160], [second, 150], ...PEERS.map((peer) => [peer, 5] as const)]) }
    const events: ScriptedReply = {
      match: /src_ip="203\.0\.113\.7".*\| head/,
      events: Array.from({ length: 6 }, (_, index) => ({ src_ip: OUTLIER, dest_ip: "10.0.0.40", uri_path: `/item-${index}`, method: "GET", user_agent: "Mozilla/5.0", site: "shop.example.test" })),
    }
    const { controller, planner, outcome } = hunt(
      [VERIFY, aggregate({}), aggregate({ measure: "distinct", measureField: "uri_path" }), evidence({ candidateEntityIds: [`src_ip:${OUTLIER}`] }), INCONCLUSIVE],
      [breadth, volume, events],
    )
    await outcome
    assert.equal(controller.evidenceLedger.all()[0]?.stance, "supporting")
    assert.match(
      planner.states.at(-1)?.evidence.lastVerdictReason ?? "",
      /1 other value\(s\) of the same field stand out on breadth and volume and were not read here: 198\.51\.100\.9/,
    )
  })
})
