/**
 * The entities a planner turn is shown: a ranking's measurement outlasts the
 * count a 100-event sample gave the same value, and the list is ordered by how
 * far each entity stands out, with a bound on its length.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import type { HuntAction } from "../../src/threat-hunting/autonomy/actions.ts"
import { HuntController, observationsShown, shownEntities } from "../../src/threat-hunting/autonomy/hunt-controller.ts"
import { strongestOfEachKind } from "../../src/threat-hunting/autonomy/hunt-summary.ts"
import type { PlannerCandidateEntity } from "../../src/threat-hunting/autonomy/planner-state.ts"
import { DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import { RecordingPlanner } from "../support/recording-planner.ts"
import { FakeHuntPlanner } from "../support/scripted-planner.ts"
import { ScriptedSplunkProvider, type ScriptedReply } from "../support/scripted-splunk-provider.ts"
import { WEB_NOW, WEB_SCAN_HYPOTHESIS_ID, WEB_SCAN_THREAT, webEstate, webKnowledge } from "../support/web-estate.ts"

const LOUD = "203.0.113.7"
const WEEK = 7 * 24 * 60 * 60
const field = (name: string, top: [string, number][]) => ({ field: name, count: 100, distinct_count: top.length, values: JSON.stringify(top.map(([value, count]) => ({ value, count }))) })

describe("the entities a planner turn is shown", () => {
  it("replaces a sample's count with the ranking's measurement of the same value", async () => {
    // The 100 latest events show the loud source 60 times; the ranking measures it at 21,000 among six peers.
    const SAMPLE: ScriptedReply = { match: /head 100 .*fieldsummary/, rows: [field("src_ip", [[LOUD, 60], ["10.0.0.5", 9]]), field("uri_path", [["/", 40]])] }
    const RANKING: ScriptedReply = { match: /\| stats count by src_ip /, rows: [{ src_ip: LOUD, count: 21_000 }, ...[320, 300, 290, 280, 270].map((count, index) => ({ src_ip: `10.0.0.${index + 5}`, count }))] }
    const script: HuntAction[] = [
      { type: "VERIFY_TELEMETRY", hypothesisId: WEB_SCAN_HYPOTHESIS_ID, concepts: ["http request"], reason: "confirm the telemetry" },
      { type: "RUN_AGGREGATE_SEARCH", hypothesisId: WEB_SCAN_HYPOTHESIS_ID, objective: "rank request sources by volume", concepts: ["http request"], desiredTimeRangeSeconds: WEEK, groupBy: ["source"], reason: "who stands out" },
      { type: "CONCLUDE_HUNT", hypothesisId: WEB_SCAN_HYPOTHESIS_ID, conclusion: "inconclusive", reason: "measured only" },
    ]
    const planner = new RecordingPlanner(new FakeHuntPlanner(script))
    const controller = new HuntController({ knowledge: webKnowledge(), splunk: new ScriptedSplunkProvider(webEstate(), [SAMPLE, RANKING]), planner, queryBudget: DEFAULT_HUNT_BUDGET, fieldPreflight: true, now: WEB_NOW })
    await controller.run(WEB_SCAN_THREAT)
    const shown = planner.states.at(-1)!.evidence.candidateEntities
    const loud = shown.find((entity) => entity.id === `src_ip:${LOUD}`)
    assert.equal(loud?.count, 21_000)
    // 21,000 against the median of the six: the mean of 290 and 300.
    assert.equal(loud?.standing?.ratioToMedian, 71.19)
    assert.equal(shown[0]?.id, `src_ip:${LOUD}`, "the strongest ratio leads the list")
  })

  it("tells the planner which outliers on a claimed dimension no search has been aimed at", async () => {
    const RANKING: ScriptedReply = { match: /\| stats count by src_ip /, rows: [{ src_ip: LOUD, count: 21_000 }, { src_ip: "198.51.100.4", count: 9_000 }, ...[320, 300, 290, 280, 270].map((count, index) => ({ src_ip: `10.0.0.${index + 5}`, count }))] }
    const EVENTS: ScriptedReply = { match: /src_ip="203\.0\.113\.7".*\| head/, events: [{ src_ip: LOUD, dest_ip: "10.0.0.40", uri_path: "/a", method: "GET", user_agent: "x", site: "s" }] }
    const script: HuntAction[] = [
      { type: "VERIFY_TELEMETRY", hypothesisId: WEB_SCAN_HYPOTHESIS_ID, concepts: ["http request"], reason: "confirm the telemetry" },
      { type: "RUN_AGGREGATE_SEARCH", hypothesisId: WEB_SCAN_HYPOTHESIS_ID, objective: "rank request sources by volume", concepts: ["http request"], desiredTimeRangeSeconds: WEEK, groupBy: ["source"], reason: "who stands out" },
      { type: "RUN_EVIDENCE_SEARCH", hypothesisId: WEB_SCAN_HYPOTHESIS_ID, objective: "read the loudest", candidateEntityIds: [`src_ip:${LOUD}`], desiredTimeRangeSeconds: WEEK, maxSamplesRequested: 10, reason: "inspect" },
      { type: "CONCLUDE_HUNT", hypothesisId: WEB_SCAN_HYPOTHESIS_ID, conclusion: "inconclusive", reason: "done" },
    ]
    const planner = new RecordingPlanner(new FakeHuntPlanner(script))
    await new HuntController({ knowledge: webKnowledge(), splunk: new ScriptedSplunkProvider(webEstate(), [EVENTS, RANKING]), planner, queryBudget: DEFAULT_HUNT_BUDGET, now: WEB_NOW }).run(WEB_SCAN_THREAT)
    const advice = (turn: number) => planner.states[turn]!.unresolvedQuestions.filter((line) => line.includes("no search has been aimed at"))
    // After the ranking, two stand out and neither was looked at: 21,000 and 9,000 against a median of 300.
    assert.deepEqual(advice(2), ["2 entities stand out on a claimed dimension and no search has been aimed at them yet: src_ip:203.0.113.7 (70 times the median), src_ip:198.51.100.4 (30 times the median). Describe or read the strongest before concluding."])
    // After the loudest was read, one is left.
    assert.deepEqual(advice(3), ["1 entity stands out on a claimed dimension and no search has been aimed at it yet: src_ip:198.51.100.4 (30 times the median). Describe or read the strongest before concluding."])
  })

  it("lists seeds first, then measured entities by ratio, then unmeasured values, and bounds each part", () => {
    const entity = (id: string, extra: Partial<PlannerCandidateEntity>): PlannerCandidateEntity => ({ id, field: "f", value: id, count: 1, ...extra })
    const measured = Array.from({ length: 45 }, (_, index) => entity(`m${index}`, { count: 100 + index, standing: { ratioToMedian: index, shareOfTotal: 0, distinctValues: 50, isLargest: false } }))
    const unmeasured = Array.from({ length: 30 }, (_, index) => entity(`u${index}`, {}))
    const all = [...unmeasured, ...measured, entity("seed", { seed: "attack uri-path", count: 0 })]
    const shown = shownEntities(all)
    assert.equal(shown[0]?.id, "seed")
    assert.deepEqual(shown.slice(1, 4).map((item) => item.id), ["m44", "m43", "m42"])
    assert.equal(shown.filter((item) => item.id.startsWith("m")).length, 40)
    assert.equal(shown.filter((item) => item.id.startsWith("u")).length, 20)
    assert.equal(all.length - shown.length, 15)
  })
})

describe("a short list of entities measured two ways", () => {
  const whole = (count: number) => Array.from({ length: count }, (_, index) => ({ id: `w${index}`, count: 100, ratioToMedian: 500 - index }))
  const inside = (count: number) => Array.from({ length: count }, (_, index) => ({ id: `i${index}`, count: 100, ratioToMedian: 9_000 - index, within: 'src_ip="203.0.113.7"' }))
  const kinds = (list: readonly { id: string }[]) => [list.filter((entry) => entry.id.startsWith("w")).length, list.filter((entry) => entry.id.startsWith("i")).length]

  it("keeps room for each kind, those measured among every peer first, however large a filter's ratios are", () => {
    const shown = strongestOfEachKind([...inside(30), ...whole(50)], 40, 15)
    assert.deepEqual(kinds(shown), [25, 15])
    assert.equal(shown[0]?.id, "w0")
    assert.equal(shown[25]?.id, "i0")
  })

  it("gives a kind's unused room to the other", () => {
    assert.deepEqual(kinds(strongestOfEachKind([...inside(30), ...whole(10)], 40, 15)), [10, 30])
    assert.deepEqual(kinds(strongestOfEachKind([...inside(3), ...whole(50)], 40, 15)), [37, 3])
    assert.deepEqual(kinds(strongestOfEachKind([...inside(2), ...whole(4)], 40, 15)), [4, 2])
  })
})

describe("the observations a planner turn is shown", () => {
  const ranked = (value: string, ratioToMedian: number, extra: Record<string, string> = {}) => ({ field: "src_ip", value, ratioToMedian, ...extra })

  it("are those on entities it can name, with every followed value", () => {
    const all = [ranked("10.0.0.5", 40), ranked("10.0.0.6", 30), { ...ranked("10.0.0.9", 0), linkedTo: "net/fw:traffic" }]
    // The second row is no candidate entity: naming it would be refused, so it is not shown.
    assert.deepEqual(observationsShown(all, (id) => id !== "src_ip:10.0.0.6").map((entry) => entry.value), ["10.0.0.5", "10.0.0.9"])
  })

  it("are the forty strongest among every peer and the twenty strongest inside a filter, in the order they were measured", () => {
    const weak = Array.from({ length: 50 }, (_, index) => ranked(`10.1.0.${index}`, 11 + index / 100))
    const inside = Array.from({ length: 30 }, (_, index) => ranked(`10.2.0.${index}`, 900 + index, { within: 'uri_path="/x"' }))
    const strong = Array.from({ length: 30 }, (_, index) => ranked(`10.3.0.${index}`, 200 + index))
    const linked = { ...ranked("10.4.0.1", 0), linkedTo: "net/fw:traffic" }
    const shown = observationsShown([...weak, ...inside, linked, ...strong], () => true)
    // Among every peer: the thirty strong ones and the ten strongest of the weak. A filter's larger ratios do not displace them.
    assert.equal(shown.filter((entry) => entry.value.startsWith("10.3.")).length, 30)
    assert.deepEqual(shown.filter((entry) => entry.value.startsWith("10.1.")).map((entry) => entry.value), Array.from({ length: 10 }, (_, index) => `10.1.0.${40 + index}`))
    // Inside the filter: its twenty strongest.
    assert.deepEqual(shown.filter((entry) => entry.value.startsWith("10.2.")).map((entry) => entry.value), Array.from({ length: 20 }, (_, index) => `10.2.0.${10 + index}`))
    assert.ok(shown.includes(linked))
    assert.equal(shown.length, 61)
    // What is kept stays in the order it was measured.
    assert.equal(shown[0]?.value, "10.1.0.40")
    assert.equal(shown.at(-1)?.value, "10.3.0.29")
  })
})
