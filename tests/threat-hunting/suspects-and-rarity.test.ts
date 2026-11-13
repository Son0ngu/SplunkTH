/**
 * What a hunt reports beyond the planner's own conclusion: the entities the
 * rules measured as outliers on what the brief claims (suspects), and the
 * rare values of a narrowed population that were absent the window before.
 *
 * Fixture (rarity): one source talks to five destinations in the newest week,
 * with 1, 2, 40, 50 and 60 events (median 40). In the week before, the second
 * and third were seen; the first was not. It is 40 / 1 = 40 times rarer than
 * the median destination, and the only rare one.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { validateAction } from "../../src/threat-hunting/autonomy/action-validator.ts"
import type { HuntAction } from "../../src/threat-hunting/autonomy/actions.ts"
import { HuntController } from "../../src/threat-hunting/autonomy/hunt-controller.ts"
import { buildHuntSummary } from "../../src/threat-hunting/autonomy/hunt-summary.ts"
import { DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import type { MeasuredObservation } from "../../src/threat-hunting/types/evidence.ts"
import { RecordingPlanner } from "../support/recording-planner.ts"
import { FakeHuntPlanner } from "../support/scripted-planner.ts"
import { ScriptedSplunkProvider, type ScriptedReply } from "../support/scripted-splunk-provider.ts"
import { WEB_ESTATE_WINDOW, WEB_NOW, WEB_SCAN_HYPOTHESIS_ID, WEB_SCAN_THREAT, webEstate, webKnowledge } from "../support/web-estate.ts"

const WEEK = 7 * 86_400
const H = WEB_SCAN_HYPOTHESIS_ID
const END = Date.parse(WEB_ESTATE_WINDOW.latest) / 1000

describe("measured suspects", () => {
  const observation = (value: string, dimension: MeasuredObservation["dimension"], ratio: number): MeasuredObservation => ({
    dimension, field: "src_ip", value, measure: 100, ratioToMedian: ratio, population: 8, queryId: "q",
  })
  const summary = (claimed: readonly string[]) =>
    buildHuntSummary({
      verdict: { status: "inconclusive", termination: "concluded", detail: "" },
      findings: [{ entityId: "src_ip:A", field: "src_ip", value: "A", conclusion: "supported", carriedByEvidence: false, statement: "", measurements: [] }],
      claimed,
      plannerTurns: 1, refusedActions: 0, plannerFailures: 0, records: [], surfaced: [], evidence: [], peaks: [], open: [],
      observations: [observation("A", "volume", 1051), observation("B", "volume", 71.5), observation("C", "length", 30), observation("D", "rarity", 40)],
    })

  it("lists every outlier on a claimed dimension, named or not, and every rarity lead", () => {
    assert.deepEqual(summary(["volume"]).traced.suspects, [
      { entityId: "src_ip:A", dimensions: ["volume"], ratioToMedian: 1051, named: true },
      { entityId: "src_ip:B", dimensions: ["volume"], ratioToMedian: 71.5, named: false },
      { entityId: "src_ip:D", dimensions: ["rarity"], ratioToMedian: 40, named: false },
    ])
  })
})

describe("a rare aggregate", () => {
  const SOURCE = "src_ip:203.0.113.7"
  const BY_SOURCE: ScriptedReply = { match: /\| stats count by src_ip \| eventstats count as population_size median\(count\) as population_median sum\(count\) as population_total \| sort - count$/, rows: [{ src_ip: "203.0.113.7", count: 900 }, ...[5, 6, 7, 8, 9].map((host) => ({ src_ip: `10.0.0.${host}`, count: 300 }))] }
  const RARE: ScriptedReply = {
    match: /src_ip="203\.0\.113\.7".*\| stats count min\(_time\) as first_seen max\(_time\) as last_seen by dest_ip \| sort count$/,
    rows: ([["198.51.100.1", 1], ["198.51.100.2", 2], ["198.51.100.3", 40], ["198.51.100.4", 50], ["198.51.100.5", 60]] as const).map(([dest_ip, count]) => ({ dest_ip, count })),
  }
  const BEFORE: ScriptedReply = {
    match: new RegExp(`dest_ip=.*earliest=${END - 2 * WEEK} latest=${END - WEEK} \\| stats count by dest_ip`),
    rows: [{ dest_ip: "198.51.100.2", count: 3 }, { dest_ip: "198.51.100.3", count: 35 }],
  }
  const VERIFY: HuntAction = { type: "VERIFY_TELEMETRY", hypothesisId: H, concepts: ["http request"], reason: "v" }
  const RANK: HuntAction = { type: "RUN_AGGREGATE_SEARCH", hypothesisId: H, objective: "rank", concepts: ["http request"], desiredTimeRangeSeconds: WEEK, groupBy: ["src_ip"], reason: "rank" }
  const rare = (patch: Partial<Extract<HuntAction, { type: "RUN_AGGREGATE_SEARCH" }>> = {}): HuntAction => ({
    ...(RANK as Extract<HuntAction, { type: "RUN_AGGREGATE_SEARCH" }>), objective: "its rare destinations", groupBy: ["dest_ip"], measure: "rare", candidateEntityIds: [SOURCE], ...patch,
  })
  const INCONCLUSIVE: HuntAction = { type: "CONCLUDE_HUNT", hypothesisId: H, conclusion: "inconclusive", reason: "done" }
  const run = (script: readonly HuntAction[]) => {
    const splunk = new ScriptedSplunkProvider(webEstate(), [RARE, BEFORE, BY_SOURCE])
    const controller = new HuntController({ knowledge: webKnowledge(), splunk, planner: new RecordingPlanner(new FakeHuntPlanner(script)), queryBudget: DEFAULT_HUNT_BUDGET, estateSources: true, now: WEB_NOW })
    return { splunk, controller, outcome: controller.run(WEB_SCAN_THREAT) }
  }

  it("needs a narrowed population", () => {
    const unnarrowed = validateAction({ ...rare(), candidateEntityIds: undefined })
    assert.equal(unnarrowed.ok, false)
    assert.match(JSON.stringify(unnarrowed), /finds the rare values inside a narrowed population/)
  })

  it("calls rare only the few-event values absent from the window before, read by a search of the system's own", async () => {
    const { splunk, controller, outcome } = run([VERIFY, RANK, rare(), INCONCLUSIVE])
    const result = await outcome
    const before = splunk.seen.find((spl) => spl.includes(`earliest=${END - 2 * WEEK} latest=${END - WEEK}`))
    assert.match(before ?? "", /\(dest_ip="198\.51\.100\.1" OR dest_ip="198\.51\.100\.2" OR dest_ip="198\.51\.100\.3"\)/)
    assert.equal(controller.queryLedger.all().find((record) => record.intent.id.startsWith("intent-baseline"))?.stage, "DISCOVERY")
    const rarity = result.summary.traced.observations.filter((entry) => entry.dimension === "rarity")
    assert.deepEqual(rarity.map((entry) => [entry.entityId, entry.ratioToMedian, entry.population]), [["dest_ip:198.51.100.1", 40, 5]])
    assert.ok(result.summary.traced.suspects?.some((entry) => entry.entityId === "dest_ip:198.51.100.1" && !entry.named))
  })

  it("reads the whole distribution, not the ten heaviest values: thirty destinations, twenty-five seen once", async () => {
    const many: ScriptedReply = {
      match: RARE.match,
      rows: [
        ...Array.from({ length: 25 }, (_, index) => ({ dest_ip: `198.51.100.${index + 1}`, count: 1 })),
        ...Array.from({ length: 5 }, (_, index) => ({ dest_ip: `203.0.113.${index + 1}`, count: 100 + index })),
      ],
    }
    const before: ScriptedReply = { match: BEFORE.match, rows: [{ dest_ip: "198.51.100.1", count: 2 }] }
    const splunk = new ScriptedSplunkProvider(webEstate(), [many, before, BY_SOURCE])
    const controller = new HuntController({ knowledge: webKnowledge(), splunk, planner: new FakeHuntPlanner([VERIFY, RANK, rare(), INCONCLUSIVE]), queryBudget: DEFAULT_HUNT_BUDGET, estateSources: true, now: WEB_NOW })
    const result = await controller.run(WEB_SCAN_THREAT)
    const rarity = result.summary.traced.observations.filter((entry) => entry.dimension === "rarity")
    // Median of 30 counts is 1; the 20 rarest are checked; the one seen before is not rare.
    assert.equal(rarity.length, 19)
    assert.ok(rarity.every((entry) => entry.population === 30 && entry.ratioToMedian === 1))
    assert.ok(!rarity.some((entry) => entry.entityId === "dest_ip:198.51.100.1"))
  })

  it("calls nothing rare when the window before cannot be read, or the distribution is clipped", async () => {
    const partial: ScriptedReply = { match: BEFORE.match, rows: [], outcome: "partial" }
    const one = new ScriptedSplunkProvider(webEstate(), [RARE, partial, BY_SOURCE])
    const unread = await new HuntController({ knowledge: webKnowledge(), splunk: one, planner: new FakeHuntPlanner([VERIFY, RANK, rare(), INCONCLUSIVE]), queryBudget: DEFAULT_HUNT_BUDGET, estateSources: true, now: WEB_NOW }).run(WEB_SCAN_THREAT)
    assert.deepEqual(unread.summary.traced.observations.filter((entry) => entry.dimension === "rarity"), [])
    const clipped = new ScriptedSplunkProvider(webEstate(), [RARE, BEFORE, BY_SOURCE])
    const capped = await new HuntController({ knowledge: webKnowledge(), splunk: clipped, planner: new FakeHuntPlanner([VERIFY, RANK, rare(), INCONCLUSIVE]), queryBudget: { ...DEFAULT_HUNT_BUDGET, maxResultRows: 5 }, estateSources: true, now: WEB_NOW }).run(WEB_SCAN_THREAT)
    assert.deepEqual(capped.summary.traced.observations.filter((entry) => entry.dimension === "rarity"), [])
  })

  it("calls nothing rare when the window before lies outside the history", async () => {
    const { splunk, outcome } = run([VERIFY, RANK, rare({ windowEndOffsetSeconds: 3 * WEEK }), INCONCLUSIVE])
    const result = await outcome
    assert.ok(!splunk.seen.some((spl) => spl.includes(`latest=${END - 3 * WEEK} | stats count by dest_ip`)))
    assert.deepEqual(result.summary.traced.observations.filter((entry) => entry.dimension === "rarity"), [])
  })
})
