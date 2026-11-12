/**
 * The time profile: when a sourcetype was active, read by the system before
 * the planner chooses a window, and the leads and the conclusion gate built on
 * it. Also the brief's source scope, which keeps an address on the wrong side
 * of the estate from carrying a hypothesis about the other side.
 *
 * Fixture: four weeks of history, one search window per week. Every day holds
 * 500 events except 2026-08-10, which holds 23,000. The median of 28 days is
 * 500, so that day is 23000 / 500 = 46 times the median. It lies in the third
 * window from the end (offset 2 weeks).
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { activityPeaks, addressScope } from "../../src/threat-hunting/analysis/observations.ts"
import type { HuntAction } from "../../src/threat-hunting/autonomy/actions.ts"
import { DEFAULT_HUNT_BUDGET as DEFAULT_PLANNER_BUDGET, type HuntBudget } from "../../src/threat-hunting/autonomy/budget.ts"
import { HuntController } from "../../src/threat-hunting/autonomy/hunt-controller.ts"
import { DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import { ThreatInterpreter } from "../../src/threat-hunting/planning/threat-interpreter.ts"
import { RecordingPlanner } from "../support/recording-planner.ts"
import { FakeHuntPlanner } from "../support/scripted-planner.ts"
import { ScriptedSplunkProvider, type ScriptedReply } from "../support/scripted-splunk-provider.ts"
import {
  WEB_ESTATE_WINDOW,
  WEB_NOW,
  WEB_SCAN_HYPOTHESIS_ID,
  WEB_SCAN_THREAT,
  webEstate,
  webKnowledge,
} from "../support/web-estate.ts"

const DAY = 24 * 60 * 60
const WEEK = 7 * DAY
const H = WEB_SCAN_HYPOTHESIS_ID
const ESTATE_END = Date.parse(WEB_ESTATE_WINDOW.latest) / 1000
const BUSY_DAY = "2026-08-10T00:00:00.000Z"

/** One reply per window of history: seven days of 500 events, the busy day 23,000. */
const TIMELINE: readonly ScriptedReply[] = [0, 1, 2, 3].map((slice) => {
  const latest = ESTATE_END - slice * WEEK
  return {
    match: new RegExp(`^\\| tstats count where index=web sourcetype=web:access earliest=${latest - WEEK} latest=${latest} by _time span=86400s$`),
    rows: Array.from({ length: 7 }, (_, day) => {
      const start = new Date((latest - WEEK + day * DAY) * 1000).toISOString()
      return { _time: start, count: start === BUSY_DAY ? 23_000 : 500 }
    }),
  }
})

const BY_SOURCE: ScriptedReply = {
  match: /\| stats count by src_ip/,
  rows: [{ src_ip: "203.0.113.7", count: 21_000 }, ...[5, 6, 7, 8, 9].map((host) => ({ src_ip: `10.0.0.${host}`, count: 300 }))],
}

const VERIFY: HuntAction = { type: "VERIFY_TELEMETRY", hypothesisId: H, concepts: ["http request"], reason: "confirm HTTP telemetry" }
const NEWEST_WEEK: HuntAction = {
  type: "RUN_AGGREGATE_SEARCH", hypothesisId: H, objective: "rank request sources by volume", concepts: ["http request"], desiredTimeRangeSeconds: WEEK, groupBy: ["source"], reason: "who sends the most",
}
const BUSY_WEEK: HuntAction = { ...NEWEST_WEEK, windowEndOffsetSeconds: 2 * WEEK, reason: "look where the activity is" }
const INCONCLUSIVE: HuntAction = { type: "CONCLUDE_HUNT", hypothesisId: H, conclusion: "inconclusive", reason: "nothing stood out" }

function hunt(script: readonly HuntAction[], budget: Partial<HuntBudget> = { maxActivityProfileSearches: 8 }, replies: readonly ScriptedReply[] = [...TIMELINE, BY_SOURCE]) {
  const splunk = new ScriptedSplunkProvider(webEstate(), replies)
  const planner = new RecordingPlanner(new FakeHuntPlanner(script))
  const controller = new HuntController({
    knowledge: webKnowledge(),
    splunk,
    planner,
    queryBudget: DEFAULT_HUNT_BUDGET,
    huntBudget: { ...DEFAULT_PLANNER_BUDGET, ...budget },
    now: WEB_NOW,
  })
  return { splunk, planner, controller, outcome: controller.run(WEB_SCAN_THREAT) }
}

describe("activity peaks", () => {
  const bucket = (count: number, index: number) => ({ startMs: index * DAY * 1000, count, offsetSeconds: 0 })

  it("ranks time buckets by the rule that ranks entities", () => {
    const peaks = activityPeaks([500, 520, 23_000, 480, 510, 5_200].map(bucket))
    // Median of 480, 500, 510, 520, 5200, 23000 is (510 + 520) / 2 = 515.
    assert.deepEqual(peaks.map((peak) => [peak.count, peak.ratioToMedian]), [[23_000, 44.66], [5_200, 10.1]])
  })

  it("says nothing about fewer than five buckets, or a flat history", () => {
    assert.deepEqual(activityPeaks([10, 10, 10, 5_000].map(bucket)), [])
    assert.deepEqual(activityPeaks([500, 510, 520, 530, 540, 550].map(bucket)), [])
  })
})

describe("address scope", () => {
  it("places an address inside or outside private address space, and nothing else", () => {
    assert.equal(addressScope("192.168.2.50"), "internal")
    assert.equal(addressScope("10.1.2.3"), "internal")
    assert.equal(addressScope("172.31.0.1"), "internal")
    assert.equal(addressScope("fe80::1"), "internal")
    assert.equal(addressScope("172.32.0.1"), "external")
    assert.equal(addressScope("203.0.113.7"), "external")
    assert.equal(addressScope("2001:db8::1"), "external")
    assert.equal(addressScope("web-01"), undefined)
    assert.equal(addressScope(""), undefined)
  })
})

describe("the brief's source scope", () => {
  const interpreter = new ThreatInterpreter()
  const scope = (text: string) => interpreter.interpret({ id: "t", kind: "idea", title: "t", text }).claimedSourceScope

  it("is read from words about position", () => {
    assert.equal(interpreter.interpret(WEB_SCAN_THREAT).claimedSourceScope, "external")
    assert.equal(scope("An internal host sweeps many servers."), "internal")
  })

  it("is absent when the brief names neither side, or both", () => {
    assert.equal(scope("A host sweeps many servers."), undefined)
    assert.equal(scope("An external actor pivots through an internal host."), undefined)
  })
})

describe("the time profile of a hunt", () => {
  it("reads one window of history per search, as discovery, without spending the planner's searches", async () => {
    const { splunk, planner, controller, outcome } = hunt([VERIFY, BUSY_WEEK, INCONCLUSIVE])
    await outcome
    const profile = splunk.seen.filter((spl) => spl.startsWith("| tstats"))
    assert.equal(profile.length, 4)
    assert.equal(profile[0], `| tstats count where index=web sourcetype=web:access earliest=${ESTATE_END - WEEK} latest=${ESTATE_END} by _time span=86400s`)
    const discovery = controller.queryLedger.all().filter((record) => record.stage === "DISCOVERY")
    assert.deepEqual(discovery.map((record) => record.executionStatus), ["ok", "ok", "ok", "ok"])
    assert.equal(planner.states[1]?.budgetRemaining.aggregateSearchesRemaining, DEFAULT_PLANNER_BUDGET.maxAggregateSearches)
  })

  it("points the planner at the period that stands out, with the offset that reaches it", async () => {
    const { planner, outcome } = hunt([VERIFY, BUSY_WEEK, INCONCLUSIVE])
    await outcome
    assert.deepEqual(planner.states[0]?.evidence.activityPeaks, [])
    assert.deepEqual(planner.states[1]?.evidence.activityPeaks, [
      // The window to look in is the busy day itself: it ends on 2026-08-11, 18 days before the estate's newest event.
      { concept: "http request", start: BUSY_DAY, count: 23_000, ratioToMedian: 46, desiredTimeRangeSeconds: DAY, windowEndOffsetSeconds: 18 * DAY, covered: false },
    ])
    assert.ok(planner.states[1]?.unresolvedQuestions.some((question) => /23000 event\(s\) on 2026-08-10.*"desiredTimeRangeSeconds": 86400 and "windowEndOffsetSeconds": 1555200/.test(question)))
    assert.equal(planner.states[2]?.evidence.activityPeaks[0]?.covered, true)
  })

  it("counts a search of that period alone as having looked there", async () => {
    const thatDay: HuntAction = { ...NEWEST_WEEK, desiredTimeRangeSeconds: DAY, windowEndOffsetSeconds: 18 * DAY, reason: "the busy day alone" }
    const { splunk, planner, outcome } = hunt([VERIFY, thatDay, INCONCLUSIVE])
    await outcome
    const dayStart = Date.parse(BUSY_DAY) / 1000
    assert.ok(splunk.seen.some((spl) => spl.includes(`earliest=${dayStart} latest=${dayStart + DAY} | stats count by src_ip`)))
    assert.equal(planner.states[2]?.evidence.activityPeaks[0]?.covered, true)
    assert.ok(!planner.states[2]?.unresolvedQuestions.some((question) => question.includes("2026-08-10")))
  })

  it("takes no conclusion before the period was searched, and takes it after", async () => {
    const { planner, controller, outcome } = hunt([VERIFY, NEWEST_WEEK, INCONCLUSIVE, BUSY_WEEK, INCONCLUSIVE])
    const result = await outcome
    assert.equal(result.termination, "concluded")
    const conclusions = controller.plannerLedger.all().filter((record) => record.chosenAction?.type === "CONCLUDE_HUNT")
    assert.deepEqual(conclusions.map((record) => record.validation.accepted), [false, true])
    assert.match(planner.states.at(-1)?.rejectedConclusions[0]?.reason ?? "", /cannot conclude `inconclusive` yet — http request: 23000 event\(s\) on 2026-08-10/)
  })

  it("lets the hunt stop when no search is left to look there", async () => {
    const { outcome } = hunt([VERIFY, INCONCLUSIVE], { maxActivityProfileSearches: 8, maxAggregateSearches: 0 })
    assert.equal((await outcome).termination, "concluded")
  })

  it("profiles before the first aggregate of a sourcetype that verification did not cover", async () => {
    const elsewhere: HuntAction = { ...VERIFY, concepts: ["dns query"] }
    const { splunk, outcome } = hunt([elsewhere, NEWEST_WEEK, BUSY_WEEK, INCONCLUSIVE])
    await outcome
    assert.deepEqual(splunk.seen.slice(0, 5).map((spl) => spl.startsWith("| tstats")), [true, true, true, true, false])
    assert.equal(splunk.seen.filter((spl) => spl.startsWith("| tstats")).length, 4)
  })

  it("reads only the windows its budget covers, and none at zero", async () => {
    const two = hunt([VERIFY, INCONCLUSIVE], { maxActivityProfileSearches: 2 })
    await two.outcome
    assert.equal(two.splunk.seen.filter((spl) => spl.startsWith("| tstats")).length, 2)
    // The busy day is outside the two newest windows: unprofiled, so no lead.
    assert.deepEqual(two.planner.states[1]?.evidence.activityPeaks, [])

    const none = hunt([VERIFY, INCONCLUSIVE], {})
    await none.outcome
    assert.equal(none.splunk.seen.length, 0)
  })

  it("leaves a failed window unknown: no lead, and the hunt goes on", async () => {
    const failing: ScriptedReply = { match: /^\| tstats/, error: "search head unavailable" }
    const { planner, controller, outcome } = hunt([VERIFY, INCONCLUSIVE], { maxActivityProfileSearches: 8 }, [failing])
    const result = await outcome
    assert.equal(result.termination, "concluded")
    assert.deepEqual(planner.states[1]?.evidence.activityPeaks, [])
    assert.deepEqual(controller.queryLedger.all().map((record) => record.executionStatus), ["error", "error", "error", "error"])
  })
})

describe("the measured verdict and the brief's source scope", () => {
  const INSIDER = "10.0.0.99"
  const peers = (count: number) => [5, 6, 7, 8, 9].map((host) => ({ src_ip: `10.0.0.${host}`, count }))
  const VOLUME: ScriptedReply = { match: /\| stats count by src_ip/, rows: [{ src_ip: INSIDER, count: 21_000 }, ...peers(300)] }
  const BREADTH: ScriptedReply = { match: /\| stats dc\(uri_path\) as count by src_ip/, rows: [{ src_ip: INSIDER, count: 160 }, ...peers(5)] }
  const EVENTS: ScriptedReply = {
    match: /src_ip="10\.0\.0\.99".*\| head/,
    events: Array.from({ length: 10 }, (_, index) => ({
      src_ip: INSIDER, dest_ip: "198.51.100.20", uri_path: `/catalog/item-${index}`, method: "GET", user_agent: "Mozilla/5.0", site: "shop.example.test",
    })),
  }
  const BY_BREADTH: HuntAction = { ...NEWEST_WEEK, objective: "rank sources by different paths", measure: "distinct", measureField: "request", reason: "who asks for the most different things" }
  const EVIDENCE: HuntAction = {
    type: "RUN_EVIDENCE_SEARCH", hypothesisId: H, objective: "read the outlier's requests", candidateEntityIds: [`src_ip:${INSIDER}`], desiredTimeRangeSeconds: WEEK, maxSamplesRequested: 10, reason: "read what it sent",
  }
  const SUPPORTED: HuntAction = { type: "CONCLUDE_HUNT", hypothesisId: H, conclusion: "supported", reason: "measured on every claimed dimension" }

  it("an internal address that stands out does not carry a hypothesis about an external source", async () => {
    const { controller, outcome } = hunt([VERIFY, NEWEST_WEEK, BY_BREADTH, EVIDENCE, SUPPORTED, INCONCLUSIVE], {}, [VOLUME, BREADTH, EVENTS])
    const result = await outcome
    assert.notEqual(result.finalStatus, "supported")
    const entry = controller.evidenceLedger.all()[0]
    assert.equal(entry?.stance, "neutral")
    const assessment = controller.plannerLedger.all().find((record) => record.chosenAction?.type === "RUN_EVIDENCE_SEARCH")
    assert.notEqual(assessment, undefined)
    const conclusions = controller.plannerLedger.all().filter((record) => record.chosenAction?.type === "CONCLUDE_HUNT")
    assert.deepEqual(conclusions.map((record) => record.validation.accepted), [false, true])
  })

  it("says so to the planner, with the side it should look at", async () => {
    const { planner, outcome } = hunt([VERIFY, NEWEST_WEEK, BY_BREADTH, EVIDENCE, INCONCLUSIVE], {}, [VOLUME, BREADTH, EVENTS])
    await outcome
    assert.match(
      planner.states.at(-1)?.evidence.lastVerdictReason ?? "",
      /10\.0\.0\.99 stands out on breadth and volume, but it is an internal address and the hypothesis describes an external source/,
    )
  })
})
