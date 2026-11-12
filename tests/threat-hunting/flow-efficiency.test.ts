/**
 * Three things a live run wasted time or budget on, each pinned here:
 * reading the same field profiles again, running the same search again, and
 * calling a capped evidence sample "only N events".
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { HuntController } from "../../src/threat-hunting/autonomy/hunt-controller.ts"
import type { HuntAction } from "../../src/threat-hunting/autonomy/actions.ts"
import { DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import { FakeHuntPlanner } from "../support/scripted-planner.ts"
import { ScriptedSplunkProvider, type ScriptedReply } from "../support/scripted-splunk-provider.ts"
import { WEB_ESTATE_WINDOW, WEB_SCAN_HYPOTHESIS_ID, WEB_SCAN_THREAT, webEstate, webKnowledge } from "../support/web-estate.ts"

const WEEK = 7 * 24 * 60 * 60
const OUTLIER = "203.0.113.7"
const H = WEB_SCAN_HYPOTHESIS_ID

const BY_SOURCE: ScriptedReply = {
  match: /\| stats count by src_ip/,
  rows: [
    { src_ip: OUTLIER, count: 21_000 },
    ...[5, 6, 7, 8, 9].map((host, index) => ({ src_ip: `10.0.0.${host}`, count: 320 - index * 10 })),
  ],
}
/** Raw requests with nothing in them that marks the behaviour. */
const PLAIN_EVENTS: ScriptedReply = {
  match: /src_ip="203\.0\.113\.7".*\| head/,
  events: Array.from({ length: 10 }, (_, index) => ({
    src_ip: OUTLIER, dest_ip: "10.0.0.40", uri_path: `/catalog/item-${index}`, method: "GET", user_agent: "Mozilla/5.0", site: "shop.example.test",
  })),
}

const VERIFY: HuntAction = { type: "VERIFY_TELEMETRY", hypothesisId: H, concepts: ["http request"], reason: "confirm HTTP telemetry" }
const aggregate = (objective: string): HuntAction => ({
  type: "RUN_AGGREGATE_SEARCH", hypothesisId: H, objective, concepts: ["http request"], desiredTimeRangeSeconds: WEEK, groupBy: ["source"], reason: "rank the sources",
})
const EVIDENCE: HuntAction = {
  type: "RUN_EVIDENCE_SEARCH", hypothesisId: H, objective: "read the outlier's requests", candidateEntityIds: [`src_ip:${OUTLIER}`], desiredTimeRangeSeconds: WEEK, maxSamplesRequested: 10, reason: "inspect the outlier",
}
const CONCLUDE: HuntAction = { type: "CONCLUDE_HUNT", hypothesisId: H, conclusion: "inconclusive", reason: "nothing distinguishing was found" }

function harness(script: readonly HuntAction[], now: () => Date = () => new Date(WEB_ESTATE_WINDOW.latest)) {
  const splunk = new ScriptedSplunkProvider(webEstate(), [BY_SOURCE, PLAIN_EVENTS])
  let fieldReads = 0
  const profileFields = splunk.profileFields.bind(splunk)
  splunk.profileFields = async (sourcetype, index) => {
    fieldReads += 1
    return profileFields(sourcetype, index)
  }
  const controller = new HuntController({
    knowledge: webKnowledge(),
    splunk,
    planner: new FakeHuntPlanner(script),
    queryBudget: DEFAULT_HUNT_BUDGET,
    now,
  })
  return { splunk, controller, fieldReads: () => fieldReads }
}

describe("hunt flow — nothing is read or run twice for the same answer", () => {
  it("a telemetry verification right after the opening profile reads no field profile again", async () => {
    const { controller, fieldReads } = harness([VERIFY, CONCLUDE])
    await controller.run(WEB_SCAN_THREAT)
    assert.equal(fieldReads(), 1, "one sourcetype, read once for the whole run")
  })

  it("a field profile older than fifteen minutes is read again", async () => {
    let clock = new Date(WEB_ESTATE_WINDOW.latest).getTime()
    const { controller, fieldReads } = harness([VERIFY, CONCLUDE], () => {
      // Every reading of the clock moves it on by ten minutes, so the
      // verification happens well after the opening profile has aged out.
      clock += 10 * 60 * 1000
      return new Date(clock)
    })
    await controller.run(WEB_SCAN_THREAT)
    assert.equal(fieldReads(), 2)
  })

  it("a second run starts from an empty profile cache", async () => {
    const { controller, fieldReads } = harness([CONCLUDE, CONCLUDE])
    await controller.run(WEB_SCAN_THREAT)
    await controller.run(WEB_SCAN_THREAT)
    assert.equal(fieldReads(), 2)
  })

  it("profiles sourcetypes side by side within the query budget, whichever answers first", async () => {
    const estate = webEstate()
    const names = ["web:access", "web:b", "web:c", "web:d", "web:e"]
    const template = estate.sourcetypes[0]!
    const many = {
      ...estate,
      sourcetypes: names.map((name) => ({ ...template, name })),
      fields: names.flatMap((name) => estate.fields.map((field) => ({ ...field, sourcetype: name }))),
    }
    const profiled = async (slow: string) => {
      const splunk = new ScriptedSplunkProvider(many, [])
      const profileFields = splunk.profileFields.bind(splunk)
      let inFlight = 0
      let most = 0
      const order: string[] = []
      splunk.profileFields = async (sourcetype, index) => {
        inFlight += 1
        most = Math.max(most, inFlight)
        await new Promise((resolve) => setTimeout(resolve, sourcetype === slow ? 30 : 3))
        inFlight -= 1
        order.push(sourcetype)
        return profileFields(sourcetype, index)
      }
      const controller = new HuntController({
        knowledge: webKnowledge(),
        splunk,
        planner: new FakeHuntPlanner([CONCLUDE]),
        queryBudget: { ...DEFAULT_HUNT_BUDGET, maxConcurrentSearches: 3 },
        now: () => new Date(WEB_ESTATE_WINDOW.latest),
      })
      const outcome = await controller.run(WEB_SCAN_THREAT)
      const fields = controller.snapshots.get(outcome.snapshotId)?.environment.profile.fields ?? []
      return { most, order, profiled: [...new Set(fields.map((field) => field.sourcetype))] }
    }
    const firstSlow = await profiled("web:access")
    const lastSlow = await profiled("web:e")

    assert.equal(firstSlow.most, 3, "as many profiles in flight as the budget allows, and no more")
    assert.notDeepEqual(firstSlow.order, lastSlow.order, "the two runs really finished in different orders")
    assert.equal(firstSlow.order.length, names.length)
    // The profile lists sourcetypes as discovered, not as their reads ended.
    assert.deepEqual(firstSlow.profiled, names)
    assert.deepEqual(lastSlow.profiled, names)
  })

  it("an evidence search with no window of its own reads the window where its entity was surfaced", async () => {
    const window = (spl: string | undefined): string => /earliest=\d+ latest=\d+/.exec(spl ?? "")?.[0] ?? "no window"
    const earlier: HuntAction = { ...aggregate("rank the sources of the week before"), windowEndOffsetSeconds: WEEK } as HuntAction
    const { splunk, controller } = harness([VERIFY, earlier, EVIDENCE, CONCLUDE])
    await controller.run(WEB_SCAN_THREAT)

    const [surfacing, evidence] = [splunk.seen.find((spl) => spl.includes("| stats count")), splunk.seen.find((spl) => spl.includes("| head"))]
    assert.notEqual(window(surfacing), "no window")
    assert.equal(window(evidence), window(surfacing))
    const latest = Math.floor(new Date(WEB_ESTATE_WINDOW.latest).getTime() / 1000)
    assert.match(window(surfacing), new RegExp(`latest=${latest - WEEK}$`), "the aggregate really looked a week back")
  })

  it("an evidence search that names its window keeps it", async () => {
    const window = (spl: string | undefined): string => /earliest=\d+ latest=\d+/.exec(spl ?? "")?.[0] ?? "no window"
    const earlier: HuntAction = { ...aggregate("rank the sources of the week before"), windowEndOffsetSeconds: WEEK } as HuntAction
    const explicit: HuntAction = { ...EVIDENCE, windowEndOffsetSeconds: 2 * WEEK } as HuntAction
    const { splunk, controller } = harness([VERIFY, earlier, explicit, CONCLUDE])
    await controller.run(WEB_SCAN_THREAT)

    const latest = Math.floor(new Date(WEB_ESTATE_WINDOW.latest).getTime() / 1000)
    assert.match(window(splunk.seen.find((spl) => spl.includes("| head"))), new RegExp(`latest=${latest - 2 * WEEK}$`))
  })

  it("the same search asked twice runs once, and the planner is told where the answer is", async () => {
    const { splunk, controller } = harness([VERIFY, aggregate("rank request sources by volume"), aggregate("rank the sources again, worded differently"), CONCLUDE])
    const before = controller.budgetRemaining.aggregateSearchesRemaining
    await controller.run(WEB_SCAN_THREAT)

    assert.equal(splunk.seen.filter((spl) => spl.includes("| stats count by src_ip")).length, 1)
    assert.equal(controller.queryLedger.all().length, 1)
    const repeated = controller.plannerLedger.all().filter((record) => record.chosenAction?.type === "RUN_AGGREGATE_SEARCH")[1]
    assert.equal(repeated?.execution.status, "refused")
    assert.match(repeated?.execution.detail ?? "", /already ran in this hunt as query-/)
    assert.match(repeated?.execution.detail ?? "", /21\d{3}|event\(s\)/)
    assert.equal(controller.budgetRemaining.aggregateSearchesRemaining, before - 1, "the repeated search cost no budget")
  })

  it("the same grouping over another window is a different search and does run", async () => {
    const older: HuntAction = { ...aggregate("rank sources in the week before"), windowEndOffsetSeconds: WEEK } as HuntAction
    const { splunk, controller } = harness([VERIFY, aggregate("rank request sources by volume"), older, CONCLUDE])
    await controller.run(WEB_SCAN_THREAT)
    assert.equal(splunk.seen.filter((spl) => spl.includes("| stats count by src_ip")).length, 2)
    assert.equal(controller.queryLedger.all().length, 2)
  })
})

describe("evidence analyzer — a capped sample is called a sample", () => {
  it("does not say that only N events matched when N is the sample cap", async () => {
    const { controller } = harness([VERIFY, aggregate("rank request sources by volume"), EVIDENCE, CONCLUDE])
    await controller.run(WEB_SCAN_THREAT)
    const entry = controller.evidenceLedger.all()[0]
    assert.notEqual(entry, undefined)
    assert.match(entry!.finding, /capped sample/)
    assert.doesNotMatch(entry!.finding, /Only \d+ event/)
    assert.equal(entry!.stance, "neutral")
  })
})
