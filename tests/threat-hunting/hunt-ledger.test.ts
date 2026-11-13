/**
 * The investigation ledger: every row of every ranking with its standing, what
 * the hunt aimed at each entity, and the label it carried; then the view the
 * console reads, which adds later investigations and the labels in force now.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import type { HuntAction } from "../../src/threat-hunting/autonomy/actions.ts"
import { HuntController } from "../../src/threat-hunting/autonomy/hunt-controller.ts"
import type { HuntLedger } from "../../src/threat-hunting/autonomy/hunt-ledger.ts"
import { DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import { ledgerView } from "../../src/threat-hunting/runtime/ledger-view.ts"
import type { HuntEvent } from "../../src/threat-hunting/runtime/types.ts"
import { RecordingPlanner } from "../support/recording-planner.ts"
import { FakeHuntPlanner } from "../support/scripted-planner.ts"
import { ScriptedSplunkProvider, type ScriptedReply } from "../support/scripted-splunk-provider.ts"
import { WEB_NOW, WEB_SCAN_HYPOTHESIS_ID, WEB_SCAN_THREAT, webEstate, webKnowledge } from "../support/web-estate.ts"

const H = WEB_SCAN_HYPOTHESIS_ID
const WEEK = 7 * 86_400
const LOUD = "203.0.113.7"
// One source far ahead, eleven more well above the median, thirty ordinary ones: 42 in all.
const HIGH = Array.from({ length: 11 }, (_, index) => ({ src_ip: `198.51.100.${index + 1}`, count: 9_000 - index * 400 }))
const ORDINARY = Array.from({ length: 30 }, (_, index) => ({ src_ip: `10.0.0.${index + 5}`, count: 420 - index * 3 }))
const RANKING: ScriptedReply = { match: /\| stats count by src_ip /, rows: [{ src_ip: LOUD, count: 29_000 }, ...HIGH, ...ORDINARY] }
const EVENTS: ScriptedReply = { match: /src_ip="203\.0\.113\.7".*\| head/, events: ["/a", "/b"].map((uri_path) => ({ src_ip: LOUD, dest_ip: "10.0.0.40", uri_path, method: "GET", user_agent: "x", site: "s" })) }

const SCRIPT: HuntAction[] = [
  { type: "VERIFY_TELEMETRY", hypothesisId: H, concepts: ["http request"], reason: "confirm the telemetry" },
  { type: "RUN_AGGREGATE_SEARCH", hypothesisId: H, objective: "rank sources", concepts: ["http request"], desiredTimeRangeSeconds: WEEK, groupBy: ["source"], reason: "who stands out" },
  { type: "RUN_EVIDENCE_SEARCH", hypothesisId: H, objective: "read the loudest", candidateEntityIds: [`src_ip:${LOUD}`], desiredTimeRangeSeconds: WEEK, maxSamplesRequested: 10, reason: "inspect" },
  { type: "CONCLUDE_HUNT", hypothesisId: H, conclusion: "inconclusive", reason: "done" },
]

async function ledgerOf(): Promise<HuntLedger> {
  const controller = new HuntController({ knowledge: webKnowledge(), splunk: new ScriptedSplunkProvider(webEstate(), [EVENTS, RANKING]), planner: new FakeHuntPlanner(SCRIPT), queryBudget: DEFAULT_HUNT_BUDGET, now: WEB_NOW })
  const outcome = await controller.run(WEB_SCAN_THREAT)
  assert.notEqual(outcome.ledger, undefined)
  return outcome.ledger!
}

describe("the investigation ledger a hunt leaves", () => {
  it("keeps every row of the ranking with its standing, strongest first", async () => {
    const ledger = await ledgerOf()
    const sources = ledger.entries.filter((entry) => entry.field === "src_ip")
    assert.equal(sources.length, 42)
    assert.equal(sources[0]?.entityId, `src_ip:${LOUD}`)
    // The median of the 42 is the mean of the 21st and 22nd from the bottom: 393 and 396.
    assert.equal(sources[0]?.ratioToMedian, 73.51) // 29000 / 394.5
    assert.equal(sources[0]?.population, 42)
    assert.equal(sources[0]?.searchId, "s1")
    assert.equal(sources[0]?.source, "web/web:access")
    // The twelfth stands ten times above the median and was no entity before: here it is, with its number.
    assert.equal(sources[11]?.entityId, "src_ip:198.51.100.11")
    assert.equal(sources[11]?.ratioToMedian, 12.67) // 5000 / 394.5
    assert.equal(sources[41]?.ratioToMedian, 0.84) // 333 / 394.5
    assert.equal(ledger.omitted, 0)
    assert.deepEqual(ledger.sources, [{ index: "web", sourcetype: "web:access" }])
  })

  it("records what the hunt aimed at an entity and on which dimension it stood out", async () => {
    const ledger = await ledgerOf()
    const loud = ledger.entries.find((entry) => entry.entityId === `src_ip:${LOUD}`)
    assert.deepEqual(loud?.steps, [{ searchId: "s2", step: "raw-read" }])
    assert.deepEqual(loud?.outlierOn, ["volume"])
    assert.deepEqual(ledger.entries.find((entry) => entry.entityId === "src_ip:198.51.100.3")?.steps, [])
  })
})

describe("a measurement made inside a filter", () => {
  // The loudest source's own paths: one far above the others. Among every path of the estate it is ordinary.
  const INSIDE: ScriptedReply = { match: /src_ip="203\.0\.113\.7".*\| stats count by uri_path /, rows: [{ uri_path: "/admin", count: 5_000 }, ...[22, 21, 20, 19, 18, 17].map((count, index) => ({ uri_path: `/p${index}`, count }))] }
  const EVERY_PATH: ScriptedReply = { match: /\| stats count by uri_path /, rows: [{ uri_path: "/admin", count: 5_100 }, ...[2_600, 2_400, 2_200, 2_000, 1_800, 1_600].map((count, index) => ({ uri_path: `/busy${index}`, count }))] }
  const narrowed: HuntAction = { ...SCRIPT[1]!, objective: "what the loudest asks for", groupBy: ["request"], candidateEntityIds: [`src_ip:${LOUD}`] } as HuntAction
  const everyPath: HuntAction = { ...SCRIPT[1]!, objective: "rank paths", groupBy: ["request"] } as HuntAction
  const run = async (script: readonly HuntAction[]) => {
    const planner = new RecordingPlanner(new FakeHuntPlanner(script))
    const controller = new HuntController({ knowledge: webKnowledge(), splunk: new ScriptedSplunkProvider(webEstate(), [INSIDE, EVERY_PATH, RANKING]), planner, queryBudget: DEFAULT_HUNT_BUDGET, now: WEB_NOW })
    const outcome = await controller.run(WEB_SCAN_THREAT)
    return { ledger: outcome.ledger!, shown: planner.states.at(-1)!.evidence.candidateEntities, summarised: outcome.summary.traced.entities }
  }

  it("is kept with its filter, and ranks behind what was measured among every peer", async () => {
    const { ledger, shown, summarised } = await run([SCRIPT[0]!, SCRIPT[1]!, narrowed, SCRIPT[3]!])
    const admin = ledger.entries.find((entry) => entry.entityId === "uri_path:/admin")
    // 5,000 against the median of the seven paths of that one source: 20.
    assert.equal(admin?.ratioToMedian, 250)
    assert.equal(admin?.within, `src_ip="${LOUD}"`)
    assert.equal(ledger.entries.find((entry) => entry.entityId === `src_ip:${LOUD}`)?.within, undefined)
    // Its ratio is the largest of the ledger, and it still comes after every source measured among all sources.
    const position = ledger.entries.findIndex((entry) => entry.entityId === "uri_path:/admin")
    assert.equal(position, ledger.entries.filter((entry) => entry.within === undefined).length)
    // The planner reads the same: the filter beside the standing, and the order.
    const candidate = shown.find((entity) => entity.id === "uri_path:/admin")
    assert.equal(candidate?.within, `src_ip="${LOUD}"`)
    assert.ok(shown.findIndex((entity) => entity.id === "uri_path:/admin") > shown.findIndex((entity) => entity.id === "src_ip:198.51.100.11"))
    // The summary's own list says the same: the loudest source leads it, and the path carries its filter.
    assert.equal(summarised[0]?.entityId, `src_ip:${LOUD}`)
    assert.equal(summarised.find((entity) => entity.entityId === "uri_path:/admin")?.within, `src_ip="${LOUD}"`)
  })

  it("gives way to a ranking over everything, whatever the two ratios", async () => {
    const { ledger, shown, summarised } = await run([SCRIPT[0]!, SCRIPT[1]!, narrowed, everyPath, SCRIPT[3]!])
    // Among every path it is ordinary, so the summary's short list no longer carries it as the filter's outlier.
    assert.equal(summarised.some((entity) => entity.entityId === "uri_path:/admin" && entity.within !== undefined), false)
    const admin = ledger.entries.find((entry) => entry.entityId === "uri_path:/admin")
    // 5,100 against the median of the seven busiest paths of the estate: 2,200.
    assert.equal(admin?.ratioToMedian, 2.32)
    assert.equal(admin?.within, undefined)
    assert.equal(admin?.searchId, "s3")
    const candidate = shown.find((entity) => entity.id === "uri_path:/admin")
    assert.equal(candidate?.within, undefined)
    assert.equal(candidate?.standing?.ratioToMedian, 2.32)
  })
})

describe("the ledger as the console reads it", () => {
  /** An ordered investigation: one search that answered, unless every search of it failed. */
  const event = (entityId: string, status: "ok" | "failed" = "ok"): HuntEvent => ({
    version: 1,
    runId: "r",
    sequence: 9,
    eventId: "e9",
    type: "entity.investigated",
    at: "2026-08-29T01:00:00.000Z",
    payload: {
      kind: "investigation",
      operatorId: "analyst-1",
      investigation: { entityId, field: "src_ip", value: entityId.slice(7), source: "web/web:access", window: { earliest: "a", latest: "b" }, presence: [], searches: [{ step: "describe", spl: "search index=web", status }] },
    },
  })

  it("puts each entity in one group and names who to investigate next", async () => {
    const ledger = await ledgerOf()
    const view = ledgerView({ ledger, events: [], labelNow: () => undefined, pageSize: 200 })
    assert.deepEqual(view.counts, { investigated: 1, whitelisted: 0, outlier: 11, measured: view.total - 12 })
    assert.equal(view.rows[0]?.group, "investigated")
    // Past the cap on observations, the twelfth still reads as standing out: its own ratio says so.
    assert.equal(view.rows.find((row) => row.entityId === "src_ip:198.51.100.11")?.group, "outlier")
    assert.deepEqual(view.next, ["src_ip:198.51.100.1", "src_ip:198.51.100.2", "src_ip:198.51.100.3"])
  })

  it("skips what is whitelisted now and what an analyst has investigated since", async () => {
    const ledger = await ledgerOf()
    const view = ledgerView({
      ledger,
      events: [event("src_ip:198.51.100.2")],
      labelNow: (entry) => (entry.value === "198.51.100.1" ? "198.51.100.1 is whitelisted by rule \"partners\": a partner's gateway" : undefined),
      group: "whitelisted",
    })
    assert.deepEqual(view.rows.map((row) => [row.entityId, row.labelNow]), [["src_ip:198.51.100.1", "198.51.100.1 is whitelisted by rule \"partners\": a partner's gateway"]])
    assert.equal(view.counts.investigated, 2)
    assert.deepEqual(view.next, ["src_ip:198.51.100.3", "src_ip:198.51.100.4", "src_ip:198.51.100.5"])
    const investigated = ledgerView({ ledger, events: [event("src_ip:198.51.100.2")], labelNow: () => undefined, group: "investigated" })
    assert.deepEqual(investigated.rows.find((row) => row.entityId === "src_ip:198.51.100.2")?.investigations.map((entry) => [entry.by, entry.at]), [["analyst-1", "2026-08-29T01:00:00.000Z"]])
  })

  it("leaves an entity where it was when an ordered investigation read nothing, and still lists the attempt", async () => {
    const ledger = await ledgerOf()
    const view = ledgerView({ ledger, events: [event("src_ip:198.51.100.2", "failed")], labelNow: () => undefined, pageSize: 200 })
    const row = view.rows.find((entry) => entry.entityId === "src_ip:198.51.100.2")
    assert.equal(row?.group, "outlier")
    assert.equal(row?.investigations.length, 1)
    assert.equal(view.counts.investigated, 1)
    assert.ok(view.next.includes("src_ip:198.51.100.2"))
  })

  it("reads the labels in force now, and the hunt's own label only when those cannot be read", async () => {
    const base = await ledgerOf()
    const labelled = { ...base, entries: base.entries.map((entry) => (entry.entityId === "src_ip:198.51.100.1" ? { ...entry, label: "198.51.100.1 is whitelisted by rule \"partners\": a partner's gateway" } : entry)) }
    // The rule was revoked since: the entity is open again, and is the first to investigate next.
    const revoked = ledgerView({ ledger: labelled, events: [], labelNow: () => undefined, pageSize: 200 })
    assert.equal(revoked.rows.find((row) => row.entityId === "src_ip:198.51.100.1")?.group, "outlier")
    assert.equal(revoked.next[0], "src_ip:198.51.100.1")
    // The rules could not be read: what the hunt applied stands.
    const unread = ledgerView({ ledger: labelled, events: [], labelNow: undefined, pageSize: 200 })
    assert.equal(unread.rows.find((row) => row.entityId === "src_ip:198.51.100.1")?.group, "whitelisted")
    assert.equal(unread.next.includes("src_ip:198.51.100.1"), false)
  })

  it("pages the rows", async () => {
    const ledger = await ledgerOf()
    const second = ledgerView({ ledger, events: [], labelNow: () => undefined, page: 2, pageSize: 10 })
    assert.equal(second.rows.length, 10)
    assert.equal(second.rows[0]?.entityId, "src_ip:198.51.100.10")
    assert.equal(second.page, 2)
  })
})
