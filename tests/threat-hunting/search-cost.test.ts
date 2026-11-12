/**
 * What a hunt does not ask twice: the provider's shared memory, and the
 * search that is known not to finish.
 *
 * Fixture for the second: four weeks of history at 500 events a day, so a
 * week-wide window holds 3,500 events and a day-wide window 500.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import type { HuntAction } from "../../src/threat-hunting/autonomy/actions.ts"
import { DEFAULT_HUNT_BUDGET as DEFAULT_PLANNER_BUDGET } from "../../src/threat-hunting/autonomy/budget.ts"
import { HuntController } from "../../src/threat-hunting/autonomy/hunt-controller.ts"
import { DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import { CachedSplunkProvider, ProviderCache } from "../../src/threat-hunting/splunk/cached-provider.ts"
import { RecordingPlanner } from "../support/recording-planner.ts"
import { FakeHuntPlanner } from "../support/scripted-planner.ts"
import { ScriptedSplunkProvider, type ScriptedReply } from "../support/scripted-splunk-provider.ts"
import { WEB_ESTATE_WINDOW, WEB_NOW, WEB_SCAN_HYPOTHESIS_ID, WEB_SCAN_THREAT, webEstate, webKnowledge } from "../support/web-estate.ts"

const DAY = 24 * 60 * 60
const WEEK = 7 * DAY
const H = WEB_SCAN_HYPOTHESIS_ID
const ESTATE_END = Date.parse(WEB_ESTATE_WINDOW.latest) / 1000

describe("the provider's memory", () => {
  it("answers a repeated question once, and counts the saving", async () => {
    const cache = new ProviderCache()
    let asked = 0
    const load = async () => (asked += 1)
    assert.equal(await cache.get("k", load), 1)
    assert.equal(await cache.get("k", load), 1)
    assert.equal(await cache.get("other", load), 2)
    assert.deepEqual([cache.hits, cache.misses], [1, 2])
  })

  it("does not remember a failure", async () => {
    const cache = new ProviderCache()
    let asked = 0
    const load = async () => {
      asked += 1
      if (asked === 1) throw new Error("search head unavailable")
      return "answer"
    }
    await assert.rejects(cache.get("k", load), /unavailable/)
    assert.equal(await cache.get("k", load), "answer")
  })

  it("asks again once the answer is older than its time limit, and keeps a bounded number", async () => {
    let now = 0
    const cache = new ProviderCache({ ttlMs: 1000, maxEntries: 2, now: () => now })
    let asked = 0
    const load = async () => (asked += 1)
    await cache.get("a", load)
    now = 999
    assert.equal(await cache.get("a", load), 1)
    now = 1000
    assert.equal(await cache.get("a", load), 2)
    await cache.get("b", load)
    await cache.get("c", load)
    // "a" was the oldest of three and was dropped.
    assert.equal(await cache.get("a", load), 5)
  })

  it("serves discovery, field profiles and identical searches from memory across providers", async () => {
    const cache = new ProviderCache()
    const calls = { sourcetypes: 0, fields: 0, searches: 0, detections: 0 }
    const estate = webEstate()
    const inner = {
      sourceId: "counting",
      estateWindow: WEB_ESTATE_WINDOW,
      discoverIndexes: async () => estate.indexes,
      discoverSourcetypes: async () => { calls.sourcetypes += 1; return estate.sourcetypes },
      profileFields: async () => { calls.fields += 1; return estate.fields },
      estimateSearch: async () => ({ estimatedRows: 0, reliable: false }),
      runAggregateSearch: async (search: { spl: string }) => { calls.searches += 1; return { meta: { totalEvents: 1, returnedRows: 1, executedSpl: search.spl, outcome: "complete" }, columns: ["count"], rows: [{ count: 1 }] } },
      runEvidenceSearch: async () => { throw new Error("not used") },
      lookupDetection: async () => { calls.detections += 1; return undefined },
    } as unknown as ConstructorParameters<typeof CachedSplunkProvider>[0]
    const first = new CachedSplunkProvider(inner, cache)
    const second = new CachedSplunkProvider(inner, cache)
    const search = { spl: "search index=web | stats count by src_ip" } as Parameters<typeof first.runAggregateSearch>[0]
    await first.runAggregateSearch(search)
    await second.runAggregateSearch(search)
    await first.runAggregateSearch({ ...search, spl: `${search.spl} | sort - count` })
    await first.profileFields("web:access", "web")
    await second.profileFields("web:access", "web")
    await first.discoverSourcetypes("web")
    await second.discoverSourcetypes("web")
    // A detection can change under a person's hands, so it is always asked fresh.
    await first.lookupDetection("d-1")
    await second.lookupDetection("d-1")
    assert.deepEqual(calls, { sourcetypes: 1, fields: 1, searches: 2, detections: 2 })
    assert.deepEqual(second.estateWindow, WEB_ESTATE_WINDOW)
  })
})

describe("a search known not to finish", () => {
  const TIMELINE: readonly ScriptedReply[] = [0, 1, 2, 3].map((slice) => {
    const latest = ESTATE_END - slice * WEEK
    return {
      match: new RegExp(`^\\| tstats count where index=web sourcetype=web:access earliest=${latest - WEEK} latest=${latest} `),
      rows: Array.from({ length: 7 }, (_, day) => ({ _time: new Date((latest - WEEK + day * DAY) * 1000).toISOString(), count: 500 })),
    }
  })
  const OUT_OF_TIME: ScriptedReply = { match: new RegExp(`earliest=${ESTATE_END - WEEK} latest=${ESTATE_END} \\| stats count by src_ip`), error: "the runBoundedQuery call did not complete within the transport timeout" }
  const ANSWER: ScriptedReply = { match: /\| stats count by src_ip/, rows: [{ src_ip: "203.0.113.7", count: 400 }, { src_ip: "10.0.0.5", count: 100 }] }

  const VERIFY: HuntAction = { type: "VERIFY_TELEMETRY", hypothesisId: H, concepts: ["http request"], reason: "confirm HTTP telemetry" }
  const rank = (patch: Partial<Extract<HuntAction, { type: "RUN_AGGREGATE_SEARCH" }>> = {}): HuntAction => ({
    type: "RUN_AGGREGATE_SEARCH", hypothesisId: H, objective: "rank sources", concepts: ["http request"], desiredTimeRangeSeconds: WEEK, groupBy: ["src_ip"], reason: "rank", ...patch,
  })
  const INCONCLUSIVE: HuntAction = { type: "CONCLUDE_HUNT", hypothesisId: H, conclusion: "inconclusive", reason: "done" }

  function hunt(script: readonly HuntAction[]) {
    const splunk = new ScriptedSplunkProvider(webEstate(), [...TIMELINE, OUT_OF_TIME, ANSWER])
    const planner = new RecordingPlanner(new FakeHuntPlanner(script))
    const controller = new HuntController({
      knowledge: webKnowledge(), splunk, planner, queryBudget: DEFAULT_HUNT_BUDGET, now: WEB_NOW,
      huntBudget: { ...DEFAULT_PLANNER_BUDGET, maxActivityProfileSearches: 8, maxAggregateSearches: 6, maxTotalQueries: 8 },
    })
    return { splunk, planner, controller, outcome: controller.run(WEB_SCAN_THREAT) }
  }
  const ranked = (seen: readonly string[]) => seen.filter((spl) => spl.includes("| stats count by src_ip"))

  it("is refused at once for a window holding as much, with the width that fits, and costs no search", async () => {
    const { splunk, planner, controller, outcome } = hunt([VERIFY, rank(), rank({ windowEndOffsetSeconds: WEEK }), INCONCLUSIVE])
    await outcome
    // The first week-wide search ran out of time over 3,500 events; the second week-wide window holds 3,500 too.
    assert.equal(ranked(splunk.seen).length, 1)
    const refused = controller.plannerLedger.all().at(-2)
    assert.match(refused?.execution.detail ?? "", /holds about 3500 event\(s\) of http request, and a search over 3500 did not finish in time\. Search one period at a time \("desiredTimeRangeSeconds": 86400/)
    // The failed search spent one aggregate; the refused one was given back.
    assert.equal(planner.states.at(-1)?.budgetRemaining.aggregateSearchesRemaining, 5)
  })

  it("still runs a narrower window, and a search narrowed to an entity", async () => {
    const { splunk, outcome } = hunt([VERIFY, rank(), rank({ desiredTimeRangeSeconds: DAY, windowEndOffsetSeconds: 10 * DAY }), rank({ windowEndOffsetSeconds: WEEK, groupBy: ["uri_path"], candidateEntityIds: ["src_ip:203.0.113.7"] }), INCONCLUSIVE])
    await outcome
    // One day holds 500 events, under the 2,800 that is refused.
    assert.equal(ranked(splunk.seen).length, 2)
    assert.ok(splunk.seen.some((spl) => spl.includes('src_ip="203.0.113.7"') && spl.includes("stats count by uri_path")))
  })
})
