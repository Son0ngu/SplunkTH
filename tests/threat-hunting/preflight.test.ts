/**
 * The short read before a long search: the 100 latest events a planner
 * aggregate's filters match, and what it settles before the aggregate runs.
 * Also the same read when a time profile comes back empty, which tells the
 * name the index summaries know a renamed sourcetype by.
 *
 * Fixture: the web estate. A sample of its events carries src_ip, uri_path and
 * method, but no user_agent. Its index summaries know it as "web:access:raw".
 * Whether older events carry user_agent is what each test's confirming reply says.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import type { HuntAction } from "../../src/threat-hunting/autonomy/actions.ts"
import { DEFAULT_HUNT_BUDGET as DEFAULT_PLANNER_BUDGET } from "../../src/threat-hunting/autonomy/budget.ts"
import { HuntController } from "../../src/threat-hunting/autonomy/hunt-controller.ts"
import { DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import { RecordingPlanner } from "../support/recording-planner.ts"
import { FakeHuntPlanner } from "../support/scripted-planner.ts"
import { ScriptedSplunkProvider, type ScriptedReply } from "../support/scripted-splunk-provider.ts"
import { WEB_ESTATE_WINDOW, WEB_NOW, WEB_SCAN_HYPOTHESIS_ID, WEB_SCAN_THREAT, webEstate, webKnowledge } from "../support/web-estate.ts"

const DAY = 86_400
const WEEK = 7 * DAY
const H = WEB_SCAN_HYPOTHESIS_ID
const ESTATE_END = Date.parse(WEB_ESTATE_WINDOW.latest) / 1000
const BUSY_DAY = "2026-08-10T00:00:00.000Z"
const SAMPLE_TAIL = "| head 100 | eval indexed_sourcetype=_sourcetype | fieldsummary maxvals=5 | fields field count distinct_count values"

const field = (name: string, count: number, values: readonly { value: string; count: number }[]) => ({
  field: name, count, distinct_count: values.length, values: JSON.stringify(values),
})
const SAMPLE_ROWS = [
  field("src_ip", 100, [{ value: "203.0.113.7", count: 80 }, { value: "10.0.0.5", count: 20 }]),
  field("uri_path", 100, [{ value: "/admin", count: 60 }]),
  field("method", 100, [{ value: "GET", count: 100 }]),
  field("indexed_sourcetype", 100, [{ value: "web:access:raw", count: 100 }]),
]
const ESCAPED_TAIL = SAMPLE_TAIL.replace(/[|()]/g, (char) => `\\${char}`)
/** A sample of the narrowed events: nothing matches the entity. */
const EMPTY_NARROWED: ScriptedReply = { match: new RegExp(`src_ip="10\\.0\\.0\\.5".* ${ESCAPED_TAIL}$`), rows: [] }
const SAMPLE: ScriptedReply = { match: new RegExp(` ${ESCAPED_TAIL}$`), rows: SAMPLE_ROWS }
const BY_SOURCE: ScriptedReply = { match: /\| stats (count|dc\(uri_path\) as count) by src_ip/, rows: [{ src_ip: "203.0.113.7", count: 21_000 }, ...[5, 6, 7, 8, 9].map((host) => ({ src_ip: `10.0.0.${host}`, count: 300 }))] }

/** The search that settles a field the sample missed: one event of the window that carries it. */
const CONFIRM_TAIL = "user_agent=* earliest="
const CONFIRMED: ScriptedReply = {
  match: /user_agent=\* earliest=\d+ latest=\d+ \| head 1 \|/,
  rows: [field("user_agent", 1, [{ value: "sqlmap/1.4", count: 1 }]), field("indexed_sourcetype", 1, [{ value: "web:access:raw", count: 1 }])],
}

const VERIFY: HuntAction = { type: "VERIFY_TELEMETRY", hypothesisId: H, concepts: ["http request"], reason: "confirm HTTP telemetry" }
const aggregate = (patch: Partial<Extract<HuntAction, { type: "RUN_AGGREGATE_SEARCH" }>> = {}): HuntAction => ({
  type: "RUN_AGGREGATE_SEARCH", hypothesisId: H, objective: "rank sources", concepts: ["http request"], desiredTimeRangeSeconds: WEEK, groupBy: ["source"], reason: "rank", ...patch,
})
const INCONCLUSIVE: HuntAction = { type: "CONCLUDE_HUNT", hypothesisId: H, conclusion: "inconclusive", reason: "done" }

function hunt(script: readonly HuntAction[], options: { preflight?: boolean; replies?: readonly ScriptedReply[]; profile?: boolean } = {}) {
  const splunk = new ScriptedSplunkProvider(webEstate(), options.replies ?? [EMPTY_NARROWED, SAMPLE, BY_SOURCE])
  const planner = new RecordingPlanner(new FakeHuntPlanner(script))
  const controller = new HuntController({
    knowledge: webKnowledge(), splunk, planner, queryBudget: DEFAULT_HUNT_BUDGET, now: WEB_NOW,
    huntBudget: { ...DEFAULT_PLANNER_BUDGET, maxActivityProfileSearches: options.profile === true ? 8 : 0 },
    fieldPreflight: options.preflight ?? true,
  })
  return { splunk, planner, controller, outcome: controller.run(WEB_SCAN_THREAT) }
}
const refusals = (controller: HuntController) =>
  controller.plannerLedger.all().map((record) => record.execution.detail).filter((detail) => detail !== "")

describe("the read before an aggregate", () => {
  it("runs the aggregate when the sample carries its fields, and reads the sample once for the same filters and window", async () => {
    const { splunk, controller, outcome } = hunt([VERIFY, aggregate(), aggregate({ measure: "distinct", measureField: "request" }), INCONCLUSIVE])
    const result = await outcome
    const samples = splunk.seen.filter((spl) => spl.endsWith(SAMPLE_TAIL))
    assert.equal(samples.length, 1)
    assert.match(samples[0] ?? "", /^search index=web sourcetype=web:access earliest=\d+ latest=\d+ \| head 100/)
    assert.ok(splunk.seen.some((spl) => spl.endsWith("| stats count by src_ip | eventstats count as population_size median(count) as population_median sum(count) as population_total | sort - count")))
    assert.ok(splunk.seen.some((spl) => spl.includes("| stats dc(uri_path) as count by src_ip")))
    // Recorded as the system's discovery, apart from the planner's searches.
    const sampleRecord = controller.queryLedger.all().find((record) => record.intent.aggregate?.kind === "describe")
    assert.equal(sampleRecord?.stage, "DISCOVERY")
    assert.equal(result.summary.statistics.searches.samples, 1)
    assert.equal(result.summary.statistics.searches.aggregate, 2)
    // The sample carried every field: nothing to confirm.
    assert.ok(!splunk.seen.some((spl) => spl.includes("| head 1 |")))
  })

  it("refuses an aggregate measuring a field no event of the window carries, once one search for it finds none, names what they carry, and gives the search back", async () => {
    const { splunk, planner, controller, outcome } = hunt([VERIFY, aggregate({ measure: "distinct", measureField: "user_agent" }), INCONCLUSIVE])
    await outcome
    assert.equal(splunk.seen.filter((spl) => spl.includes(CONFIRM_TAIL) && spl.includes("| head 1 |")).length, 1)
    assert.ok(!splunk.seen.some((spl) => spl.includes("dc(user_agent)")))
    const detail = refusals(controller).find((line) => line.includes("user_agent")) ?? ""
    assert.match(detail, /^user_agent is in no event of http request this search matches from \S+ to \S+\. /)
    assert.match(detail, /The latest ones carry: method \(100\), src_ip \(100\), uri_path \(100\)\. Measure a field they carry, or look in another window\./)
    assert.doesNotMatch(detail, /indexed_sourcetype/)
    assert.equal(planner.states.at(-1)?.budgetRemaining.aggregateSearchesRemaining, DEFAULT_PLANNER_BUDGET.maxAggregateSearches)
  })

  it("runs the aggregate when the newest events lack its field but an older one carries it", async () => {
    const { splunk, controller, outcome } = hunt([VERIFY, aggregate({ measure: "distinct", measureField: "user_agent" }), INCONCLUSIVE], { replies: [CONFIRMED, EMPTY_NARROWED, SAMPLE, BY_SOURCE] })
    const result = await outcome
    assert.ok(splunk.seen.some((spl) => spl.includes("| stats dc(user_agent) as count by src_ip")))
    assert.ok(!refusals(controller).some((line) => line.includes("user_agent")))
    // The sample and the confirming read are both the system's discovery.
    assert.equal(result.summary.statistics.searches.samples, 2)
  })

  it("runs the aggregate when the confirming search fails: a failed read says nothing", async () => {
    const failing: ScriptedReply = { match: CONFIRMED.match, error: "search head unavailable" }
    const { splunk, outcome } = hunt([VERIFY, aggregate({ measure: "distinct", measureField: "user_agent" }), INCONCLUSIVE], { replies: [failing, EMPTY_NARROWED, SAMPLE, BY_SOURCE] })
    await outcome
    assert.ok(splunk.seen.some((spl) => spl.includes("| stats dc(user_agent) as count by src_ip")))
  })

  it("refuses an aggregate whose filters match no event, without running it", async () => {
    const narrowed = aggregate({ groupBy: ["request"], candidateEntityIds: ["src_ip:10.0.0.5"] })
    const { splunk, controller, outcome } = hunt([VERIFY, aggregate(), narrowed, INCONCLUSIVE])
    await outcome
    assert.ok(!splunk.seen.some((spl) => spl.includes('src_ip="10.0.0.5"') && spl.includes("| stats count by uri_path")))
    assert.ok(refusals(controller).some((line) => /^no event of http request matches this search's filters from .*: there is nothing to measure there/.test(line)))
    // No matching event at all is exact: nothing to confirm.
    assert.ok(!splunk.seen.some((spl) => spl.includes("| head 1 |")))
  })

  it("is off unless asked for", async () => {
    const { splunk, outcome } = hunt([VERIFY, aggregate(), INCONCLUSIVE], { preflight: false })
    await outcome
    assert.equal(splunk.seen.filter((spl) => spl.endsWith(SAMPLE_TAIL)).length, 0)
  })

  it("lets the aggregate run when the sample comes back partial or unknown: no reading, not an empty one", async () => {
    const partial: ScriptedReply = { match: /fieldsummary/, rows: [], outcome: "partial" }
    const { splunk, outcome } = hunt([VERIFY, aggregate(), INCONCLUSIVE], { replies: [partial, BY_SOURCE] })
    await outcome
    assert.ok(splunk.seen.some((spl) => spl.endsWith("| stats count by src_ip | eventstats count as population_size median(count) as population_median sum(count) as population_total | sort - count")))
  })

  it("lets the aggregate run when the sample itself fails: a failed read says nothing", async () => {
    const failing: ScriptedReply = { match: /fieldsummary/, error: "search head unavailable" }
    const { splunk, outcome } = hunt([VERIFY, aggregate(), INCONCLUSIVE], { replies: [failing, BY_SOURCE] })
    await outcome
    assert.ok(splunk.seen.some((spl) => spl.endsWith("| stats count by src_ip | eventstats count as population_size median(count) as population_median sum(count) as population_total | sort - count")))
  })
})

describe("a time profile of a renamed sourcetype", () => {
  /** The summaries answer only under the indexed name. */
  const RENAMED_TIMELINE: readonly ScriptedReply[] = [0, 1, 2, 3].map((slice) => {
    const latest = ESTATE_END - slice * WEEK
    return {
      match: new RegExp(`^\\| tstats count where index=web \\(sourcetype="web:access:raw"\\) earliest=${latest - WEEK} latest=${latest} by _time span=86400s$`),
      rows: Array.from({ length: 7 }, (_, day) => {
        const start = new Date((latest - WEEK + day * DAY) * 1000).toISOString()
        return { _time: start, count: start === BUSY_DAY ? 23_000 : 500 }
      }),
    }
  })

  it("reads a sample when the summaries return nothing, and profiles again under the name the index uses", async () => {
    const { splunk, planner, outcome } = hunt([VERIFY, INCONCLUSIVE], { preflight: false, profile: true, replies: [...RENAMED_TIMELINE, SAMPLE] })
    await outcome
    const tstats = splunk.seen.filter((spl) => spl.startsWith("| tstats"))
    // Only the newest window is read under the search-time name; then all four under the indexed one.
    assert.equal(tstats.filter((spl) => spl.includes("sourcetype=web:access ")).length, 1)
    assert.equal(tstats.filter((spl) => spl.includes('(sourcetype="web:access:raw")')).length, 4)
    assert.equal(splunk.seen.filter((spl) => spl.endsWith(SAMPLE_TAIL)).length, 1)
    assert.equal(planner.states[1]?.evidence.activityPeaks[0]?.start, BUSY_DAY)
  })

  it("reads no sample when the profile has events", async () => {
    const plain = RENAMED_TIMELINE.map((reply) => ({ ...reply, match: new RegExp(reply.match.source.replace('\\(sourcetype="web:access:raw"\\)', "sourcetype=web:access")) }))
    const { splunk, outcome } = hunt([VERIFY, INCONCLUSIVE], { preflight: false, profile: true, replies: [...plain, SAMPLE] })
    await outcome
    assert.equal(splunk.seen.filter((spl) => spl.endsWith(SAMPLE_TAIL)).length, 0)
  })
})

describe("values the sample shows", () => {
  it("become entities the planner can narrow to without ranking them first, and values of different fields narrow together", async () => {
    const narrowed = aggregate({ candidateEntityIds: ["method:GET", "uri_path:/admin"] })
    const { splunk, planner, outcome } = hunt([VERIFY, aggregate(), narrowed, INCONCLUSIVE])
    await outcome
    const offered = planner.states[2]?.evidence.candidateEntities.map((entity) => entity.id) ?? []
    assert.ok(offered.includes("method:GET") && offered.includes("uri_path:/admin"), offered.join(", "))
    assert.ok(!offered.includes("indexed_sourcetype:web:access:raw"))
    assert.ok(splunk.seen.some((spl) => spl.includes('method="GET"') && spl.includes('uri_path="/admin"') && spl.endsWith("| stats count by src_ip | eventstats count as population_size median(count) as population_median sum(count) as population_total | sort - count")))
  })
})
