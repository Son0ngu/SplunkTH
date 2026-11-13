/**
 * Routine behaviour: an analyst orders the check for one entity a hunt
 * surfaced, and a clean daily routine is proposed as known benign. The hunt
 * checks nothing by itself (a hundred entities would read millions of events);
 * it labels what an analyst approved, which costs no search and hides nothing.
 *
 * Fixture: four weeks of a web source. One internal source (10.0.0.99) sends
 * about 300 requests every day; another (10.0.0.77) floods on the hunted day
 * only; a third (10.0.0.55) is daily except one day the whole source was
 * silent; a fourth (10.0.0.66) is daily but talks to an outside address; an
 * external one (203.0.113.7) stands out too. Peers send 20 each.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { judgeRoutine, routineReason, wholeDays, type KnownBenignEntry, type KnownBenignRegistry, type RoutineCheck } from "../../src/threat-hunting/analysis/recurrence.ts"
import type { HuntAction } from "../../src/threat-hunting/autonomy/actions.ts"
import { HuntController } from "../../src/threat-hunting/autonomy/hunt-controller.ts"
import { summaryLines } from "../../src/threat-hunting/autonomy/hunt-summary.ts"
import { DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import { RoutineChecker } from "../../src/threat-hunting/runtime/routine-checker.ts"
import { summaryOf } from "../../src/threat-hunting/runtime/run-summary.ts"
import type { HuntEvent } from "../../src/threat-hunting/runtime/types.ts"
import type { JsonValue } from "../../src/types/json.ts"
import { RecordingPlanner } from "../support/recording-planner.ts"
import { FakeHuntPlanner } from "../support/scripted-planner.ts"
import { ScriptedSplunkProvider, type ScriptedReply } from "../support/scripted-splunk-provider.ts"
import { WEB_ESTATE_WINDOW, WEB_NOW, WEB_SCAN_HYPOTHESIS_ID, WEB_SCAN_THREAT, webEstate, webKnowledge } from "../support/web-estate.ts"

const DAY = 86_400_000
const H = WEB_SCAN_HYPOTHESIS_ID
const END = Date.parse(WEB_ESTATE_WINDOW.latest)
const START = Date.parse(WEB_ESTATE_WINDOW.earliest)
const ROUTINE = "10.0.0.99"
const FLOOD = "10.0.0.77"
const OUTSIDE = "203.0.113.7"
const QUIET = "10.0.0.55"
/** Daily and steady, but every event goes to an outside address: a beacon's shape. */
const BEACON = "10.0.0.66"
const C2 = "198.51.100.9"
/** The day the whole source was silent. */
const SILENT_DAY = END - 10 * DAY
const PEERS = [1, 2, 3, 4, 5].map((host) => `10.0.0.${host}`)

describe("judging a routine", () => {
  const days = (count: number, perDay: (index: number) => number, fromMs = END - count * DAY) =>
    new Map(Array.from({ length: count }, (_, index) => [fromMs + index * DAY, perDay(index)] as const))
  const period = { fromMs: END - DAY, toMs: END }

  it("counts whole days only", () => {
    assert.deepEqual(wholeDays(START + 3_600_000, START + 3 * DAY), [START + DAY, START + 2 * DAY])
  })

  it("stops at the first day the entity was absent", () => {
    const result = judgeRoutine({ entityDays: days(3, (index) => (index === 1 ? 0 : 300)), fromMs: END - 3 * DAY, toMs: END, period, final: false })
    assert.equal(result.verdict, "not-daily")
    assert.deepEqual([result.daysChecked, result.daysPresent], [3, 2])
  })

  it("asks for more history while every day so far is present", () => {
    assert.equal(judgeRoutine({ entityDays: days(3, () => 300), fromMs: END - 3 * DAY, toMs: END, period, final: false }).verdict, "continue")
  })

  it("is a routine when present on every day of a month, and the hunted day is within its usual range", () => {
    const result = judgeRoutine({ entityDays: days(30, (index) => 280 + (index % 5) * 10), fromMs: END - 30 * DAY, toMs: END, period, final: true })
    assert.equal(result.verdict, "routine")
    assert.equal(result.medianPerDay, 300)
  })

  it("is not, when the hunted day is ten times its usual day: the routine is there and this day is not part of it", () => {
    const result = judgeRoutine({ entityDays: days(30, (index) => (index === 29 ? 3000 : 300)), fromMs: END - 30 * DAY, toMs: END, period, final: true })
    assert.equal(result.verdict, "changed")
    assert.equal(result.periodPeak, 3000)
  })

  it("does not hold against the entity a day the whole source was silent, and needs a week at least", () => {
    const entity = days(10, (index) => (index === 4 ? 0 : 300))
    const source = days(10, (index) => (index === 4 ? 0 : 5000))
    assert.equal(judgeRoutine({ entityDays: entity, sourceDays: source, fromMs: END - 10 * DAY, toMs: END, period, final: true }).verdict, "routine")
    assert.equal(judgeRoutine({ entityDays: days(5, () => 300), fromMs: END - 5 * DAY, toMs: END, period, final: true }).verdict, "too-short")
  })

  it("says in one sentence what was found", () => {
    assert.match(
      routineReason({ entityId: `src_ip:${ROUTINE}`, field: "src_ip", value: ROUTINE, source: "web/web:access", verdict: "routine", daysChecked: 27, daysPresent: 27, medianPerDay: 300, periodPeak: 310, from: "2026-08-01T00:00:00.000Z", to: "2026-08-28T00:00:00.000Z" }),
      /10\.0\.0\.99 was present on all 27 days checked \(2026-08-01 to 2026-08-28\), about 300 event\(s\) a day.*routine, proposed as known benign for an analyst to approve/,
    )
  })
})

/** Daily counts per entity, for any window the check asks about. */
function perDay(value: string, dayStart: number): number {
  if (value === ROUTINE) return 300
  if (value === QUIET) return dayStart === SILENT_DAY ? 0 : 50
  if (value === BEACON) return 40
  if (value === FLOOD) return dayStart === END - DAY ? 21_000 : 0
  return 0
}

type AggregateResult = Awaited<ReturnType<ScriptedSplunkProvider["runAggregateSearch"]>>
function daily(search: Parameters<ScriptedSplunkProvider["runAggregateSearch"]>[0], count: (day: number) => number, from: string, to: string): AggregateResult {
  const rows = []
  for (let day = Math.floor((Number(from) * 1000) / DAY) * DAY; day < Number(to) * 1000; day += DAY) {
    if (count(day) > 0) rows.push({ _time: new Date(day).toISOString(), count: count(day) })
  }
  return { meta: { totalEvents: rows.reduce((sum, row) => sum + row.count, 0), returnedRows: rows.length, executedSpl: search.spl, window: search.window, outcome: rows.length > 0 ? "complete" : "no-data" }, columns: ["_time", "count"], rows } as AggregateResult
}

class DailyProvider extends ScriptedSplunkProvider {
  override async runAggregateSearch(search: Parameters<ScriptedSplunkProvider["runAggregateSearch"]>[0]) {
    const described = /src_ip="([\d.]+)".*\| fieldsummary/.exec(search.spl)
    if (described !== null) {
      this.seen.push(search.spl)
      const peer = described[1] === BEACON ? C2 : "10.0.0.40"
      const rows = [
        { field: "src_ip", count: 300, distinct_count: 1, values: JSON.stringify([{ value: described[1], count: 300 }]) },
        { field: "dest_ip", count: 300, distinct_count: 1, values: JSON.stringify([{ value: peer, count: 300 }]) },
      ]
      return { meta: { totalEvents: 300, returnedRows: rows.length, executedSpl: search.spl, window: search.window, outcome: "complete" }, columns: ["field", "count", "distinct_count", "values"], rows } as AggregateResult
    }
    const entity = /src_ip="([\d.]+)" "[\d.]+" earliest=(\d+) latest=(\d+) \| bin _time span=86400s/.exec(search.spl)
    const source = /^\| tstats count where .* earliest=(\d+) latest=(\d+) by _time span=86400s$/.exec(search.spl)
    if (entity === null && source === null) return super.runAggregateSearch(search)
    this.seen.push(search.spl)
    if (entity !== null) return daily(search, (day) => perDay(entity[1]!, day), entity[2]!, entity[3]!)
    return daily(search, (day) => (day === SILENT_DAY ? 0 : 5_000), source![1]!, source![2]!)
  }
}

const RANKING: ScriptedReply = {
  match: /\| stats count by src_ip/,
  rows: [{ src_ip: FLOOD, count: 21_000 }, { src_ip: OUTSIDE, count: 9_000 }, { src_ip: ROUTINE, count: 2_100 }, ...PEERS.map((peer) => ({ src_ip: peer, count: 20 }))],
}

class MemoryRegistry implements KnownBenignRegistry {
  readonly list: KnownBenignEntry[] = []
  readonly touched: string[] = []
  async entries() {
    return this.list
  }
  async confirm(input: Parameters<KnownBenignRegistry["confirm"]>[0]) {
    const id = `kb-${this.list.length + 1}`
    this.list.push({ id, source: input.source, field: input.field, value: input.value, reason: input.reason, origin: "agent", state: "proposed", medianPerDay: input.medianPerDay, expiresAt: "2026-09-28T00:00:00.000Z" })
    return id
  }
  async touch(ids: readonly string[]) {
    this.touched.push(...ids)
  }
}

const VERIFY: HuntAction = { type: "VERIFY_TELEMETRY", hypothesisId: H, concepts: ["http request"], reason: "confirm HTTP telemetry" }
const RANK: HuntAction = { type: "RUN_AGGREGATE_SEARCH", hypothesisId: H, objective: "rank sources", concepts: ["http request"], desiredTimeRangeSeconds: 7 * 86_400, groupBy: ["source"], reason: "rank" }
const INCONCLUSIVE: HuntAction = { type: "CONCLUDE_HUNT", hypothesisId: H, conclusion: "inconclusive", reason: "done" }

function hunt(script: readonly HuntAction[], registry?: KnownBenignRegistry) {
  const splunk = new DailyProvider(webEstate(), [RANKING])
  const planner = new RecordingPlanner(new FakeHuntPlanner(script))
  const controller = new HuntController({
    knowledge: webKnowledge(), splunk, planner, queryBudget: DEFAULT_HUNT_BUDGET, now: WEB_NOW,
    ...(registry === undefined ? {} : { knownBenign: registry }),
  })
  return { splunk, planner, controller, outcome: controller.run(WEB_SCAN_THREAT) }
}
const routineOf = (result: Awaited<ReturnType<typeof hunt>["outcome"]>, value: string) => result.summary.traced.routine?.find((check) => check.value === value)
const known = (value: string, state: KnownBenignEntry["state"] = "approved"): KnownBenignEntry => ({
  id: `kb-${value}`, source: "web/web:access", field: "src_ip", value, reason: "measured daily over 28 days", origin: "agent", state, medianPerDay: 300, expiresAt: "2026-09-28T00:00:00.000Z",
})

describe("the hunt checks no routine by itself", () => {
  it("searches nothing for routine, and records where each entity stood out so an analyst can order the check", async () => {
    const { splunk, outcome } = hunt([VERIFY, RANK, INCONCLUSIVE])
    const result = await outcome
    assert.equal(splunk.seen.filter((spl) => spl.includes("bin _time") || spl.startsWith("| tstats")).length, 0)
    assert.equal(result.summary.traced.routine, undefined)
    const flood = result.summary.traced.entities.find((entity) => entity.entityId === `src_ip:${FLOOD}`)
    assert.equal(flood?.source, "web/web:access")
    assert.equal(flood?.window?.latest, WEB_ESTATE_WINDOW.latest)
  })

  it("labels what an analyst approved, without a search, and does not investigate it by itself", async () => {
    const registry = new MemoryRegistry()
    registry.list.push(known(ROUTINE))
    const read: HuntAction = { type: "RUN_EVIDENCE_SEARCH", hypothesisId: H, objective: "read the busiest source", candidateEntityIds: [`src_ip:${ROUTINE}`], desiredTimeRangeSeconds: 7 * 86_400, maxSamplesRequested: 10, reason: "busiest" }
    const { splunk, planner, controller, outcome } = hunt([VERIFY, RANK, read, INCONCLUSIVE], registry)
    const result = await outcome
    assert.equal(routineOf(result, ROUTINE)?.verdict, "known-benign")
    assert.match(routineOf(result, ROUTINE)?.reason ?? "", /is known benign in web\/web:access: an analyst approved it\. It stays listed and ranked/)
    assert.deepEqual(registry.touched, [`kb-${ROUTINE}`])
    assert.equal(splunk.seen.filter((spl) => spl.includes("bin _time")).length, 0)
    // Still listed, with its measurements and the label.
    const entity = planner.states.at(-1)?.evidence.candidateEntities.find((candidate) => candidate.id === `src_ip:${ROUTINE}`)
    assert.match(entity?.knownBenign ?? "", /known benign/)
    assert.ok(entity?.standing !== undefined)
    // The read of its raw events is refused when it runs, not as an invalid action: no search was built for it.
    const records = controller.plannerLedger.all()
    assert.equal(records.every((record) => record.validation.accepted), true)
    const refused = records.find((record) => record.execution?.status === "refused")
    assert.match(refused?.execution?.detail ?? "", /stays listed and ranked, and the hunt does not investigate it by itself/)
    assert.equal(splunk.seen.some((spl) => spl.includes(`src_ip="${ROUTINE}"`)), false)
    assert.ok(summaryLines(result.summary).some((line) => /^routine: 10\.0\.0\.99 is known benign/.test(line)))
  })

  it("applies no proposal an analyst has not approved", async () => {
    const registry = new MemoryRegistry()
    registry.list.push(known(ROUTINE, "proposed"))
    const result = await hunt([VERIFY, RANK, INCONCLUSIVE], registry).outcome
    assert.equal(routineOf(result, ROUTINE), undefined)
    assert.deepEqual(registry.touched, [])
  })

  it("marks an entry an analyst revoked", async () => {
    const registry = new MemoryRegistry()
    registry.list.push(known(ROUTINE, "revoked"))
    const result = await hunt([VERIFY, RANK, INCONCLUSIVE], registry).outcome
    assert.equal(routineOf(result, ROUTINE)?.verdict, "overruled")
    assert.deepEqual(registry.touched, [])
  })
})

describe("a routine check an analyst orders", () => {
  const PERIOD = { earliest: new Date(END - DAY).toISOString(), latest: WEB_ESTATE_WINDOW.latest }
  const checker = (splunk: ScriptedSplunkProvider, registry?: KnownBenignRegistry) =>
    new RoutineChecker({ provider: splunk, budget: DEFAULT_HUNT_BUDGET, now: WEB_NOW, ...(registry === undefined ? {} : { registry }) })
  const order = (value: string) => ({ runId: "run-1", field: "src_ip", value, index: "web", sourcetype: "web:access", period: PERIOD })
  const entitySearches = (splunk: ScriptedSplunkProvider, value: string) => splunk.seen.filter((spl) => spl.includes(`src_ip="${value}" "${value}"`))

  it("reads three days back, then a week, two, three, and the rest of the estate, and proposes a routine", async () => {
    const splunk = new DailyProvider(webEstate(), [])
    const registry = new MemoryRegistry()
    const { check, searches } = await checker(splunk, registry).check(order(ROUTINE))
    assert.equal(check.verdict, "routine")
    assert.equal(check.medianPerDay, 300)
    assert.equal(check.daysChecked, 28)
    assert.equal(check.entryId, "kb-1")
    assert.match(check.reason, /proposed as known benign for an analyst to approve/)
    // Five daily steps, then what its events carry. Present every day: the source itself was never read.
    assert.equal(entitySearches(splunk, ROUTINE).length, 5)
    assert.equal(searches.length, 6)
    assert.match(searches.at(-1)?.spl ?? "", /src_ip="10\.0\.0\.99".*\| fieldsummary/)
    assert.ok(searches.every((search) => search.status === "ok" && Date.parse(search.latest) - Date.parse(search.earliest) <= 7 * DAY))
    assert.deepEqual(registry.list.map((entry) => [entry.source, entry.field, entry.value, entry.medianPerDay, entry.state]), [["web/web:access", "src_ip", ROUTINE, 300, "proposed"]])
  })

  it("never proposes a daily entity whose events carry an outside address: that is how a beacon looks", async () => {
    const registry = new MemoryRegistry()
    const { check } = await checker(new DailyProvider(webEstate(), []), registry).check(order(BEACON))
    assert.equal(check.verdict, "outbound")
    assert.deepEqual(check.outside, { field: "dest_ip", value: C2 })
    assert.match(check.reason, /carry an outside address \(198\.51\.100\.9 in dest_ip\).*not proposed as known benign/)
    assert.equal(registry.list.length, 0)
  })

  it("stops at the first day the entity was absent while the source had events", async () => {
    const splunk = new DailyProvider(webEstate(), [])
    const { check, searches } = await checker(splunk).check(order(FLOOD))
    assert.equal(check.verdict, "not-daily")
    assert.match(check.reason, /10\.0\.0\.77 was absent on 2 of 3 days checked/)
    assert.deepEqual(searches.map((search) => search.spl.startsWith("| tstats")), [false, true])
  })

  it("does not hold against the entity a day the whole source was silent", async () => {
    const { check } = await checker(new DailyProvider(webEstate(), [])).check(order(QUIET))
    assert.equal(check.verdict, "routine")
    assert.equal(check.daysChecked, 27)
  })

  it("learns the name the index summaries know a renamed source by, from a sample, and counts the source under it", async () => {
    const renamed = new (class extends DailyProvider {
      override async runAggregateSearch(search: Parameters<ScriptedSplunkProvider["runAggregateSearch"]>[0]) {
        const empty = { meta: { totalEvents: 0, returnedRows: 0, executedSpl: search.spl, window: search.window, outcome: "no-data" }, columns: [], rows: [] } as unknown as AggregateResult
        if (search.spl.startsWith("| tstats") && !search.spl.includes('(sourcetype="web:access:idx")')) {
          this.seen.push(search.spl)
          return empty
        }
        if (search.spl.includes("| head 100 | eval indexed_sourcetype=_sourcetype")) {
          this.seen.push(search.spl)
          const rows = [{ field: "indexed_sourcetype", count: 100, distinct_count: 1, values: JSON.stringify([{ value: "web:access:idx", count: 100 }]) }]
          return { ...empty, rows, columns: ["field", "count", "distinct_count", "values"] } as AggregateResult
        }
        return super.runAggregateSearch(search.spl.startsWith("| tstats") ? { ...search, spl: search.spl.replace('(sourcetype="web:access:idx")', "sourcetype=web:access") } : search)
      }
    })(webEstate(), [])
    const { check } = await checker(renamed).check(order(QUIET))
    // The day the whole source was silent is not held against the entity once the source is counted.
    assert.equal(check.verdict, "routine")
    assert.equal(check.daysChecked, 27)
    assert.equal(renamed.seen.filter((spl) => spl.includes("| head 100")).length, 1)
  })

  it("counts an absent day against the entity when the source's own count reads nothing (a renamed sourcetype)", async () => {
    const renamed = new (class extends DailyProvider {
      override async runAggregateSearch(search: Parameters<ScriptedSplunkProvider["runAggregateSearch"]>[0]) {
        if (search.spl.startsWith("| tstats")) {
          this.seen.push(search.spl)
          return { meta: { totalEvents: 0, returnedRows: 0, executedSpl: search.spl, window: search.window, outcome: "no-data" }, columns: ["_time", "count"], rows: [] } as AggregateResult
        }
        return super.runAggregateSearch(search)
      }
    })(webEstate(), [])
    const { check } = await checker(renamed).check(order(QUIET))
    assert.equal(check.verdict, "not-daily")
    // Once unreadable, the source is not counted again.
    assert.equal(renamed.seen.filter((spl) => spl.startsWith("| tstats")).length, 1)
  })

  it("judges no address outside the estate, and searches nothing for it", async () => {
    const splunk = new DailyProvider(webEstate(), [])
    const { check, searches } = await checker(splunk).check(order(OUTSIDE))
    assert.equal(check.verdict, "external")
    assert.equal(searches.length + splunk.seen.length, 0)
  })

  it("says unknown, and keeps nothing, when a search fails", async () => {
    const failing = new (class extends DailyProvider {
      override async runAggregateSearch(): Promise<never> {
        throw new Error("search head unavailable")
      }
    })(webEstate(), [])
    const registry = new MemoryRegistry()
    const { check, searches } = await checker(failing, registry).check(order(ROUTINE))
    assert.equal(check.verdict, "unknown")
    assert.equal(searches[0]?.status, "failed")
    assert.equal(registry.list.length, 0)
  })

  it("puts the result on the run's summary; a later check of the same entity replaces the earlier", () => {
    const event = (sequence: number, type: HuntEvent["type"], payload: JsonValue): HuntEvent => ({ version: 1, runId: "run-1", sequence, eventId: `e${sequence}`, type, at: "2026-08-29T00:00:00.000Z", payload })
    const check = (verdict: RoutineCheck["verdict"]): JsonValue => ({ check: { entityId: `src_ip:${FLOOD}`, field: "src_ip", value: FLOOD, source: "web/web:access", verdict, daysChecked: 3, daysPresent: 1, reason: verdict } })
    const summary = { verdict: { status: "inconclusive", termination: "concluded", detail: "" }, statistics: {}, traced: { entities: [] }, open: [] }
    const events = [event(1, "run.summarized", { kind: "summary", summary }), event(2, "routine.checked", check("unknown")), event(3, "routine.checked", check("not-daily"))]
    assert.deepEqual(summaryOf(events)?.traced.routine?.map((entry) => entry.verdict), ["not-daily"])
    assert.equal(summaryOf(events.slice(0, 1))?.traced.routine, undefined)
  })
})
