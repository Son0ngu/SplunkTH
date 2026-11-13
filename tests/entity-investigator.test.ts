/**
 * The investigation an analyst orders for one entity: what its latest events
 * carry, when it was active, and where else its value appears. Aggregates
 * only, each built by the one builder; a step that fails says nothing.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { searchWindow } from "../src/threat-hunting/planning/search-window.ts"
import { DEFAULT_HUNT_BUDGET } from "../src/threat-hunting/hunt-orchestrator.ts"
import { EntityInvestigator, type InvestigationRequest } from "../src/threat-hunting/runtime/entity-investigator.ts"
import { ScriptedSplunkProvider, type ScriptedReply } from "./support/scripted-splunk-provider.ts"
import { WEB_NOW, webEstate } from "./support/web-estate.ts"

const LOUD = "203.0.113.7"
const REQUEST: InvestigationRequest = {
  runId: "run-1",
  field: "src_ip",
  value: LOUD,
  index: "web",
  sourcetype: "web:access",
  window: searchWindow("2026-08-22T00:00:00.000Z", "2026-08-29T00:00:00.000Z"),
  otherSources: [{ index: "web", sourcetype: "web:access" }, { index: "net", sourcetype: "fw:traffic" }, { index: "host", sourcetype: "proc:start" }],
}
const field = (name: string, count: number, top: [string, number][]) => ({ field: name, count, distinct_count: top.length, values: JSON.stringify(top.map(([value, n]) => ({ value, count: n }))) })
const DESCRIBE: ScriptedReply = { match: /src_ip="203\.0\.113\.7".*\| head 250 .*fieldsummary/, rows: [field("bytes", 250, [["1322", 7], ["1288", 6]]), field("src_ip", 250, [[LOUD, 250]]), field("uri_path", 250, [["/admin", 90], ["/login", 60]]), field("dest_ip", 250, [["10.0.0.40", 250]]), field("date_wday", 250, [["monday", 250]]), field("indexed_sourcetype", 250, [["web:access", 250]])] }
const HOURLY: ScriptedReply = { match: /src_ip="203\.0\.113\.7".*bin _time span=3600s/, rows: [{ _time: "2026-08-24T08:00:00.000Z", count: 40 }, { _time: "2026-08-24T09:00:00.000Z", count: 900 }, { _time: "2026-08-25T02:00:00.000Z", count: 12 }] }
const FIREWALL: ScriptedReply = { match: /index=net sourcetype=fw:traffic "203\.0\.113\.7".*\| stats count \| sort - count$/, rows: [{ count: 77 }] }
const PROCESSES_DOWN: ScriptedReply = { match: /index=host sourcetype=proc:start/, error: "the indexer did not answer" }

const investigate = (replies: readonly ScriptedReply[]) => {
  const splunk = new ScriptedSplunkProvider(webEstate(), replies)
  return { splunk, result: new EntityInvestigator({ provider: splunk, budget: DEFAULT_HUNT_BUDGET, now: WEB_NOW }).investigate(REQUEST) }
}

describe("an entity's investigation", () => {
  it("describes its latest events, its hours and where else its value appears", async () => {
    const { splunk, result } = investigate([DESCRIBE, HOURLY, FIREWALL, PROCESSES_DOWN])
    const investigation = await result
    assert.equal(investigation.entityId, `src_ip:${LOUD}`)
    // Its own field, the sample's bookkeeping column and the platform's own fields say nothing about it. Names and addresses come
    // before counters, and a field with one value (its single target) before one with several.
    assert.deepEqual(investigation.fields?.map((entry) => [entry.field, entry.distinct, entry.top[0]?.value]), [["dest_ip", 1, "10.0.0.40"], ["uri_path", 2, "/admin"], ["bytes", 2, "1322"]])
    assert.deepEqual(investigation.activity, { events: 952, activeHours: 3, firstHour: "2026-08-24T08:00:00.000Z", lastHour: "2026-08-25T02:00:00.000Z", peakHour: "2026-08-24T09:00:00.000Z", peakEvents: 900 })
    // Its own source is not searched again; a source whose search failed has no count.
    assert.deepEqual(investigation.presence, [{ source: "net/fw:traffic", events: 77 }, { source: "host/proc:start" }])
    assert.deepEqual(investigation.searches.map((search) => [search.step, search.status]), [["describe", "ok"], ["activity", "ok"], ["presence", "ok"], ["presence", "failed"]])
    assert.equal(splunk.seen.length, 4)
    assert.ok(splunk.seen.every((spl) => !/\| head 10$/.test(spl)), "no raw events are read")
    assert.match(splunk.seen[2] ?? "", /^search index=net sourcetype=fw:traffic "203\.0\.113\.7" earliest=\d+ latest=\d+ \| stats count \| sort - count$/)
  })

  it("counts zero for a source whose search completed and matched nothing", async () => {
    const investigation = await investigate([DESCRIBE, HOURLY]).result
    assert.deepEqual(investigation.presence, [{ source: "net/fw:traffic", events: 0 }, { source: "host/proc:start", events: 0 }])
  })

  it("does not read an empty hourly count as no activity when the sample shows events of the entity", async () => {
    // The hourly search also asks for the value as text; here the events carry it only as an extracted field.
    const investigation = await investigate([DESCRIBE, FIREWALL]).result
    assert.equal(investigation.activity, undefined)
    const hourly = investigation.searches.find((search) => search.step === "activity")
    assert.equal(hourly?.status, "failed")
    assert.match(hourly?.reason ?? "", /no event carries the value as text, though the sample shows events of it/)
    // With no sample to contradict it, an empty hourly count is what it says: no event in the period.
    const quiet = await investigate([]).result
    assert.deepEqual(quiet.activity, { events: 0, activeHours: 0, firstHour: "", lastHour: "", peakHour: "", peakEvents: 0 })
    assert.equal(quiet.searches.find((search) => search.step === "activity")?.status, "ok")
  })

  it("does not read a result the server left unaccounted for as zero", async () => {
    // "Complete" with no rows is not the server saying the window held nothing.
    const investigation = await investigate([DESCRIBE, HOURLY, { match: /index=net sourcetype=fw:traffic/, rows: [], outcome: "complete" }]).result
    assert.deepEqual(investigation.presence[0], { source: "net/fw:traffic" })
    assert.match(investigation.searches.find((search) => search.source === "net/fw:traffic")?.reason ?? "", /ended complete with no rows/)
  })

  it("reports a step that did not complete as that, and keeps the others", async () => {
    const { result } = investigate([{ match: /fieldsummary/, error: "the search head is busy" }, HOURLY, FIREWALL])
    const investigation = await result
    assert.equal(investigation.fields, undefined)
    assert.equal(investigation.activity?.events, 952)
    assert.deepEqual(investigation.searches[0] && [investigation.searches[0].step, investigation.searches[0].status, investigation.searches[0].reason], ["describe", "failed", "the search head is busy"])
  })
})
