/**
 * An `isolated` whitelist rule says its members talk only to each other. A
 * hunt that meets a member checks that claim once, with two searches of its
 * own: a member seen beside an address outside the rule loses the label; a
 * check that could not be made leaves the label, said to be unverified.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import type { WhitelistRegistry, WhitelistRule } from "../../src/threat-hunting/analysis/whitelist.ts"
import type { HuntAction } from "../../src/threat-hunting/autonomy/actions.ts"
import { HuntController } from "../../src/threat-hunting/autonomy/hunt-controller.ts"
import { addressMembers, addressPair, IsolationChecker } from "../../src/threat-hunting/autonomy/isolation-check.ts"
import { DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import { searchWindow } from "../../src/threat-hunting/planning/search-window.ts"
import { ledgerView } from "../../src/threat-hunting/runtime/ledger-view.ts"
import { FakeHuntPlanner } from "../support/scripted-planner.ts"
import { ScriptedSplunkProvider, type ScriptedEstate, type ScriptedReply } from "../support/scripted-splunk-provider.ts"
import { WEB_NOW, WEB_SCAN_HYPOTHESIS_ID, WEB_SCAN_THREAT, webEstate, webKnowledge } from "../support/web-estate.ts"

const H = WEB_SCAN_HYPOTHESIS_ID
const WEEK = 7 * 86_400
const LAB = "10.50.0.7"
const RULE: WhitelistRule = { id: "5", name: "lab range", reason: "an isolated test network", condition: "isolated", members: ["10.50.0.0/24", "lab-jump01"], state: "approved", createdBy: "ana", createdAt: "2026-08-01T00:00:00.000Z" }
const WINDOW = searchWindow("2026-08-22T00:00:00.000Z", "2026-08-29T00:00:00.000Z")

/** The web estate, with samples that show which two of its fields hold addresses. */
function estate(): ScriptedEstate {
  const base = webEstate()
  return { ...base, fields: base.fields.map((field) => (field.name === "src_ip" || field.name === "dest_ip" ? { ...field, sampleValues: ["10.0.0.5", "203.0.113.7"] } : field)) }
}
const OUTBOUND = /\(?src_ip="10\.50\.0\.0\/24"\)? NOT \(?dest_ip="10\.50\.0\.0\/24"\)? dest_ip=\* .*\| stats count by src_ip /
const INBOUND = /\(?dest_ip="10\.50\.0\.0\/24"\)? NOT \(?src_ip="10\.50\.0\.0\/24"\)? src_ip=\* .*\| stats count by dest_ip /

describe("the isolation check of a whitelist rule", () => {
  /** `null`: a source without an address pair. */
  const check = (replies: readonly ScriptedReply[], fields: readonly [string, string] | null = ["src_ip", "dest_ip"], rule = RULE) => {
    const splunk = new ScriptedSplunkProvider(estate(), replies)
    return { splunk, result: new IsolationChecker({ provider: splunk, budget: DEFAULT_HUNT_BUDGET, now: WEB_NOW }).check({ rule, index: "web", sourcetype: "web:access", fields: fields ?? undefined, window: WINDOW }) }
  }

  it("compares address fields with the rule's addresses and ranges only", () => {
    assert.deepEqual(addressMembers(RULE), ["10.50.0.0/24"])
    assert.deepEqual(addressPair({ sourcetype: "web:access", fieldMapping: { source: "src_ip", destination: "dest_ip", request: "uri_path" } }, estate().fields), ["src_ip", "dest_ip"])
    assert.equal(addressPair({ sourcetype: "web:access", fieldMapping: { source: "src_ip", request: "uri_path" } }, estate().fields), undefined)
  })

  it("finds the pair in a source that names one end twice and carries hardware addresses", () => {
    const field = (name: string, sampleValues: string[]) => ({ name, type: "string", coverage: 1, sampleValues, sourcetype: "net:flow", verifiedAt: "2026-08-29T00:00:00.000Z" })
    const flow = [
      field("src_ip", ["203.0.113.7", "10.0.0.5"]),
      // The client's address under a second name, and two hardware addresses.
      field("c_ip", ["10.0.0.5", "203.0.113.7"]),
      field("dest_ip", ["10.0.0.40", "-"]),
      field("src_mac", ["00:0c:29:c4:02:7e"]),
      field("dest_mac", ["08:5b:0e:93:92:af"]),
      field("uri_path", ["/login"]),
    ]
    const mapping = (names: string[]) => ({ sourcetype: "net:flow", fieldMapping: Object.fromEntries(names.map((name) => [name, name])) })
    assert.deepEqual(addressPair(mapping(["src_ip", "c_ip", "dest_ip", "src_mac", "dest_mac", "uri_path"]), flow), ["src_ip", "dest_ip"])
    // Three different ends: no telling which two a connection runs between.
    assert.equal(addressPair(mapping(["src_ip", "dest_ip", "nat_ip"]), [...flow, field("nat_ip", ["198.51.100.9"])]), undefined)
    // Two fields with the same samples are still two ends when they are the only two.
    assert.deepEqual(addressPair(mapping(["src_ip", "c_ip"]), flow), ["src_ip", "c_ip"])
    // The mapping's roles name the two ends, whatever other address the source carries.
    const byRole = { sourcetype: "net:flow", fieldMapping: { source: "c_ip", destination: "dest_ip", request: "uri_path", nat_ip: "nat_ip", src_ip: "src_ip" } }
    assert.deepEqual(addressPair(byRole, [...flow, field("nat_ip", ["198.51.100.9"]), field("src_ip", ["192.0.2.1"])]), ["c_ip", "dest_ip"])
    // A role that maps to a field holding no address names no end.
    assert.equal(addressPair({ sourcetype: "net:flow", fieldMapping: { source: "uri_path", destination: "dest_ip", nat_ip: "nat_ip", c_ip: "c_ip", src_mac: "src_mac" } }, [...flow, field("nat_ip", ["198.51.100.9"])]), undefined)
  })

  it("holds when neither direction shows a member beside an outside address", async () => {
    const { splunk, result } = check([])
    const outcome = await result
    assert.equal(outcome.status, "holds")
    assert.equal(splunk.seen.length, 2)
    assert.match(splunk.seen[0] ?? "", OUTBOUND)
    assert.match(splunk.seen[1] ?? "", INBOUND)
  })

  it("is broken for the members a search returns, with their events from both directions", async () => {
    const outcome = await check([{ match: OUTBOUND, rows: [{ src_ip: LAB, count: 40 }] }, { match: INBOUND, rows: [{ dest_ip: LAB, count: 2 }, { dest_ip: "10.50.0.9", count: 1 }] }]).result
    assert.equal(outcome.status, "broken")
    assert.deepEqual(outcome.broken, [{ value: LAB, events: 42 }, { value: "10.50.0.9", events: 1 }])
  })

  it("stays unverified when a search does not complete, when the source has no address pair, or the rule no address", async () => {
    const failed = await check([{ match: OUTBOUND, error: "the indexer did not answer" }]).result
    assert.equal(failed.status, "unverified")
    assert.match(failed.reason ?? "", /did not complete/)
    assert.equal((await check([], null).result).reason, "this source does not carry exactly two address fields")
    assert.equal((await check([], ["src_ip", "dest_ip"], { ...RULE, members: ["lab-jump01"] }).result).reason, "the rule has no address or range among its members")
    // A member found outside is a finding even when the other direction failed.
    assert.equal((await check([{ match: OUTBOUND, rows: [{ src_ip: LAB, count: 3 }] }, { match: INBOUND, error: "down" }]).result).status, "broken")
  })
})

describe("a hunt that meets a member of an isolated rule", () => {
  const RANKING: ScriptedReply = { match: /^search index=web sourcetype=web:access earliest=\d+ latest=\d+ \| stats count by src_ip /, rows: [{ src_ip: LAB, count: 30_000 }, ...[320, 300, 290, 280, 270].map((count, index) => ({ src_ip: `10.0.0.${index + 5}`, count }))] }
  const EVENTS: ScriptedReply = { match: /src_ip="10\.50\.0\.7".*\| head/, events: [{ src_ip: LAB, dest_ip: "203.0.113.9", uri_path: "/x", method: "GET", user_agent: "x", site: "s" }] }
  const SCRIPT: HuntAction[] = [
    { type: "VERIFY_TELEMETRY", hypothesisId: H, concepts: ["http request"], reason: "confirm the telemetry" },
    { type: "RUN_AGGREGATE_SEARCH", hypothesisId: H, objective: "rank sources", concepts: ["http request"], desiredTimeRangeSeconds: WEEK, groupBy: ["source"], reason: "who stands out" },
    { type: "RUN_EVIDENCE_SEARCH", hypothesisId: H, objective: "read the loudest", candidateEntityIds: [`src_ip:${LAB}`], desiredTimeRangeSeconds: WEEK, maxSamplesRequested: 10, reason: "inspect" },
    { type: "CONCLUDE_HUNT", hypothesisId: H, conclusion: "inconclusive", reason: "done" },
  ]
  const registry: WhitelistRegistry = { rules: async () => [RULE] }
  const hunt = (replies: readonly ScriptedReply[], scripted: ScriptedEstate = estate()) => {
    const splunk = new ScriptedSplunkProvider(scripted, replies)
    const controller = new HuntController({ knowledge: webKnowledge(), splunk, planner: new FakeHuntPlanner(SCRIPT), queryBudget: DEFAULT_HUNT_BUDGET, now: WEB_NOW, whitelist: registry })
    return { splunk, controller, outcome: controller.run(WEB_SCAN_THREAT) }
  }
  const refused = (controller: HuntController): number => controller.plannerLedger.all().filter((record) => record.execution?.status === "refused").length

  it("keeps the label and investigates nothing by itself while the rule holds", async () => {
    const { splunk, controller, outcome } = hunt([RANKING, EVENTS])
    const result = await outcome
    assert.equal(refused(controller), 1)
    assert.equal(splunk.seen.filter((spl) => /NOT \(?(?:src|dest)_ip=/.test(spl)).length, 2, "the rule was checked once, in both directions")
    assert.equal(result.summary.traced.routine?.find((check) => check.value === LAB)?.ruleId, "5")
    assert.equal(result.summary.open.some((line) => line.includes("was not checked") || line.includes("outside the rule") || line.includes("unverified")), false)
    // The check's two searches are the hunt's own: on its query ledger as discovery, with what they returned.
    const checks = controller.queryLedger.all().filter((record) => record.id.startsWith("query-isolation-"))
    assert.deepEqual(checks.map((record) => [record.stage, record.executionStatus, record.intent.concept]), [["DISCOVERY", "ok", "whitelist isolation"], ["DISCOVERY", "ok", "whitelist isolation"]])
    assert.match(checks[0]?.generatedSPL ?? "", OUTBOUND)
  })

  it("drops the label of a member seen talking outside the rule, investigates it like any entity, and says why", async () => {
    const { controller, outcome } = hunt([{ match: OUTBOUND, rows: [{ src_ip: LAB, count: 40 }] }, RANKING, EVENTS])
    const result = await outcome
    assert.equal(refused(controller), 0, "the read of its raw events ran")
    assert.equal(result.summary.traced.routine?.find((check) => check.value === LAB), undefined)
    assert.ok(result.summary.open.some((line) => line === 'whitelist rule "lab range" says its members talk only to each other, and in web/web:access from 2026-08-22T00:00 to 2026-08-29T00:00 10.50.0.7 (40 event(s)) was seen with an address outside the rule: it is treated as not whitelisted'), result.summary.open.join(" | "))
    // The ledger does not label it again from the rules in force now, and says why.
    const view = ledgerView({ ledger: result.ledger!, events: [], labelNow: () => "10.50.0.7 is whitelisted by rule \"lab range\": an isolated test network" })
    const row = view.rows.find((entry) => entry.entityId === `src_ip:${LAB}`)
    assert.equal(row?.labelNow, undefined)
    assert.match(row?.labelBroken ?? "", /whitelist rule "lab range" does not hold for it: 40 event\(s\)/)
  })

  it("applies the label unverified, and says so, where the source cannot show a connection", async () => {
    // One address field only: the member is recognised, and no search can tell whom it talks to.
    const base = webEstate()
    const oneAddress: ScriptedEstate = { ...base, fields: base.fields.map((field) => (field.name === "src_ip" ? { ...field, sampleValues: ["10.0.0.5", "203.0.113.7"] } : field)) }
    const { splunk, controller, outcome } = hunt([RANKING, EVENTS], oneAddress)
    const result = await outcome
    assert.equal(refused(controller), 1)
    assert.equal(splunk.seen.some((spl) => /NOT \(?(?:src|dest)_ip=/.test(spl)), false, "no search was made")
    assert.ok(result.summary.open.some((line) => line === 'whitelist rule "lab range" (isolated) was not checked in web/web:access: this source does not carry exactly two address fields. Its label is applied unverified'), result.summary.open.join(" | "))
  })

  it("says that a member labelled by name was not read by the check, and that one direction was not read", async () => {
    // The rule also names a host; the ranking is by a field that holds names.
    const NAMES: ScriptedReply = { match: /\| stats count by site /, rows: [{ site: "lab-jump01", count: 9_000 }, ...[320, 300, 290, 280, 270].map((count, index) => ({ site: `site-${index}`, count }))] }
    const bySite: HuntAction[] = [SCRIPT[0]!, { ...SCRIPT[1]!, objective: "rank sites", groupBy: ["site"] } as HuntAction, SCRIPT[3]!]
    const splunk = new ScriptedSplunkProvider(estate(), [{ match: OUTBOUND, rows: [{ src_ip: "10.50.0.9", count: 3 }] }, { match: INBOUND, error: "down" }, NAMES])
    const controller = new HuntController({ knowledge: webKnowledge(), splunk, planner: new FakeHuntPlanner(bySite), queryBudget: DEFAULT_HUNT_BUDGET, now: WEB_NOW, whitelist: registry })
    const open = (await controller.run(WEB_SCAN_THREAT)).summary.open
    assert.ok(open.some((line) => line === 'whitelist rule "lab range" (isolated) labels lab-jump01 by name: the isolation check compares addresses and did not read it. The label is applied unverified'), open.join(" | "))
    assert.ok(open.some((line) => line.endsWith("it is treated as not whitelisted. One direction of the check did not complete: the rule's other members are labelled unverified")), open.join(" | "))
    // The search that failed is on the ledger as failed, not as a reading.
    assert.deepEqual(controller.queryLedger.all().filter((record) => record.id.startsWith("query-isolation-")).map((record) => record.executionStatus), ["ok", "error"])
  })
})
