/**
 * Whitelist rules in a hunt: a value that belongs to an approved rule stays
 * in the ranking with its measurements and a label, and the hunt does not
 * investigate it by itself. Leaving it out of a ranking is allowed; a value a
 * person told the hunt to follow is followed.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { parseMember, WhitelistMatcher, type WhitelistRegistry, type WhitelistRule } from "../../src/threat-hunting/analysis/whitelist.ts"
import type { HuntAction } from "../../src/threat-hunting/autonomy/actions.ts"
import { HuntController } from "../../src/threat-hunting/autonomy/hunt-controller.ts"
import { DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import { RecordingPlanner } from "../support/recording-planner.ts"
import { FakeHuntPlanner } from "../support/scripted-planner.ts"
import { ScriptedSplunkProvider, type ScriptedReply } from "../support/scripted-splunk-provider.ts"
import { WEB_NOW, WEB_SCAN_HYPOTHESIS_ID, WEB_SCAN_THREAT, webEstate, webKnowledge } from "../support/web-estate.ts"

const H = WEB_SCAN_HYPOTHESIS_ID
const WEEK = 7 * 86_400
const GATEWAY = "10.9.0.4"
const LOUD = "203.0.113.7"
const rule = (extra: Partial<WhitelistRule> = {}): WhitelistRule => ({
  id: "3",
  name: "access gateways",
  reason: "every administrative session goes through them",
  condition: "none",
  members: ["10.9.0.0/28", "svc-backup"],
  state: "approved",
  createdBy: "ana",
  createdAt: "2026-08-01T00:00:00.000Z",
  ...extra,
})
const registry = (rules: readonly WhitelistRule[]): WhitelistRegistry => ({ rules: async () => rules })

// The gateway is the busiest source; one external source stands out behind it.
const RANKING: ScriptedReply = {
  match: /^search index=web sourcetype=web:access earliest=\d+ latest=\d+ \| stats count by src_ip /,
  rows: [{ src_ip: GATEWAY, count: 40_000 }, { src_ip: LOUD, count: 9_000 }, ...[320, 300, 290, 280, 270].map((count, index) => ({ src_ip: `10.0.0.${index + 5}`, count }))],
}
const BEHIND: ScriptedReply = {
  match: /NOT src_ip="10\.9\.0\.4".*\| stats count by src_ip /,
  rows: [{ src_ip: LOUD, count: 9_000 }, ...[320, 300, 290, 280, 270].map((count, index) => ({ src_ip: `10.0.0.${index + 5}`, count }))],
}
const EVENTS: ScriptedReply = { match: /src_ip="203\.0\.113\.7".*\| head/, events: ["/a", "/b"].map((uri_path) => ({ src_ip: LOUD, dest_ip: "10.0.0.40", uri_path, method: "GET", user_agent: "x", site: "s" })) }

const VERIFY: HuntAction = { type: "VERIFY_TELEMETRY", hypothesisId: H, concepts: ["http request"], reason: "confirm the telemetry" }
const RANK: HuntAction = { type: "RUN_AGGREGATE_SEARCH", hypothesisId: H, objective: "rank sources", concepts: ["http request"], desiredTimeRangeSeconds: WEEK, groupBy: ["source"], reason: "who stands out" }
const read = (value: string): HuntAction => ({ type: "RUN_EVIDENCE_SEARCH", hypothesisId: H, objective: `read ${value}`, candidateEntityIds: [`src_ip:${value}`], desiredTimeRangeSeconds: WEEK, maxSamplesRequested: 10, reason: "inspect" })
const DONE: HuntAction = { type: "CONCLUDE_HUNT", hypothesisId: H, conclusion: "inconclusive", reason: "done" }

function hunt(script: readonly HuntAction[], whitelist?: WhitelistRegistry) {
  const splunk = new ScriptedSplunkProvider(webEstate(), [BEHIND, RANKING, EVENTS])
  const planner = new RecordingPlanner(new FakeHuntPlanner(script))
  const controller = new HuntController({ knowledge: webKnowledge(), splunk, planner, queryBudget: DEFAULT_HUNT_BUDGET, now: WEB_NOW, ...(whitelist === undefined ? {} : { whitelist }) })
  return { splunk, planner, controller, outcome: controller.run(WEB_SCAN_THREAT) }
}
const refusals = (controller: HuntController): string[] => controller.plannerLedger.all().filter((record) => record.execution?.status === "refused").map((record) => record.execution?.detail ?? "")

describe("a whitelist rule's members", () => {
  it("are addresses, ranges or exact values, and a range too wide to mean anything is refused", () => {
    assert.deepEqual(parseMember(" 10.9.0.0/28 "), { ok: true, member: "10.9.0.0/28" })
    assert.deepEqual(parseMember("svc-backup"), { ok: true, member: "svc-backup" })
    assert.equal(parseMember("10.0.0.0/4").ok, false)
    assert.equal(parseMember("10.0.0.0/33").ok, false)
    assert.equal(parseMember("").ok, false)
    assert.equal(parseMember("a\nb").ok, false)
    assert.equal(parseMember(7).ok, false)
  })

  it("match an address inside a range and an exact value whatever its case", () => {
    const matcher = new WhitelistMatcher([rule()])
    assert.equal(matcher.match("10.9.0.4")?.name, "access gateways")
    assert.equal(matcher.match("10.9.0.16"), undefined)
    assert.equal(matcher.match("SVC-Backup")?.id, "3")
    assert.equal(matcher.match("svc-backup-2"), undefined)
    assert.equal(new WhitelistMatcher([]).match("10.9.0.4"), undefined)
  })
})

describe("a hunt under a whitelist rule", () => {
  it("keeps the member in the ranking with its numbers and the label", async () => {
    const { planner, outcome } = hunt([VERIFY, RANK, DONE], registry([rule()]))
    const result = await outcome
    const gateway = planner.states.at(-1)!.evidence.candidateEntities.find((entity) => entity.id === `src_ip:${GATEWAY}`)
    assert.equal(gateway?.count, 40_000)
    // 40,000 against the median of the seven: 300.
    assert.equal(gateway?.standing?.ratioToMedian, 133.33)
    assert.match(gateway?.knownBenign ?? "", /whitelisted by rule "access gateways": every administrative session goes through them/)
    const check = result.summary.traced.routine?.find((entry) => entry.value === GATEWAY)
    assert.equal(check?.verdict, "known-benign")
    assert.equal(check?.ruleId, "3")
  })

  it("refuses to investigate the member by itself, as a refusal of that step and not an invalid action", async () => {
    const narrowed: HuntAction = { ...RANK, objective: "what the gateway asks for", groupBy: ["request"], candidateEntityIds: [`src_ip:${GATEWAY}`] } as HuntAction
    const { splunk, controller, outcome } = hunt([VERIFY, RANK, read(GATEWAY), narrowed, DONE], registry([rule()]))
    await outcome
    assert.equal(controller.plannerLedger.all().every((record) => record.validation.accepted), true)
    assert.equal(refusals(controller).length, 2)
    assert.match(refusals(controller)[0] ?? "", /10\.9\.0\.4 is whitelisted by rule "access gateways".*does not investigate it by itself/)
    assert.equal(splunk.seen.some((spl) => /(?<!NOT )src_ip="10\.9\.0\.4"/.test(spl)), false, "no search was narrowed to the member")
  })

  it("lets the hunt leave the member out and investigate who stands out behind it", async () => {
    const behind: HuntAction = { ...RANK, objective: "rank without the gateway", excludeEntityIds: [`src_ip:${GATEWAY}`] } as HuntAction
    const { splunk, controller, outcome } = hunt([VERIFY, RANK, behind, read(LOUD), DONE], registry([rule()]))
    const result = await outcome
    assert.deepEqual(refusals(controller), [])
    assert.ok(splunk.seen.some((spl) => spl.includes('NOT src_ip="10.9.0.4"')))
    assert.ok(splunk.seen.some((spl) => spl.includes(`src_ip="${LOUD}"`) && spl.includes("| head")))
    assert.ok(result.summary.open.some((line) => /1 entity that stands out is whitelisted and was not investigated: src_ip:10\.9\.0\.4/.test(line)), result.summary.open.join(" | "))
  })

  it("labels nothing without a rule in force, and says so when the rules could not be read", async () => {
    const none = hunt([VERIFY, RANK, read(GATEWAY), DONE])
    await none.outcome
    assert.deepEqual(refusals(none.controller), [])
    const broken: WhitelistRegistry = { rules: async () => { throw new Error("the database is down") } }
    const unread = await hunt([VERIFY, RANK, DONE], broken).outcome
    assert.ok(unread.summary.open.some((line) => line === "the whitelist rules could not be read: this hunt applied no label from it"), unread.summary.open.join(" | "))
  })

  it("follows a value a person told the hunt to follow, whitelisted or not", async () => {
    const seeded = new HuntController({
      knowledge: webKnowledge(),
      splunk: new ScriptedSplunkProvider(webEstate(), [{ match: /"10\.9\.0\.4".*\| head/, events: [{ src_ip: GATEWAY, dest_ip: "10.0.0.40", uri_path: "/x", method: "GET", user_agent: "x", site: "s" }] }]),
      planner: new FakeHuntPlanner([
        VERIFY,
        { type: "RUN_EVIDENCE_SEARCH", hypothesisId: H, objective: "follow the seed", candidateEntityIds: [`observable:${GATEWAY}`], desiredTimeRangeSeconds: WEEK, maxSamplesRequested: 10, reason: "seed" },
        DONE,
      ]),
      queryBudget: DEFAULT_HUNT_BUDGET,
      now: WEB_NOW,
      whitelist: registry([rule()]),
      seeds: [{ value: GATEWAY, label: "attack network-destination" }],
    })
    await seeded.run(WEB_SCAN_THREAT)
    assert.deepEqual(refusals(seeded), [])
  })
})

describe("the summary of a hunt under a whitelist rule", () => {
  it("lists a whitelisted outlier among the suspects, marked", async () => {
    const result = await hunt([VERIFY, RANK, DONE], registry([rule()])).outcome
    const suspects = result.summary.traced.suspects ?? []
    assert.deepEqual(suspects.map((suspect) => [suspect.entityId, suspect.whitelisted ?? false]), [[`src_ip:${GATEWAY}`, true], [`src_ip:${LOUD}`, false]])
  })
})
