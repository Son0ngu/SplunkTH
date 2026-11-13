/**
 * The hunt plan and ranking without a dominant actor.
 *
 * With `questionPlan` on, the planner first restates the brief as questions,
 * every search names the question it answers, and a conclusion waits for a
 * question no search has answered. An aggregate may leave entities out, so the
 * actor behind a dominant one can be ranked.
 *
 * Fixture: one source sends 21,000 of 22,500 requests (93%); behind it, one
 * source sends 1,100 and five send 80 each.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { validateAction } from "../../src/threat-hunting/autonomy/action-validator.ts"
import { actionFingerprint, type HuntAction } from "../../src/threat-hunting/autonomy/actions.ts"
import { DEFAULT_HUNT_BUDGET as DEFAULT_PLANNER_BUDGET } from "../../src/threat-hunting/autonomy/budget.ts"
import { HuntController } from "../../src/threat-hunting/autonomy/hunt-controller.ts"
import { summaryLines } from "../../src/threat-hunting/autonomy/hunt-summary.ts"
import { DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import { RecordingPlanner } from "../support/recording-planner.ts"
import { FakeHuntPlanner } from "../support/scripted-planner.ts"
import { ScriptedSplunkProvider, type ScriptedReply } from "../support/scripted-splunk-provider.ts"
import { WEB_NOW, WEB_SCAN_HYPOTHESIS_ID, WEB_SCAN_THREAT, webEstate, webKnowledge } from "../support/web-estate.ts"

const WEEK = 7 * 24 * 60 * 60
const H = WEB_SCAN_HYPOTHESIS_ID
const LOUD = "203.0.113.7"
const QUIET = "198.51.100.9"
const PEERS = [5, 6, 7, 8, 9].map((host) => `10.0.0.${host}`)
const rows = (values: readonly (readonly [string, number])[]) => values.map(([value, count]) => ({ src_ip: value, count }))

const WITHOUT_LOUD: ScriptedReply = { match: /NOT src_ip="203\.0\.113\.7".*\| stats count by src_ip/, rows: rows([[QUIET, 1_100], ...PEERS.map((peer) => [peer, 80] as const)]) }
const EVERYONE: ScriptedReply = { match: /\| stats count by src_ip/, rows: rows([[LOUD, 21_000], [QUIET, 1_100], ...PEERS.map((peer) => [peer, 80] as const)]) }

const VERIFY: HuntAction = { type: "VERIFY_TELEMETRY", hypothesisId: H, concepts: ["http request"], reason: "confirm HTTP telemetry" }
const PLAN: HuntAction = {
  type: "REFINE_HYPOTHESIS", hypothesisId: H, revisedStatement: "An external source scans the web application.",
  revisedObservables: ["request volume per source", "URI breadth per source"], reason: "state what the brief asks to measure",
}
const rank = (patch: Partial<Extract<HuntAction, { type: "RUN_AGGREGATE_SEARCH" }>> = {}): HuntAction => ({
  type: "RUN_AGGREGATE_SEARCH", hypothesisId: H, objective: "rank sources", concepts: ["http request"], desiredTimeRangeSeconds: WEEK, groupBy: ["src_ip"], reason: "rank", ...patch,
})
const INCONCLUSIVE: HuntAction = { type: "CONCLUDE_HUNT", hypothesisId: H, conclusion: "inconclusive", reason: "not carried" }

function hunt(script: readonly HuntAction[], questionPlan = true) {
  const splunk = new ScriptedSplunkProvider(webEstate(), [WITHOUT_LOUD, EVERYONE])
  const planner = new RecordingPlanner(new FakeHuntPlanner(script))
  const controller = new HuntController({
    knowledge: webKnowledge(), splunk, planner, queryBudget: DEFAULT_HUNT_BUDGET, questionPlan, now: WEB_NOW,
    huntBudget: { ...DEFAULT_PLANNER_BUDGET, maxInvalidActions: 4 },
  })
  return { splunk, planner, controller, outcome: controller.run(WEB_SCAN_THREAT) }
}
const refusals = (controller: HuntController) =>
  controller.plannerLedger.all().filter((record) => !record.validation.accepted).flatMap((record) => record.validation.violations.map((violation) => violation.message))

describe("the hunt plan", () => {
  it("refuses a search before the planner has stated the questions", async () => {
    const { splunk, controller, outcome } = hunt([VERIFY, rank(), PLAN, rank({ questionIds: ["q1"] }), INCONCLUSIVE])
    await outcome
    assert.match(refusals(controller)[0] ?? "", /no search before the hunt plan/)
    assert.equal(splunk.seen.length, 1)
  })

  it("turns the planner's observables into questions q1, q2, … and shows which searches answered each", async () => {
    const { planner, outcome } = hunt([VERIFY, PLAN, rank({ questionIds: ["q1"] }), INCONCLUSIVE, rank({ questionIds: ["q2"], measure: "distinct", measureField: "uri_path" }), INCONCLUSIVE])
    const result = await outcome
    assert.deepEqual(planner.states[1]?.evidence.questions, [])
    assert.deepEqual(planner.states[2]?.evidence.questions, [
      { id: "q1", text: "request volume per source", searches: [] },
      { id: "q2", text: "URI breadth per source", searches: [] },
    ])
    assert.deepEqual(planner.states[3]?.evidence.questions.map((question) => question.searches), [["s1"], []])
    assert.deepEqual(result.summary.traced.questions?.map((question) => question.searches), [["s1"], ["s2"]])
    assert.ok(summaryLines(result.summary).includes("question q2: URI breadth per source — answered by s2"))
  })

  it("refuses a search that names no question, or one that does not exist", async () => {
    const { controller, outcome } = hunt([VERIFY, PLAN, rank(), rank({ questionIds: ["q9"] }), rank({ questionIds: ["q1"] }), INCONCLUSIVE, rank({ questionIds: ["q2"], measure: "distinct", measureField: "uri_path" }), INCONCLUSIVE])
    await outcome
    const messages = refusals(controller)
    assert.equal(messages.filter((message) => /name the question\(s\) this search answers in `questionIds`, from: q1, q2/.test(message)).length, 2)
  })

  it("takes no conclusion while a question has no search, and takes it once each has one", async () => {
    const { planner, controller, outcome } = hunt([VERIFY, PLAN, rank({ questionIds: ["q1"] }), INCONCLUSIVE, rank({ questionIds: ["q2"], measure: "distinct", measureField: "uri_path" }), INCONCLUSIVE])
    assert.equal((await outcome).termination, "concluded")
    assert.match(refusals(controller)[0] ?? "", /cannot conclude `inconclusive` yet — question q2 has no search yet: URI breadth per source/)
    assert.ok(planner.states[3]?.unresolvedQuestions.includes("question q2 has no search yet: URI breadth per source"))
  })

  it("is off unless asked for: searches need no plan", async () => {
    const { splunk, outcome } = hunt([VERIFY, rank(), INCONCLUSIVE], false)
    assert.equal((await outcome).termination, "concluded")
    assert.equal(splunk.seen.length, 1)
  })
})

describe("ranking without a dominant actor", () => {
  it("tells the planner when one entity holds most of a ranking, until a search has ranked without it", async () => {
    const { planner, outcome } = hunt([VERIFY, rank(), rank({ excludeEntityIds: [`src_ip:${LOUD}`] }), INCONCLUSIVE], false)
    await outcome
    // 21,000 of 22,500 requests.
    assert.ok(planner.states[2]?.unresolvedQuestions.some((line) => line.startsWith(`src_ip:${LOUD} holds 93% of its ranking`)))
    assert.ok(!planner.states[3]?.unresolvedQuestions.some((line) => line.includes("holds 93%")))
  })

  it("builds the search without the entity, and ranks who stands out behind it", async () => {
    const { splunk, planner, outcome } = hunt([VERIFY, rank(), rank({ excludeEntityIds: [`src_ip:${LOUD}`] }), INCONCLUSIVE], false)
    await outcome
    assert.match(splunk.seen[1] ?? "", /^search index=web sourcetype=web:access NOT src_ip="203\.0\.113\.7" earliest=\d+ latest=\d+ \| stats count by src_ip \| eventstats count as population_size median\(count\) as population_median sum\(count\) as population_total \| sort - count$/)
    // 1,100 against a median of 80, among all seven and again among the six left: two facts, kept apart.
    assert.deepEqual(
      planner.states.at(-1)?.evidence.observations.filter((observation) => observation.entityId === `src_ip:${QUIET}`),
      [
        { entityId: `src_ip:${QUIET}`, dimension: "volume", ratioToMedian: 13.75, population: 7 },
        { entityId: `src_ip:${QUIET}`, dimension: "volume", ratioToMedian: 13.75, population: 6, within: `not src_ip="${LOUD}"` },
      ],
    )
  })

  it("accepts only observed entities, as a list, and treats the exclusion as another question", () => {
    assert.equal(validateAction(rank({ excludeEntityIds: [`src_ip:${LOUD}`] })).ok, true)
    assert.equal(validateAction({ ...rank(), excludeEntityIds: [] }).ok, false)
    assert.equal(validateAction({ ...rank(), questionIds: ["one"] }).ok, false)
    assert.notEqual(actionFingerprint(rank()), actionFingerprint(rank({ excludeEntityIds: [`src_ip:${LOUD}`] })))
  })

  it("refuses to leave out an entity nobody observed", async () => {
    const { controller, outcome } = hunt([VERIFY, rank(), rank({ excludeEntityIds: ["src_ip:192.0.2.1"] }), INCONCLUSIVE], false)
    await outcome
    assert.match(refusals(controller)[0] ?? "", /Only an observed entity can be left out/)
  })
})
