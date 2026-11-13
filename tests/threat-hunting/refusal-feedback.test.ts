/**
 * A refused action reaches the planner: the next state says what it sent and
 * why it did not run. A planner that is not told sends the same action again,
 * and four of those in a row end the hunt.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import type { HuntAction } from "../../src/threat-hunting/autonomy/actions.ts"
import { HuntController } from "../../src/threat-hunting/autonomy/hunt-controller.ts"
import { DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import { RecordingPlanner } from "../support/recording-planner.ts"
import { FakeHuntPlanner } from "../support/scripted-planner.ts"
import { ScriptedSplunkProvider } from "../support/scripted-splunk-provider.ts"
import { WEB_NOW, WEB_SCAN_HYPOTHESIS_ID as H, WEB_SCAN_THREAT, webEstate, webKnowledge } from "../support/web-estate.ts"

const WEEK = 7 * 24 * 60 * 60
const VERIFY: HuntAction = { type: "VERIFY_TELEMETRY", hypothesisId: H, concepts: ["http request"], reason: "confirm the telemetry" }
const DONE: HuntAction = { type: "CONCLUDE_HUNT", hypothesisId: H, conclusion: "inconclusive", reason: "done" }
// The state check refuses it: no aggregate surfaced the entity it leaves out.
const UNKNOWN_ENTITY: HuntAction = {
  type: "RUN_AGGREGATE_SEARCH",
  hypothesisId: H,
  objective: "rank sources behind one nobody ranked",
  concepts: ["http request"],
  desiredTimeRangeSeconds: WEEK,
  groupBy: ["source"],
  excludeEntityIds: ["src_ip:203.0.113.99"],
  reason: "who stands out behind it",
}

function hunt(script: readonly unknown[]) {
  const planner = new RecordingPlanner(new FakeHuntPlanner(script as readonly HuntAction[]))
  const controller = new HuntController({ knowledge: webKnowledge(), splunk: new ScriptedSplunkProvider(webEstate(), []), planner, queryBudget: DEFAULT_HUNT_BUDGET, now: WEB_NOW })
  return { planner, controller, outcome: controller.run(WEB_SCAN_THREAT) }
}

describe("a refused action", () => {
  it("is shown to the planner on its next turn, with what it sent and why it did not run", async () => {
    const { planner, controller, outcome } = hunt([VERIFY, UNKNOWN_ENTITY, DONE])
    await outcome
    const refused = controller.plannerLedger.all().find((record) => !record.validation.accepted)
    const message = refused?.validation.violations[0]?.message ?? ""
    assert.match(message, /src_ip:203\.0\.113\.99/)

    // The turn after the refusal reads it as its newest recent action.
    const shown = planner.states[2]?.recentActions.at(-1)
    assert.equal(shown?.turn, 2)
    assert.equal(shown?.type, "RUN_AGGREGATE_SEARCH")
    assert.equal(shown?.materialProgress, false)
    assert.match(shown?.summary ?? "", /^REFUSED, not executed\. You sent: \{"type":"RUN_AGGREGATE_SEARCH"/)
    assert.ok(shown?.summary.includes('"excludeEntityIds":["src_ip:203.0.113.99"]'), shown?.summary)
    assert.ok(!shown?.summary.includes("who stands out behind it"), "the planner's own reason is left out: it knows it")
    assert.equal(shown?.outcome, `refused: ${message}`)
    // The turn before it was not told of a refusal that had not happened.
    assert.ok(planner.states[1]?.recentActions.every((action) => !action.summary.startsWith("REFUSED")))
  })

  it("is shown when the reply is not an action of the closed set at all", async () => {
    const { planner, outcome } = hunt([VERIFY, { type: "RUN_SPL", spl: "search index=*", reason: "read everything" }, DONE])
    await outcome
    const shown = planner.states[2]?.recentActions.at(-1)
    assert.match(shown?.summary ?? "", /^REFUSED, not executed\. You sent: \{"type":"RUN_SPL"/)
    assert.match(shown?.outcome ?? "", /^refused: /)
    assert.ok((shown?.outcome.length ?? 0) > "refused: ".length)
  })

  it("is quoted in part when it is long, and its refusal is given whole", async () => {
    const long = { ...UNKNOWN_ENTITY, objective: "x".repeat(4_000) }
    const { planner, controller, outcome } = hunt([VERIFY, long, DONE])
    await outcome
    const shown = planner.states[2]?.recentActions.at(-1)
    assert.ok((shown?.summary.length ?? 0) <= 700, String(shown?.summary.length))
    assert.match(shown?.summary ?? "", /… \(cut\)$/)
    const refused = controller.plannerLedger.all().find((record) => !record.validation.accepted)
    assert.ok(shown?.outcome.includes(refused?.validation.violations[0]?.message ?? "no violation"))
  })
})
