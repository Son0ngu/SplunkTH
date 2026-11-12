/** Scenario parsing and the pure scoring of evaluation runs. */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { parseScenario } from "../src/model/eval/scenario.ts"
import { scoreRun, summarize, type EvalFacts } from "../src/model/eval/score.ts"

const SCENARIO = {
  id: "web-scan",
  threat: { id: "web-scan", kind: "threat-intelligence", title: "Scanning", text: "Hunt HTTP telemetry for a scanning source." },
  expect: { verdict: "supported", findingAnyOf: ["203.0.113.7"], entity: { field: "src_ip", value: "203.0.113.7" }, maxPlannerTurns: 8 },
}
const facts = (patch: Partial<EvalFacts> = {}): EvalFacts => ({
  finalStatus: "supported", termination: "concluded", plannerTurns: 6, invalidTurns: 0, searches: 3,
  evidenceEntities: [{ field: "src_ip", value: "203.0.113.7" }],
  findings: [{ field: "src_ip", value: "203.0.113.7", carriedByEvidence: true }],
  elapsedMs: 1000, ...patch,
})
const check = (patch: Partial<EvalFacts>, name: string, scenario: unknown = SCENARIO) =>
  scoreRun(parseScenario(scenario), facts(patch)).checks.find((entry) => entry.name === name)

describe("evaluation scenarios", () => {
  it("parses a complete scenario", () => {
    assert.deepEqual(parseScenario(SCENARIO), SCENARIO)
  })

  it("names the missing field", () => {
    assert.throws(() => parseScenario({ ...SCENARIO, expect: {} }), /scenario\.expect\.verdict/)
    assert.throws(() => parseScenario({ ...SCENARIO, threat: { ...SCENARIO.threat, title: "" } }), /scenario\.threat\.title/)
    assert.throws(() => parseScenario({ ...SCENARIO, expect: { verdict: "supported", findingAnyOf: [] } }), /scenario\.expect\.findingAnyOf/)
  })

  it("refuses an unknown verdict", () => {
    assert.throws(() => parseScenario({ ...SCENARIO, expect: { verdict: "maybe" } }), /must be one of/)
  })
})

describe("scoring a run", () => {
  it("passes when everything matches", () => {
    const score = scoreRun(parseScenario(SCENARIO), facts())
    assert.equal(score.passed, true)
    assert.deepEqual(score.checks.map((entry) => [entry.name, entry.ok]), [["terminated", true], ["verdict", true], ["entity", true], ["finding", true], ["turns", true]])
  })

  it("fails on the wrong verdict and says both values", () => {
    const verdict = check({ finalStatus: "inconclusive" }, "verdict")
    assert.equal(verdict?.ok, false)
    assert.match(verdict?.detail ?? "", /expected supported, got inconclusive/)
  })

  it("fails when the hunt did not conclude", () => {
    assert.equal(check({ termination: "planner-error" }, "terminated")?.ok, false)
  })

  it("matches the expected entity by value, and by field when one is expected", () => {
    const anyField = { ...SCENARIO, expect: { ...SCENARIO.expect, entity: { value: "203.0.113.7" } } }
    assert.equal(check({ evidenceEntities: [{ field: "c_ip", value: "203.0.113.7" }] }, "entity", anyField)?.ok, true)
    assert.equal(check({ evidenceEntities: [{ field: "c_ip", value: "203.0.113.7" }] }, "entity")?.ok, false)
  })

  it("judges the finding by what it names, without case, and fails without one", () => {
    const named = { ...SCENARIO, expect: { verdict: "supported", findingAnyOf: ["BOB.SMITH", "host-9"] } }
    assert.equal(check({ findings: [{ field: "Image", value: "C:\\Users\\bob.smith\\x.exe", carriedByEvidence: false }] }, "finding", named)?.ok, true)
    assert.equal(check({ findings: [{ field: "src_ip", value: "198.51.100.1", carriedByEvidence: true }] }, "finding")?.ok, false)
    const none = scoreRun(parseScenario(SCENARIO), facts({ findings: [] }))
    assert.match(none.checks.find((entry) => entry.name === "finding")?.detail ?? "", /got no finding/)
  })

  it("passes when any of several findings names the answer, and counts the others as false positives", () => {
    const score = scoreRun(
      parseScenario(SCENARIO),
      facts({ findings: [{ field: "src_ip", value: "198.51.100.1", carriedByEvidence: false }, { field: "src_ip", value: "203.0.113.7", carriedByEvidence: false }] }),
    )
    assert.equal(score.checks.find((entry) => entry.name === "finding")?.ok, true)
    assert.deepEqual([score.truePositives, score.falsePositives, score.missed], [1, 1, []])
    const missed = scoreRun(parseScenario(SCENARIO), facts({ findings: [{ field: "src_ip", value: "198.51.100.1", carriedByEvidence: false }] }))
    assert.deepEqual([missed.truePositives, missed.falsePositives, missed.missed], [0, 1, ["203.0.113.7"]])
  })

  it("fails when the turn limit is exceeded", () => {
    assert.equal(check({ plannerTurns: 9 }, "turns")?.ok, false)
  })
})

describe("summarising runs", () => {
  it("gives rates and medians", () => {
    const scenario = parseScenario(SCENARIO)
    const scores = [
      scoreRun(scenario, facts({ plannerTurns: 6, invalidTurns: 0, elapsedMs: 100 })),
      scoreRun(scenario, facts({ plannerTurns: 8, invalidTurns: 1, elapsedMs: 300 })),
      // Wrong verdict, right finding: counted in the finding rate, not as passed.
      scoreRun(scenario, facts({ plannerTurns: 10, invalidTurns: 2, elapsedMs: 200, finalStatus: "inconclusive" })),
    ]
    // 2 of 3 passed; 3 invalid of 24 turns.
    assert.deepEqual(summarize(scores), { runs: 3, passed: 2, passRate: 0.667, findingRate: 1, validTurnRate: 0.875, medianTurns: 8, medianElapsedMs: 200 })
  })

  it("is all zeros for no runs", () => {
    assert.deepEqual(summarize([]), { runs: 0, passed: 0, passRate: 0, findingRate: 0, validTurnRate: 0, medianTurns: 0, medianElapsedMs: 0 })
  })
})
