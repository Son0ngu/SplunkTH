/**
 * DET-01 Phase D — what a backtest MEANS, and what a cost estimate may claim.
 *
 * WHAT THIS FILE IS FOR
 *
 * Phase D closes the last edge of the pipeline with two readings that did not
 * exist before: a backtest's verdict, and a cost estimate's coherence. Both are
 * adversarial by nature, because both fail in the direction that LOOKS like
 * success:
 *
 *   a rule that was never tested reports zero firings, and zero firings reads as
 *   "the rule is quiet" — the reassuring outcome;
 *
 *   an estimate that was never taken reports nothing, and nothing reads as
 *   "cost is fine".
 *
 * Neither failure throws. Neither shows up in a passing hunt. That is why every
 * block below drives the failure it forbids and asserts the refusal, rather than
 * exercising the happy path and asserting it is pleasant.
 *
 * THE DEFECT THIS FILE EXISTS TO PREVENT, NAMED
 *
 * SAFETY.md records it as shipped: `#coverageInsufficient` returned `""`,
 * `if ("")` is falsy, and so every hunt where nothing mapped reported REFUTED
 * instead of INCONCLUSIVE. Phase D's four-way separation is the general form of
 * that fix, and the load-bearing assertion is not "the union has four members" —
 * it is that `not-run` is UNREACHABLE as `no-firing`, by construction rather
 * than by a branch someone remembered to write.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"
import { classifyBacktest, isInconclusive, refutes } from "../../src/threat-hunting/detection/backtest-outcome.ts"
import { isCostRefusal, readCost } from "../../src/threat-hunting/detection/cost-reading.ts"
import { buildProposal, ProposalRefusedError } from "../../src/threat-hunting/detection/detection-proposal.ts"
import type { BacktestResult } from "../../src/threat-hunting/detection/backtest-engine.ts"
import type { DetectionQueryPlan } from "../../src/threat-hunting/detection/detection-query-plan.ts"

const WINDOW = {
  earliest: "2025-01-01T00:00:00.000Z",
  latest: "2025-02-01T00:00:00.000Z",
  disjointnessProven: true as const,
}

/** A backtest that ran, with the given count and coverage. */
function tested(firings: number, coverage: BacktestResult["coverage"] = []): BacktestResult {
  return { candidateId: "candidate-1", window: WINDOW, firings, samples: [], entityFirings: [], coverage, warnings: [], evaluable: true }
}

/**
 * A backtest that never ran, in the shape the engine's `refused` path produces.
 *
 * The count is `0` on purpose and that is the entire point of the fixture: the
 * engine sets it deliberately, and a classifier that reads the count before
 * `evaluable` cannot tell this apart from a rule that was tested and stayed
 * quiet.
 *
 * The warning code is `negative-unestablished` for the same reason (TW-07). It
 * used to be `no-rows`, which is the code for "the search ran over the window
 * and found nothing" — the exact opposite of what happened here. `evaluable`
 * was already carrying the truth, and a code that agreed with the count instead
 * gave a reader who trusted it a second way to reach the wrong answer.
 */
function neverRan(): BacktestResult {
  return {
    candidateId: "candidate-1",
    window: WINDOW,
    firings: 0,
    samples: [],
    entityFirings: [],
    coverage: [],
    warnings: [{ code: "negative-unestablished", message: "the backtest could not be evaluated: provider unreachable" }],
    evaluable: false,
  }
}

/** A plan carrying only the coverage readings and null-result verdict under test. */
function planWith(coverage: DetectionQueryPlan["coverage"], zeroRowsMeans: "refuted" | "inconclusive"): DetectionQueryPlan {
  return {
    id: "plan-1",
    candidateId: "candidate-1",
    irId: "ir-1",
    datasource: { readings: [], expressible: true },
    telemetry: [],
    filters: [],
    exclusions: [],
    grouping: { mode: "none", by: [], floor: 0.5, belowGroupingFloor: [] },
    coverage,
    projection: ["process_command_line"],
    time: { lookbackSeconds: 3600, source: "generating-window" },
    evidence: {
      stage: "EVIDENCE",
      projectionLimit: 20,
      entityFields: ["host_name"],
      zeroRowsMeans,
      zeroRowsReason: "fixture",
    },
    openQuestions: [],
    compiledAt: "2026-09-01T00:00:00.000Z",
  }
}

describe("Phase D — the four-way backtest separation", () => {
  it("a backtest that never ran is not-run, whatever its firing count says", () => {
    const outcome = classifyBacktest(neverRan())
    assert.equal(outcome.kind, "not-run")
    // The count is carried, not hidden — a reader sees the zero and the verdict
    // beside it, which is the only way the two can be told apart afterwards.
    assert.equal(outcome.firings, 0)
    assert.equal(outcome.reason, "not-evaluable")
    assert.match(outcome.detail, /never tested/)
  })

  it("a firing count of zero on an untested backtest never reads as no-firing", () => {
    // The property, stated as the defect it prevents: this is the input that
    // made `#coverageInsufficient` report REFUTED, and it must not be able to
    // reach the refuting member of the union even when a plan says the rule
    // would have been readable had it run.
    const plan = planWith([{ subject: "process_command_line", state: "aligned", assumedCoverage: 0.96 }], "refuted")
    const outcome = classifyBacktest(neverRan(), plan)
    assert.equal(outcome.kind, "not-run")
    assert.notEqual(outcome.kind, "no-firing")
    assert.equal(refutes(outcome), false)
  })

  it("tests the four cases apart: matched, no-firing, inconclusive, not-run", () => {
    const adequate = planWith([{ subject: "process_command_line", state: "aligned", assumedCoverage: 0.96 }], "refuted")
    const thin = planWith([{ subject: "process_command_line", state: "coverage-drift", documentedCoverage: 0.9, liveCoverage: 0.12, assumedCoverage: 0.12 }], "inconclusive")

    assert.equal(classifyBacktest(tested(7), adequate).kind, "matched")
    assert.equal(classifyBacktest(tested(0), adequate).kind, "no-firing")
    assert.equal(classifyBacktest(tested(0), thin).kind, "inconclusive")
    assert.equal(classifyBacktest(neverRan(), adequate).kind, "not-run")
  })

  it("only no-firing refutes; matched, inconclusive and not-run do not", () => {
    const adequate = planWith([{ subject: "process_command_line", state: "aligned", assumedCoverage: 0.96 }], "refuted")
    assert.equal(refutes(classifyBacktest(tested(7), adequate)), false)
    assert.equal(refutes(classifyBacktest(tested(0), adequate)), true)
    assert.equal(refutes(classifyBacktest(tested(0))), false)
    assert.equal(refutes(classifyBacktest(neverRan())), false)
  })

  it("a zero row result under coverage drift is inconclusive, never a refutation", () => {
    // The brief's first adversarial test, and the exact `#coverageInsufficient`
    // scenario: the rule is real, the estate is sparse, and the empty result
    // says nothing about the rule.
    const drifted = planWith(
      [{ subject: "process_command_line", state: "coverage-drift", documentedCoverage: 0.9, liveCoverage: 0.12, assumedCoverage: 0.12 }],
      "inconclusive",
    )
    const outcome = classifyBacktest(tested(0, [{ field: "process_command_line", available: true, detail: "12% coverage" }]), drifted)
    assert.equal(outcome.kind, "inconclusive")
    assert.equal(outcome.adequacy, "insufficient")
    assert.equal(isInconclusive(outcome), true)
    assert.deepEqual(outcome.limitingFields, ["process_command_line"])
  })

  it("a zero row result with no plan at all is inconclusive, not a refutation", () => {
    // Absence of a plan is an UNKNOWN estate reading, never an adequate one.
    // A classifier that defaulted the other way would refute every rule whose
    // caller happened not to hold a plan.
    const outcome = classifyBacktest(tested(0, [{ field: "process_command_line", available: true, detail: "unmeasured" }]))
    assert.equal(outcome.kind, "inconclusive")
    assert.equal(outcome.adequacy, "unknown")
    assert.equal(refutes(outcome), false)
  })

  it("a field the backtest marked unusable is a limiting field, so its zero does not refute", () => {
    const outcome = classifyBacktest(tested(0, [{ field: "host_name", available: false, detail: "the estate does not carry this field" }]))
    assert.equal(outcome.kind, "inconclusive")
    assert.deepEqual(outcome.limitingFields, ["host_name"])
    assert.equal(outcome.reason, "field-absent")
  })

  it("an aligned plan reading with unmeasured coverage does not support a refutation", () => {
    // `undefined` coverage is not `0` coverage and neither is "good enough".
    // A reading that measured nothing cannot license the word "refuted".
    const unmeasured = planWith([{ subject: "process_command_line", state: "aligned" }], "refuted")
    const outcome = classifyBacktest(tested(0), unmeasured)
    assert.equal(outcome.kind, "inconclusive")
    assert.deepEqual(outcome.limitingFields, ["process_command_line"])
  })

  it("coverage does not enter the verdict for a rule that fired", () => {
    // Coverage bounds what a ZERO can mean; it has no bearing on a non-zero
    // reading. Asserted because the tempting refactor is to gate every branch on
    // adequacy, which would hide a firing rule behind its estate's sparsity.
    const thin = planWith([{ subject: "process_command_line", state: "coverage-drift", liveCoverage: 0.12, assumedCoverage: 0.12 }], "inconclusive")
    const outcome = classifyBacktest(tested(3), thin)
    assert.equal(outcome.kind, "matched")
    assert.deepEqual(outcome.limitingFields, [])
  })
})

describe("Phase D — a cost estimate may not claim reliability it cannot show", () => {
  it("an estimate with no measurement that calls itself reliable is refused", () => {
    const reading = readCost({ measured: [], unreliable: false })
    assert.equal(isCostRefusal(reading), true)
    assert.equal(isCostRefusal(reading) && reading.code, "reliability-unsupported")
  })

  it("an estimate whose measured windows all carry no figure is refused", () => {
    const reading = readCost({
      measured: [
        { window: "2025-01", scannedBytes: Number.NaN, rowsReturned: Number.NaN },
        { window: "2025-02", scannedBytes: Number.NaN, rowsReturned: Number.NaN },
      ],
      unreliable: false,
    })
    assert.equal(isCostRefusal(reading), true)
    assert.equal(isCostRefusal(reading) && reading.code, "measurement-empty")
  })

  it("an unreliable estimate carrying measurements is COHERENT and is not refused", () => {
    // §7 keeps `unreliable` precisely so a provider can say "here is a figure,
    // do not trust it". Refusing that would be this module inventing a policy
    // about how much confidence is enough.
    const reading = readCost({ measured: [{ window: "2025-01", scannedBytes: 1_000, rowsReturned: 4 }], unreliable: true })
    assert.equal(isCostRefusal(reading), false)
    assert.equal(!isCostRefusal(reading) && reading.measuredWindows.length, 1)
  })

  it("a measured cost of zero is a measurement and is not treated as unknown", () => {
    // The distinction the brief names, in the direction nobody tests: zero IS a
    // reading. Only absence is unknown.
    const reading = readCost({ measured: [{ window: "2025-01", scannedBytes: 0, rowsReturned: 0 }], unreliable: false })
    assert.equal(isCostRefusal(reading), false)
    assert.equal(!isCostRefusal(reading) && reading.measuredWindows.length, 1)
    assert.deepEqual(!isCostRefusal(reading) && reading.openQuestions, [])
  })

  it("an unreliable estimate raises an open question rather than a refusal", () => {
    const reading = readCost({ measured: [{ window: "2025-01", scannedBytes: 1_000, rowsReturned: 4 }], unreliable: true })
    assert.equal(isCostRefusal(reading), false)
    assert.equal(!isCostRefusal(reading) && reading.openQuestions.length, 1)
    assert.match(!isCostRefusal(reading) ? reading.openQuestions[0]! : "", /not measurements/)
  })

  it("never compares a figure against a budget, however large", () => {
    // §7: "an expensive rule is not an invalid rule". The module has no
    // threshold and no budget — asserted by driving an absurd figure through it
    // and requiring acceptance.
    const reading = readCost({
      measured: [{ window: "2025-01", scannedBytes: 10 ** 15, rowsReturned: 900_000_000 }],
      unreliable: false,
    })
    assert.equal(isCostRefusal(reading), false)
  })
})

describe("Phase D — the proposal boundary", () => {
  /** An overlap reading with nothing considered — the shape the analyzer returns for a gap. */
  function gap() {
    return { relationship: "gap" as const, considered: [] as readonly string[], recommendation: "no existing detection covers this behaviour" }
  }

  /** The minimum a proposal input needs, so each test varies exactly one thing. */
  function input(overrides: Partial<Parameters<typeof buildProposal>[0]> = {}) {
    return {
      candidate: { id: "candidate-1", hypothesisId: "hyp-1", existingDetection: gap() },
      ir: { candidateId: "candidate-1" },
      validation: { admissible: true as const, failures: [] },
      backtest: tested(0, [{ field: "process_command_line", available: true, detail: "96% coverage" }]),
      falsePositives: { findings: [], unattributed: 0, predicted: [], observed: [] },
      cost: { measured: [{ window: "2025-01", scannedBytes: 1_000, rowsReturned: 4 }], unreliable: false },
      existingDetection: gap(),
      overlapAtProposal: gap(),
      openQuestions: [] as readonly string[],
      ...overrides,
    } as Parameters<typeof buildProposal>[0]
  }

  it("refuses a proposal whose backtest never ran, even though its count is zero", () => {
    assert.throws(
      () => buildProposal(input({ backtest: neverRan() as never })),
      ProposalRefusedError,
    )
  })

  it("refuses a cost estimate that claims reliability with no measurement", () => {
    assert.throws(
      () => buildProposal(input({ cost: { measured: [], unreliable: false } })),
      (error: unknown) => error instanceof ProposalRefusedError && /reliability-unsupported/.test(error.message),
    )
  })

  it("does NOT refuse a rule merely for being expensive", () => {
    // The negative control for the block above: a coherent, very large estimate
    // builds. If cost ever becomes a gate, this test fails first.
    const proposal = buildProposal(
      input({ cost: { measured: [{ window: "2025-01", scannedBytes: 10 ** 14, rowsReturned: 900_000_000 }], unreliable: false } }),
    )
    assert.equal(proposal.status, "awaiting-human")
  })

  it("carries the backtest's verdict on the proposal, computed rather than accepted", () => {
    const proposal = buildProposal(input())
    assert.equal(proposal.outcome.kind, "inconclusive")
    assert.equal(proposal.outcome.candidateId, "candidate-1")
  })

  it("turns an inconclusive backtest into an open question, not a silent number", () => {
    const proposal = buildProposal(input())
    assert.equal(
      proposal.openQuestions.some((question) => /does not refute the rule and does not support it/.test(question)),
      true,
    )
  })

  it("turns an unreliable cost estimate into an open question", () => {
    const proposal = buildProposal(
      input({ cost: { measured: [{ window: "2025-01", scannedBytes: 1_000, rowsReturned: 4 }], unreliable: true } }),
    )
    assert.equal(proposal.openQuestions.some((question) => /not measurements/.test(question)), true)
  })

  it("leaves overlap validation untouched — a disagreement still raises its own question", () => {
    // Constraint 4 of the brief: the overlap reading must not change. A single
    // disagreement produces exactly one question, named after the overlap.
    const proposal = buildProposal(
      input({ overlapAtProposal: { ...gap(), relationship: "covered" as const } }),
    )
    const overlapQuestions = proposal.openQuestions.filter((question) => /Existing-detection overlap changed/.test(question))
    assert.equal(overlapQuestions.length, 1)
  })

  it("keeps both overlap readings on the proposal", () => {
    const proposal = buildProposal(
      input({ overlapAtProposal: { ...gap(), relationship: "duplicate-risk" as const } }),
    )
    assert.equal(proposal.existingDetection.relationship, "gap")
    assert.equal(proposal.overlapAtProposal.relationship, "duplicate-risk")
  })

  it("refuses a backtest outcome that describes a different candidate than the proposal", () => {
    assert.throws(
      () => buildProposal(input({ backtest: { ...tested(0), candidateId: "someone-else" } as never })),
      ProposalRefusedError,
    )
  })
})
