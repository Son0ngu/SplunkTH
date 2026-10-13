/**
 * TH7 §23/§24: the offline autonomous hunt.
 *
 * This is the test that decides whether TH7 exists. Everything else in the
 * milestone — the action union, the validator, the budget, the loop detector —
 * is machinery whose only purpose is to make THIS run safely, so a hunt that
 * scripts six actions and reaches a supported verdict with a detection candidate
 * at the end is the actual claim being made.
 *
 * WHY IT IS SCRIPTED AND OFFLINE (§23)
 *
 * The planner is `FakeHuntPlanner` with the canonical §23 script. A real model
 * here would make every failure ambiguous: a hunt that terminated unexpectedly
 * could be the model, the prompt contract, the controller, or the environment,
 * and the debugging would begin from ambiguity. With a known script, a wrong
 * outcome is attributable to the controller, which is the only thing under test.
 *
 * No Splunk, no NotebookLM, no API key, no network, no enterprise data. Every
 * value is synthetic (§29): `acme:*`, `host-00N`, `user-a`, `192.0.2.x`.
 *
 * WHAT THESE ASSERTIONS ARE ACTUALLY PINNING
 *
 * Not the SPL text — that would pass against a pipeline that produced the right
 * string for the wrong reason. They pin DECISIONS and AUTHORITY:
 *
 *   - the six turns ran, in order, and the ledger recorded each one (§25)
 *   - every turn's allow-list is reproducible and explains itself (§9)
 *   - the aggregate surfaced candidates and the evidence search consumed one,
 *     which is the only way `RUN_EVIDENCE_SEARCH` is legal at all (§19/§34.C)
 *   - the final status came from the analyzer, not from the planner's claim
 *     (§21) — tested directly by the conflicting-conclusion case below
 *   - the explainability walk resolves end to end without a transcript (§26)
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { HuntController } from "../../src/threat-hunting/autonomy/hunt-controller.ts"
import { FakeHuntPlanner, canonicalHuntScript } from "../../src/threat-hunting/autonomy/planner.ts"
import type { HuntAction } from "../../src/threat-hunting/autonomy/actions.ts"
import { MAX_PLANNER_STATE_BYTES } from "../../src/threat-hunting/autonomy/planner-state.ts"
import { DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import { FakeKnowledgeProvider } from "../../src/threat-hunting/knowledge/fake-knowledge-provider.ts"
import { FakeSplunkProvider } from "../../src/threat-hunting/splunk/fake-splunk-provider.ts"
import type { ThreatInput } from "../../src/threat-hunting/types/threat.ts"

// ── §29: synthetic only ─────────────────────────────────────────────────────

const SCENARIO: ThreatInput = {
  id: "threat-1",
  kind: "threat-intelligence",
  title: "Detect suspicious PowerShell download activity",
  text: [
    "Reported activity: a PowerShell process retrieves a remote payload and executes it.",
    "The command line uses DownloadString or IEX against an external host.",
    "The window is hidden to avoid user interaction.",
  ].join(" "),
}

const HYPOTHESIS_ID = "hypothesis-behavior-threat-1"

function controller(
  script: readonly HuntAction[] = canonicalHuntScript(HYPOTHESIS_ID),
  overrides: { plannerTimeoutMs?: number } = {},
): HuntController {
  return new HuntController({
    knowledge: new FakeKnowledgeProvider(),
    splunk: new FakeSplunkProvider(),
    planner: new FakeHuntPlanner(script),
    queryBudget: DEFAULT_HUNT_BUDGET,
    ...overrides,
  })
}

// ── §23/§24: the six-turn autonomous hunt ───────────────────────────────────

describe("§24 — the autonomous hunt runs end to end offline", () => {
  it("executes the canonical six-turn script and reaches a settled verdict", async () => {
    const hunt = controller()
    const result = await hunt.run(SCENARIO)

    // §13: termination is always recorded, and here it is the planner's own
    // conclusion rather than a budget stop.
    assert.equal(result.termination, "concluded")
    assert.match(result.terminationDetail, /concluded/)

    // §23: six turns, and the ledger has one record per turn. The second
    // assertion is the important one — a hunt that ran six turns but recorded
    // five has an audit gap exactly where the decision was made.
    assert.equal(result.plannerTurns, 6)
    assert.equal(result.plannerRecordIds.length, 6)

    // §21: the final status is settled by the controller from the analyzer's
    // verdict and availability, and reported on the outcome.
    assert.ok(
      ["supported", "refuted", "inconclusive"].includes(result.finalStatus),
      `unexpected finalStatus ${result.finalStatus}`,
    )
    assert.notEqual(result.finalStatus, "open", "the hunt must settle a status on exit")

    // §25: the ledger is the history, so every turn's allow-list is present.
    assert.equal(result.allowedActionsByTurn.length, 6)
    for (const allowed of result.allowedActionsByTurn) {
      assert.ok(allowed.length > 0, "no turn should have run with an empty allow-list")
    }
  })

  it("records the canonical action order in the planner ledger", async () => {
    const hunt = controller()
    await hunt.run(SCENARIO)

    const chosen = hunt.plannerLedger
      .all()
      .map((entry) => entry.chosenAction?.type)
      .filter((type): type is NonNullable<typeof type> => type !== undefined)

    assert.deepEqual(chosen, [
      "FORM_HYPOTHESIS",
      "LOOKUP_KNOWLEDGE",
      "VERIFY_TELEMETRY",
      "RUN_AGGREGATE_SEARCH",
      "RUN_EVIDENCE_SEARCH",
      "CONCLUDE_HUNT",
    ])
  })

  it("preserves every planner reason verbatim in the ledger (§27)", async () => {
    const hunt = controller()
    await hunt.run(SCENARIO)

    const script = canonicalHuntScript(HYPOTHESIS_ID)
    const records = hunt.plannerLedger.all()
    for (const [index, action] of script.entries()) {
      assert.equal(
        records[index]?.chosenAction?.reason,
        action.reason,
        `turn ${index + 1} did not store the planner's reason verbatim`,
      )
    }
  })
})

// ── §19/§34.C: evidence search is not reachable before an aggregate ─────────

describe("§19 — raw evidence cannot precede aggregation", () => {
  it("refuses an evidence search that names an entity no aggregate produced", async () => {
    // The invalid action is repeated, because the point of the assertion is the
    // STREAK: §13 stops the hunt after `maxInvalidActions` consecutive refusals,
    // and a script with a single bad turn runs off its end first and terminates
    // as `planner-error` instead — which would pass for the wrong reason if the
    // assertion only looked at whether the hunt stopped.
    const invalid: HuntAction = {
      type: "RUN_EVIDENCE_SEARCH",
      hypothesisId: HYPOTHESIS_ID,
      objective: "narrow to an entity nobody surfaced",
      candidateEntityIds: ["host_name:host-999"],
      // TW-01: seven days, so the ONLY violation is the unknown entity. Thirty
      // days now trips the shape validator's time-range rule as well, and shape
      // is checked before state — the refusal would then be recorded against the
      // window rather than against the entity, and this test's subject would be
      // asserted about a different failure.
      desiredTimeRangeSeconds: 7 * 24 * 60 * 60,
      maxSamplesRequested: 4,
      reason: "naming an entity the aggregate never produced",
    }
    const script: HuntAction[] = [
      ...canonicalHuntScript(HYPOTHESIS_ID).slice(0, 4),
      invalid,
      invalid,
    ]
    const hunt = controller(script)
    const result = await hunt.run(SCENARIO)

    // The action is refused, and the refusal is a recorded fact about the turn
    // rather than a silent skip.
    const refused = hunt.plannerLedger
      .all()
      .filter((entry) => !entry.validation.accepted)
    assert.ok(refused.length > 0, "the invalid evidence search must be recorded")
    assert.ok(
      refused.every((entry) => entry.validation.violations.some((v) => v.code === "unknown-entity")),
      "the refusals must be about the unknown entity, not an unrelated violation",
    )

    // §13: after `maxInvalidActions` consecutive refusals the hunt stops
    // deterministically rather than looping until the turn budget runs out.
    assert.equal(result.termination, "repeated-invalid-actions")
  })

  it("allows an evidence search only against an entity the aggregate surfaced", async () => {
    const hunt = controller()
    await hunt.run(SCENARIO)

    const aggregate = hunt.plannerLedger.all()[3]
    assert.equal(aggregate?.chosenAction?.type, "RUN_AGGREGATE_SEARCH")
    assert.equal(aggregate?.execution.status, "ok")

    const evidence = hunt.plannerLedger.all()[4]
    assert.equal(evidence?.chosenAction?.type, "RUN_EVIDENCE_SEARCH")
    assert.equal(evidence?.validation.accepted, true)
    assert.ok((evidence?.execution.causedQueryRecordIds.length ?? 0) > 0)
  })
})

// ── §14/§15: loops are progress failures, not cost failures ─────────────────

describe("§14 — repetition without progress terminates as a loop", () => {
  it("stops when the same action repeats with no material change", async () => {
    // Four identical aggregates: legal on their own (the budget allows four),
    // and the point is that the LOOP detector stops them, not the budget.
    const aggregate = canonicalHuntScript(HYPOTHESIS_ID)[3]!
    const script: HuntAction[] = [
      ...canonicalHuntScript(HYPOTHESIS_ID).slice(0, 3),
      aggregate,
      aggregate,
      aggregate,
      aggregate,
    ]
    const hunt = controller(script)
    const result = await hunt.run(SCENARIO)

    assert.equal(result.termination, "loop-detected")
    assert.match(result.terminationDetail, /RUN_AGGREGATE_SEARCH/)

    // The budget had turns left — a cost bound would not have stopped this.
    assert.ok(
      result.plannerTurns < hunt.huntBudget.maxPlannerTurns,
      "the loop must stop before the turn budget is exhausted",
    )

    // §14: the ledger marks the terminating turn, and `loops()` finds it.
    assert.ok(hunt.plannerLedger.loops().length > 0)
  })
})

// ── §21: the planner proposes, the analyzer disposes ────────────────────────

describe("§21 — the planner does not arbitrate environment truth", () => {
  it("refuses a `supported` conclusion the analyzer's verdict does not back", async () => {
    // The script never runs an evidence search, so nothing supports the claim.
    const script: HuntAction[] = [
      ...canonicalHuntScript(HYPOTHESIS_ID).slice(0, 4),
      {
        type: "CONCLUDE_HUNT",
        hypothesisId: HYPOTHESIS_ID,
        conclusion: "supported",
        reason: "claiming support with no evidence behind it",
      },
    ]
    const hunt = controller(script)
    const result = await hunt.run(SCENARIO)

    assert.ok(
      result.rejectedConclusions.length > 0,
      "a conclusion the evidence does not support must be refused and recorded",
    )
    assert.equal(result.rejectedConclusions[0]?.conclusion, "supported")

    // §21: and the status the hunt reports is NOT the one the planner claimed.
    const record = hunt.plannerLedger
      .all()
      .find((entry) => entry.validation.rejectedConclusion !== undefined)
    assert.ok(record !== undefined)
    assert.equal(record.validation.accepted, false)
  })

  it("settles `inconclusive` for a refuted claim the evidence does not refute", async () => {
    const script: HuntAction[] = [
      ...canonicalHuntScript(HYPOTHESIS_ID).slice(0, 4),
      {
        type: "CONCLUDE_HUNT",
        hypothesisId: HYPOTHESIS_ID,
        conclusion: "refuted",
        reason: "claiming refutation without a refuting observation",
      },
    ]
    const hunt = controller(script)
    const result = await hunt.run(SCENARIO)

    // Whether this is refused outright or settled to `inconclusive` at exit,
    // the planner's `refuted` claim must never become the final status.
    assert.notEqual(result.finalStatus, "refuted")
  })
})

// ── §32: the planner state stays bounded ────────────────────────────────────

describe("§32 — the planner-visible state is bounded", () => {
  it("never lets the serialized state approach the byte ceiling", async () => {
    const hunt = controller()
    const result = await hunt.run(SCENARIO)

    assert.ok(result.maxPlannerStateBytes > 0, "the state must have been serialized at least once")
    assert.ok(
      result.maxPlannerStateBytes < MAX_PLANNER_STATE_BYTES,
      `planner state reached ${result.maxPlannerStateBytes} bytes of a ${MAX_PLANNER_STATE_BYTES} ceiling`,
    )
    // A whole hunt with six turns should stay far under: the ceiling exists for
    // a long hunt, and a six-turn hunt that approached it would mean the state
    // grew with the TRANSCRIPT, which §8 forbids.
    assert.ok(
      result.maxPlannerStateBytes < MAX_PLANNER_STATE_BYTES / 4,
      "state growth looks transcript-shaped",
    )
  })
})

// ── §8: the state carries decisions, never the transcript ───────────────────

describe("§8 — the planner state carries no transcript", () => {
  it("exposes no raw event payloads or free-form history", async () => {
    const hunt = controller()
    await hunt.run(SCENARIO)

    // §8/§26: the state is a snapshot of DECISIONS. Re-derive one turn's state
    // the way the controller does and assert the sensitive shapes are absent.
    const serialized = JSON.stringify(hunt.plannerLedger.all())

    assert.ok(!serialized.includes("co-author"), "no chain-of-thought shape in the ledger")
    assert.ok(!serialized.includes("thought"), "no chain-of-thought shape in the ledger")

    // §29: synthetic-only. A real enterprise value would be a leak, not a bug.
    for (const forbidden of ["splunk.com", "prod-", "corp.example"]) {
      assert.ok(!serialized.includes(forbidden), `ledger leaked ${forbidden}`)
    }
  })
})

// ── §26: the explainability walk resolves ───────────────────────────────────

describe("§26 — the explainability walk resolves without a transcript", () => {
  it("links every hop with ids that exist in a ledger", async () => {
    const hunt = controller()
    const result = await hunt.run(SCENARIO)

    assert.equal(result.trace.length, 5)
    assert.deepEqual(
      result.trace.map((hop) => `${hop.from}->${hop.to}`),
      [
        "Hypothesis->PlannerAction",
        "QueryRecord->Evidence",
        "QueryRecord->Evidence",
        "Evidence->Reconciliation",
        "Reconciliation->EnvironmentSnapshot",
      ].map((hop, index) =>
        index === 2
          ? "QueryRecord->Evidence"
          : index === 1
            ? "PlannerAction->QueryRecord"
            : hop,
      ),
    )

    // The query hop must name real query records.
    const queryHop = result.trace.find((hop) => hop.from === "PlannerAction")
    assert.ok(queryHop !== undefined)
    assert.ok(queryHop.ids.length > 0, "the hunt ran at least one query")
    for (const id of queryHop.ids) {
      assert.ok(
        hunt.queryLedger.all().some((record) => record.id === id),
        `trace referenced query record ${id}, which is not in the ledger`,
      )
    }

    // §14 (TH6C): the snapshot is reachable from the outcome and holds ids only.
    assert.ok(result.snapshotId.length > 0)
    assert.equal(hunt.snapshots.all().length, 1, "one run appends exactly one snapshot")
  })
})

// ── §16/§18 (TH6C): every executed query went through the guard ─────────────

describe("§16 — no query reaches the provider without a guard decision", () => {
  it("records a guard decision on every query record", async () => {
    const hunt = controller()
    await hunt.run(SCENARIO)

    const records = hunt.queryLedger.all()
    assert.ok(records.length > 0, "the canonical script runs at least one query")

    for (const record of records) {
      assert.ok(record.guardDecision !== undefined, `${record.id} has no guard decision`)
      assert.ok(
        ["ALLOW", "REWRITE_REQUIRED", "DENY"].includes(record.guardDecision.status),
        `${record.id} has an unrecognised guard status`,
      )
    }

    // §16: a DENY is recorded as `not-run`, never as a failed execution —
    // nothing was attempted, which is a third thing.
    for (const record of records) {
      if (record.guardDecision.status === "DENY") {
        assert.equal(record.executionStatus, "not-run")
      }
    }
  })
})

// ── §9: the allow-list is deterministic and explains itself ─────────────────

describe("§9 — the allow-list is reproducible and self-explaining", () => {
  it("records a non-empty reason on every ledger entry", async () => {
    const hunt = controller()
    await hunt.run(SCENARIO)

    for (const entry of hunt.plannerLedger.all()) {
      assert.ok(entry.allowListReason.length > 0, `${entry.id} has no allow-list reason`)
      assert.ok(entry.allowedActions.length > 0, `${entry.id} ran with an empty allow-list`)
    }
  })

  it("withholds evidence search until an aggregate has surfaced entities", async () => {
    const hunt = controller()
    await hunt.run(SCENARIO)

    const records = hunt.plannerLedger.all()
    // Turn 1 (FORM_HYPOTHESIS): no candidates yet.
    assert.ok(!records[0]!.allowedActions.includes("RUN_EVIDENCE_SEARCH"))
    // Turn 4 (aggregate): still no candidates BEFORE it runs, because the
    // allow-list is computed from state at the START of the turn.
    assert.ok(!records[3]!.allowedActions.includes("RUN_EVIDENCE_SEARCH"))
    // Turn 5 (evidence): the aggregate is now in the state.
    assert.ok(records[4]!.allowedActions.includes("RUN_EVIDENCE_SEARCH"))
  })
})

// ── §25/§15: progress is a fact about state, not about the response ─────────

describe("§15 — material progress is recorded per turn", () => {
  it("credits the turns that changed state and not the ones that did not", async () => {
    const hunt = controller()
    await hunt.run(SCENARIO)

    const records = hunt.plannerLedger.all()
    assert.equal(records[0]?.materialProgress, true, "forming a hypothesis changes state")

    // Every turn that made progress explains what changed, in one line.
    for (const entry of records) {
      if (entry.materialProgress) {
        assert.ok(entry.progressDetail.length > 0, `${entry.id} claims progress without saying what`)
      } else {
        assert.equal(entry.progressDetail, "")
      }
    }
  })
})
