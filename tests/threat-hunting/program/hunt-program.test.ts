/**
 * PEAK-01-04: the program facade, the two adapters, and the loop closed.
 *
 * WHAT THIS FILE IS DEFENDING AGAINST
 *
 * The facade is thin by design, so the failures that matter are not in its
 * plumbing — they are in the four places where a plausible implementation would
 * quietly say something untrue:
 *
 *   **A source the bundle was not given, defaulted to "nothing there".** The
 *   controller computes no mapping, so the unmapped-concept reading is UNKNOWN
 *   for every controller-run hunt. Recording that as `false` in
 *   `GapSourceAvailability` — rather than defaulting to an empty mapping — is
 *   what keeps "we could not look" from arriving as "we looked and saw nothing".
 *   This is the assertion the adapter section is organised around.
 *
 *   **A snapshot that is missing, defaulted to "available".** Both the evidence
 *   availability and the reconciliation reading come from the snapshot, and
 *   "available" is the default that reads as a clean result. The adapter refuses
 *   instead.
 *
 *   **A hunt recorded twice.** The register counts a gap by how many hunts
 *   produced it, so a duplicated record would report one hunt as a recurrence —
 *   the one number this whole layer exists to get right.
 *
 *   **A gap proposed from, that does not exist.** That would be a plan with
 *   nothing behind it, whose rationale names a finding nobody made.
 *
 * The last section runs the REAL controller offline, because the adapters being
 * individually correct does not establish that the loop closes.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { HuntProgram, executionFromOutcome, executionFromResult } from "../../../src/threat-hunting/program/hunt-program.ts"
import type {
  ControllerRunner,
  ExecutionContext,
  OrchestratorRunner,
} from "../../../src/threat-hunting/program/hunt-program.ts"
import { HuntController } from "../../../src/threat-hunting/autonomy/hunt-controller.ts"
import { FakeHuntPlanner, canonicalHuntScript } from "../../../src/threat-hunting/autonomy/planner.ts"
import { DEFAULT_HUNT_BUDGET } from "../../../src/threat-hunting/hunt-orchestrator.ts"
import type { HuntResult } from "../../../src/threat-hunting/hunt-orchestrator.ts"
import type { HuntOutcome } from "../../../src/threat-hunting/autonomy/hunt-controller.ts"
import { InMemoryReconciliationLedger } from "../../../src/threat-hunting/reconciliation/ledger.ts"
import { InMemorySnapshotStore } from "../../../src/threat-hunting/reconciliation/snapshot.ts"
import type { EnvironmentSnapshot } from "../../../src/threat-hunting/reconciliation/snapshot.ts"
import type { ReconciliationRecord } from "../../../src/threat-hunting/reconciliation/types.ts"
import { FakeKnowledgeProvider } from "../../../src/threat-hunting/knowledge/fake-knowledge-provider.ts"
import { FakeSplunkProvider } from "../../../src/threat-hunting/splunk/fake-splunk-provider.ts"
import { InMemoryHuntProgramStore } from "../../../src/threat-hunting/program/store.ts"
import type { ThreatInput } from "../../../src/threat-hunting/types/threat.ts"
import type {
  HuntBacklogItem,
  HuntExecution,
  HuntProposalSummary,
} from "../../../src/threat-hunting/types/program.ts"
import type { EvidenceAvailability } from "../../../src/threat-hunting/types/telemetry.ts"

// ── fixtures ────────────────────────────────────────────────────────────────

/** §29: synthetic only. `acme:*`, `host-00N`, `user-a`, `192.0.2.x`. */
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

function snapshotStore(evidenceAvailability: EvidenceAvailability = "available"): InMemorySnapshotStore {
  const store = new InMemorySnapshotStore()
  store.record({
    hypothesisId: HYPOTHESIS_ID,
    knowledgeAvailability: "available",
    evidenceAvailability,
    knowledgeRecordIds: [],
    reconciliationRecordIds: [],
    queryRecordIds: [],
    evidenceRecordIds: [],
    scope: { indexes: ["acme"], lookbackSeconds: 24 * 60 * 60 },
    // The one field cast rather than built: `ReconciledEnvironment` is the
    // reconciliation engine's own contract, and spelling one out here would be
    // asserting something about that engine in a test about this adapter. The
    // adapters never read it.
    environment: {} as unknown as EnvironmentSnapshot["environment"],
  })
  return store
}

/**
 * A `HuntResult`, structurally.
 *
 * `HuntResult` is a large contract owned by the orchestrator, and building a
 * faithful one here would be testing the orchestrator's fixture, not this
 * adapter. Only the fields `executionFromResult` reads are real.
 */
function result(overrides: Partial<HuntResult> = {}): HuntResult {
  return {
    hypothesis: { id: HYPOTHESIS_ID, statement: "a PowerShell download is observable in acme:process" },
    mapping: { sufficientForQueryPlanning: true },
    assessment: { verdict: "inconclusive" },
    transitions: [],
    trace: [],
    knowledgeAvailability: "available",
    knowledgeDegraded: false,
    snapshotId: "snap-0",
    ...overrides,
  } as unknown as HuntResult
}

function outcome(overrides: Partial<HuntOutcome> = {}): HuntOutcome {
  return {
    huntId: "hunt-threat-1",
    objective: "a PowerShell download is observable in acme:process",
    termination: "concluded",
    terminationDetail: "the planner concluded the hunt",
    hypotheses: [],
    transitions: [],
    finalStatus: "inconclusive",
    plannerTurns: 6,
    allowedActionsByTurn: [],
    plannerRecordIds: [],
    rejectedConclusions: [],
    knowledgeAvailability: "available",
    evidenceAvailability: "available",
    snapshotId: "snap-0",
    reconciliationRecordIds: [],
    maxPlannerStateBytes: 0,
    trace: [],
    ...overrides,
  } as unknown as HuntOutcome
}

function context(overrides: Partial<ExecutionContext> = {}): ExecutionContext {
  return {
    startedAt: "2026-01-01T00:00:00.000Z",
    finishedAt: "2026-01-01T00:01:00.000Z",
    ...overrides,
  }
}

function reconciliationRecord(overrides: Partial<ReconciliationRecord> = {}): ReconciliationRecord {
  return {
    id: "rec-0",
    snapshotId: "snap-0",
    concept: "process creation",
    subjectKind: "field",
    subject: "acme:process.parent_process_name",
    coordinate: "field:acme:process.parent_process_name",
    knowledgeFactIds: [],
    evidenceFactIds: [],
    state: "coverage-drift",
    executionAllowed: true,
    resolutionReason: "live coverage is 12%, below the group-by floor",
    timestamp: "2026-01-01T00:01:00.000Z",
    ...overrides,
  }
}

function orchestratorRunner(
  built: HuntResult,
  snapshots: InMemorySnapshotStore = snapshotStore(),
  ledger: InMemoryReconciliationLedger = new InMemoryReconciliationLedger(),
): OrchestratorRunner {
  return { run: async () => built, reconciliationLedger: ledger, snapshots }
}

function controllerRunner(
  built: HuntOutcome,
  snapshots: InMemorySnapshotStore = snapshotStore(),
  ledger: InMemoryReconciliationLedger = new InMemoryReconciliationLedger(),
): ControllerRunner {
  return { run: async () => built, reconciliationLedger: ledger, snapshots }
}

function backlogDraft(
  overrides: Partial<Omit<HuntBacklogItem, "id" | "createdAt">> = {},
): Omit<HuntBacklogItem, "id" | "createdAt"> {
  return {
    objective: "determine whether PowerShell downloads are visible",
    source: "threat-intelligence" as const,
    priority: "high" as const,
    requiredConcepts: ["process creation"],
    hypothesisToTest: "A process that downloads a payload is observable in acme:process.",
    status: "proposed" as const,
    rationale: "vendor report",
    createdBy: "analyst-a",
    ...overrides,
  }
}

function execution(overrides: Partial<HuntExecution> = {}): HuntExecution {
  return {
    huntId: "hunt-1",
    objective: "determine whether PowerShell downloads are visible",
    startedAt: "2026-01-01T00:00:00.000Z",
    finishedAt: "2026-01-01T00:01:00.000Z",
    finalStatus: "inconclusive",
    termination: "concluded",
    knowledgeAvailability: "available",
    evidenceAvailability: "available",
    snapshotId: "snap-0",
    reductionWarnings: [],
    reconciliationRecords: [],
    sources: { mapping: true, reconciliation: true, overlap: true, reduction: true },
    ...overrides,
  }
}

function proposal(overrides: Partial<HuntProposalSummary> = {}): HuntProposalSummary {
  return {
    proposalId: "proposal-1",
    candidateId: "detection-1",
    hypothesisId: HYPOTHESIS_ID,
    outcomeKind: "no-firing",
    status: "awaiting-human",
    openQuestions: [],
    ...overrides,
  }
}

// ── the adapters ────────────────────────────────────────────────────────────

describe("executionFromOutcome — the controller path", () => {
  it("records the mapping source as ABSENT rather than as an empty mapping", () => {
    const built = executionFromOutcome(outcome(), controllerRunner(outcome()), context())

    assert.equal(built.sources.mapping, false)
    assert.equal(built.mapping, undefined, "an absent mapping must not be materialised as an empty one")
    // Reachability is not a reading. The ledger EXISTS here and holds nothing,
    // which is the case this assertion used to certify as available — the exact
    // conflation the flag must not make.
    assert.equal(
      built.sources.reconciliation,
      false,
      "an empty ledger is no reconciliation reading, however reachable it is",
    )
  })

  it("reports the reconciliation source only when a record was actually filed", () => {
    const ledger = new InMemoryReconciliationLedger()
    const id = ledger.record("snap-0", reconciliationRecord())
    const built = executionFromOutcome(
      outcome({ reconciliationRecordIds: [id] }),
      controllerRunner(outcome(), snapshotStore(), ledger),
      context(),
    )

    assert.equal(built.sources.reconciliation, true)
    assert.deepEqual(built.reconciliationRecords.map((record) => record.id), [id])
  })

  it("takes the five-value status and the termination reason directly, inferring nothing", () => {
    const built = executionFromOutcome(
      outcome({ finalStatus: "insufficient-environment", termination: "query-budget-exhausted" }),
      controllerRunner(outcome()),
      context(),
    )

    assert.equal(built.finalStatus, "insufficient-environment")
    assert.equal(built.termination, "query-budget-exhausted")
  })

  it("copies the reconciliation records for the snapshot, so the bundle is self-contained", () => {
    const ledger = new InMemoryReconciliationLedger()
    const snapshots = snapshotStore()
    ledger.append(reconciliationRecord({ id: "rec-0" }))

    const built = executionFromOutcome(outcome(), controllerRunner(outcome(), snapshots, ledger), context())

    assert.deepEqual(
      built.reconciliationRecords.map((record) => record.id),
      ["rec-0"],
    )
  })

  it("REFUSES to build a bundle from a snapshot it cannot read", () => {
    // "available" is the default that reads as a clean result, so a missing
    // snapshot is refused rather than filled in.
    assert.throws(
      () => executionFromOutcome(outcome({ snapshotId: "snap-404" }), controllerRunner(outcome()), context()),
      /refusing to build a hunt execution from a HuntOutcome[\s\S]*cannot be read/,
    )
  })

  it("carries the caller's ids, and falls back to the runner's own hunt id", () => {
    const runner = controllerRunner(outcome())

    const plain = executionFromOutcome(outcome(), runner, context())
    assert.equal(plain.huntId, "hunt-threat-1")
    assert.equal(plain.backlogItemId, undefined)

    const named = executionFromOutcome(
      outcome(),
      runner,
      context({ huntId: "hunt-threat-1-rerun", backlogItemId: "backlog-1" }),
    )
    assert.equal(named.huntId, "hunt-threat-1-rerun")
    assert.equal(named.backlogItemId, "backlog-1")
  })
})

describe("executionFromResult — the orchestrator path", () => {
  it("carries the mapping, which is the richest gap source there is", () => {
    const mapping = { sufficientForQueryPlanning: true, unmappedConcepts: [{ concept: "signature status" }] }
    const built = executionFromResult(result({ mapping } as unknown as Partial<HuntResult>), orchestratorRunner(result()), context())

    assert.equal(built.sources.mapping, true)
    assert.deepEqual(built.mapping, mapping)
  })

  it("SPLITS an inconclusive verdict that could not plan into insufficient-environment", () => {
    // `AssessmentVerdict` has no "we could not look" member, so without this the
    // two would arrive as one status and be sent to the same remedy — when one
    // wants more hunting and the other more collection.
    const couldNotPlan = executionFromResult(
      result({
        assessment: { verdict: "inconclusive" },
        mapping: { sufficientForQueryPlanning: false },
      } as unknown as Partial<HuntResult>),
      orchestratorRunner(result()),
      context(),
    )
    assert.equal(couldNotPlan.finalStatus, "insufficient-environment")

    const looked = executionFromResult(
      result({ assessment: { verdict: "inconclusive" }, mapping: { sufficientForQueryPlanning: true } } as unknown as Partial<HuntResult>),
      orchestratorRunner(result()),
      context(),
    )
    assert.equal(looked.finalStatus, "inconclusive")
  })

  it("never re-reads a settled verdict as insufficient-environment", () => {
    // A hunt that reached a conclusion plainly did look.
    for (const verdict of ["supported", "refuted"] as const) {
      const built = executionFromResult(
        result({
          assessment: { verdict },
          mapping: { sufficientForQueryPlanning: false },
        } as unknown as Partial<HuntResult>),
        orchestratorRunner(result()),
        context(),
      )
      assert.equal(built.finalStatus, verdict)
    }
  })

  it("reads needs-more-evidence as open when the mapping could plan", () => {
    const built = executionFromResult(
      result({ assessment: { verdict: "needs-more-evidence" }, mapping: { sufficientForQueryPlanning: true } } as unknown as Partial<HuntResult>),
      orchestratorRunner(result()),
      context(),
    )
    assert.equal(built.finalStatus, "open")
  })

  it("takes the evidence availability from the snapshot, which is the only place it exists", () => {
    const built = executionFromResult(
      result(),
      orchestratorRunner(result(), snapshotStore("unavailable")),
      context(),
    )
    assert.equal(built.evidenceAvailability, "unavailable")
  })

  it("uses the orchestrator's own words for termination, not a controller word", () => {
    // `HuntResult` carries no termination reason — the orchestrator runs to its
    // round budget. Borrowing `concluded` would imply a decision it never made.
    const built = executionFromResult(result(), orchestratorRunner(result()), context())
    assert.equal(built.termination, "run-completed")
  })

  it("declares the reduction reading absent, because neither runner exposes it", () => {
    for (const built of [
      executionFromResult(result(), orchestratorRunner(result()), context()),
      executionFromOutcome(outcome(), controllerRunner(outcome()), context()),
    ]) {
      assert.equal(built.sources.reduction, false)
      assert.deepEqual(built.reductionWarnings, [])
    }
  })
})

// ── PEAK: PREPARE ───────────────────────────────────────────────────────────

describe("the backlog", () => {
  it("mints the lowest unused id rather than counting up from a counter", () => {
    // A counter would reset on restart and hand a file-backed program a
    // duplicate id, which would make a status change move the wrong item.
    const store = new InMemoryHuntProgramStore()
    store.appendBacklogItem({ ...backlogDraft(), id: "backlog-1", createdAt: "2026-01-01T00:00:00.000Z" })
    store.appendBacklogItem({ ...backlogDraft(), id: "backlog-3", createdAt: "2026-01-01T00:00:00.000Z" })

    const program = new HuntProgram({ store })
    assert.equal(program.addBacklogItem(backlogDraft()).id, "backlog-2")
    assert.equal(program.addBacklogItem(backlogDraft()).id, "backlog-4")
  })

  it("accepts an id the caller supplies, and stamps createdAt from its own clock", () => {
    const program = new HuntProgram({ now: () => "2026-04-01T00:00:00.000Z" })
    const item = program.addBacklogItem({ ...backlogDraft(), id: "backlog-cve-2026-0001" })

    assert.equal(item.id, "backlog-cve-2026-0001")
    assert.equal(item.createdAt, "2026-04-01T00:00:00.000Z")
  })

  it("filters by status and by source", () => {
    const program = new HuntProgram()
    program.addBacklogItem(backlogDraft({ status: "proposed", source: "gap" }))
    program.addBacklogItem(backlogDraft({ status: "blocked", source: "gap" }))
    program.addBacklogItem(backlogDraft({ status: "blocked", source: "cve" }))

    assert.equal(program.backlog().length, 3)
    assert.equal(program.backlog({ status: "blocked" }).length, 2)
    assert.equal(program.backlog({ source: "gap" }).length, 2)
    assert.equal(program.backlog({ status: "blocked", source: "cve" }).length, 1)
  })
})

// ── PEAK: EXECUTE ───────────────────────────────────────────────────────────

describe("execute", () => {
  it("runs a controller-backed item, folds the hunt in and completes the item", async () => {
    const program = new HuntProgram()
    const item = program.addBacklogItem(backlogDraft())
    const runner = controllerRunner(outcome({ finalStatus: "supported" }))

    const built = await program.execute({
      backlogItemId: item.id,
      threat: SCENARIO,
      runner: { kind: "controller", runner },
    })

    assert.equal(built.huntId, "hunt-threat-1")
    assert.equal(built.backlogItemId, item.id)
    assert.equal(built.finalStatus, "supported")
    assert.equal(program.backlog()[0]?.status, "completed")
    assert.equal(program.metrics().hunts.total, 1)
  })

  it("refuses a backlog item that does not exist", async () => {
    const program = new HuntProgram()
    await assert.rejects(
      () =>
        program.execute({
          backlogItemId: "backlog-missing",
          threat: SCENARIO,
          runner: { kind: "controller", runner: controllerRunner(outcome()) },
        }),
      /no backlog item `backlog-missing`/,
    )
  })

  it("leaves the item visibly in flight when the hunt throws", async () => {
    // Not `completed`, and not untouched either: a status claiming a hunt
    // completed when it did not is the one wrong answer here.
    const program = new HuntProgram()
    const item = program.addBacklogItem(backlogDraft())
    const runner: ControllerRunner = {
      run: async () => {
        throw new Error("the provider went away")
      },
      reconciliationLedger: new InMemoryReconciliationLedger(),
      snapshots: snapshotStore(),
    }

    await assert.rejects(
      () => program.execute({ backlogItemId: item.id, threat: SCENARIO, runner: { kind: "controller", runner } }),
      /the provider went away/,
    )
    assert.equal(program.backlog()[0]?.status, "running")
    assert.equal(program.metrics().hunts.total, 0)
  })

  it("refuses to fold the same hunt in twice, because it would read as a recurrence", async () => {
    const program = new HuntProgram()
    const item = program.addBacklogItem(backlogDraft())
    const runner = controllerRunner(outcome())

    await program.execute({ backlogItemId: item.id, threat: SCENARIO, runner: { kind: "controller", runner } })

    await assert.rejects(
      () => program.execute({ backlogItemId: item.id, threat: SCENARIO, runner: { kind: "controller", runner } }),
      /refusing to record `hunt-threat-1` twice[\s\S]*recurrence/,
    )
  })

  it("lets a deliberate re-run be named, so the same input can be hunted twice", async () => {
    const program = new HuntProgram()
    const item = program.addBacklogItem(backlogDraft())
    const runner = controllerRunner(outcome())

    await program.execute({
      backlogItemId: item.id,
      threat: SCENARIO,
      runner: { kind: "controller", runner },
      huntId: "hunt-threat-1-rerun",
    })
    await program.execute({ backlogItemId: item.id, threat: SCENARIO, runner: { kind: "controller", runner } })

    assert.equal(program.metrics().hunts.total, 2)
  })
})

describe("record", () => {
  it("folds in a hunt run elsewhere, which is how every existing caller drives it", () => {
    const program = new HuntProgram()
    program.record(execution({ huntId: "hunt-a" }))
    program.record(execution({ huntId: "hunt-b" }))

    assert.equal(program.metrics().hunts.total, 2)
  })

  it("refuses a duplicate hunt id with a message that says why", () => {
    const program = new HuntProgram()
    program.record(execution({ huntId: "hunt-a" }))

    assert.throws(
      () => program.record(execution({ huntId: "hunt-a" })),
      /refusing to record `hunt-a` twice/,
    )
  })
})

// ── PEAK: ACT ───────────────────────────────────────────────────────────────

describe("the gap register", () => {
  it("is DERIVED on every call rather than stored", () => {
    const program = new HuntProgram()
    assert.deepEqual(program.gaps(), [])

    program.record(execution({ finalStatus: "insufficient-environment" }))

    // The register changed without anything having been written to it.
    assert.ok(program.gaps().some((gap) => gap.kind === "visibility-gap"))
  })

  it("filters by kind, by status and by recurrence", () => {
    const program = new HuntProgram()
    program.record(
      execution({
        huntId: "hunt-a",
        finalStatus: "insufficient-environment",
        knowledgeAvailability: "unavailable",
      }),
    )

    assert.equal(program.gaps({ kind: "visibility-gap" }).length, 1)
    assert.equal(program.gaps({ kind: "knowledge-gap" }).length, 1)
    assert.equal(program.gaps({ kind: "coverage-gap" }).length, 0)
    assert.equal(program.gaps({ recurringOnly: true }).length, 0, "each was seen once")
  })

  it("takes a human's disposition, and refuses one for a gap nobody produced", () => {
    const program = new HuntProgram()
    program.record(execution({ finalStatus: "insufficient-environment" }))
    const gapId = program.gaps()[0]?.id ?? ""

    program.setGapDisposition(gapId, "closed")

    assert.equal(program.gaps({ status: "closed" }).length, 1)
    assert.equal(program.metrics().gaps.closed, 1)
    assert.throws(
      () => program.setGapDisposition("visibility-gap:invented", "closed"),
      /no gap `visibility-gap:invented` in the register/,
    )
  })
})

describe("metrics and report", () => {
  it("derives metrics from what was recorded", () => {
    const program = new HuntProgram()
    program.addBacklogItem(backlogDraft({ status: "proposed", requiredConcepts: ["signature status"] }))
    program.record(
      execution({
        huntId: "hunt-a",
        finalStatus: "insufficient-environment",
        reconciliationRecords: [reconciliationRecord({ id: "rec-0", concept: "signature status", state: "knowledge-only", subject: "signature_status" })],
      }),
    )

    const metrics = program.metrics()
    assert.equal(metrics.hunts.byStatus["insufficient-environment"], 1)
    assert.equal(metrics.environmentLimitedRate, 1)
    assert.equal(metrics.gaps.byKind["telemetry-gap"], 1)
    assert.equal(metrics.backlog.blockedByGap, 1)
  })

  it("numbers reports in sequence and honours an injected timestamp", () => {
    const program = new HuntProgram({ now: () => "2026-05-01T00:00:00.000Z" })
    assert.equal(program.report().id, "report-1")
    assert.equal(program.report().id, "report-2")
    assert.equal(program.report({ generatedAt: "2026-06-01T00:00:00.000Z" }).generatedAt, "2026-06-01T00:00:00.000Z")
  })

  it("carries a recorded proposal into the report without approving it", () => {
    const program = new HuntProgram()
    program.recordProposal(proposal({ status: "awaiting-human" }))

    const built = program.report()
    assert.equal(built.proposals[0]?.status, "awaiting-human")
    assert.equal(built.metrics.detections.byOutputLevel.signature, 0)
  })
})

// ── the loop, closed ────────────────────────────────────────────────────────

describe("proposeFromGap — PEAK's loop", () => {
  it("turns a gap into a hunt whose hypothesis is about the ENTERPRISE", () => {
    const program = new HuntProgram()
    program.record(execution({ finalStatus: "insufficient-environment" }))
    const gap = program.gaps().find((candidate) => candidate.kind === "visibility-gap")

    const item = program.proposeFromGap(gap?.id ?? "", "analyst-a")

    assert.equal(item.source, "gap")
    assert.equal(item.status, "proposed")
    assert.equal(item.createdBy, "analyst-a")
    assert.match(item.rationale, new RegExp(`proposed from gap \`${gap?.id}\``))
    assert.match(item.rationale, /seen in 1 hunt/)
    // The claim a gap actually puts in doubt is whether the estate can see it —
    // not whether some behaviour is happening.
    assert.match(item.hypothesisToTest, /is observable in this environment/)
    assert.deepEqual(item.requiredConcepts, [gap?.subject])
  })

  it("raises priority for a gap that RECURRED, which is the number no hunt could compute", () => {
    const program = new HuntProgram()
    for (const huntId of ["hunt-a", "hunt-b"]) {
      program.record(execution({ huntId, finalStatus: "insufficient-environment" }))
    }

    const recurring = program.gaps({ recurringOnly: true })[0]
    assert.equal(recurring?.occurrences.length, 2)

    const item = program.proposeFromGap(recurring?.id ?? "", "analyst-a")
    assert.equal(item.priority, "high")
    assert.match(item.rationale, /seen in 2 hunts/)
  })

  it("prefers a gap's CONCEPT as the subject when it has one", () => {
    const program = new HuntProgram()
    program.record(
      execution({
        reconciliationRecords: [
          reconciliationRecord({ id: "rec-0", concept: "signature status", subject: "signature_status", state: "knowledge-only" }),
        ],
      }),
    )

    const gap = program.gaps({ kind: "telemetry-gap" })[0]
    assert.equal(gap?.concept, "signature status")

    const item = program.proposeFromGap(gap?.id ?? "", "analyst-a")
    assert.deepEqual(item.requiredConcepts, ["signature status"])
  })

  it("refuses to propose from a gap that does not exist", () => {
    const program = new HuntProgram()
    assert.throws(
      () => program.proposeFromGap("visibility-gap:invented", "analyst-a"),
      /no gap `visibility-gap:invented` in the register/,
    )
  })
})

// ── the whole loop, on the real controller ──────────────────────────────────

describe("the program closes PEAK's loop against the real controller", () => {
  function realController(): HuntController {
    return new HuntController({
      knowledge: new FakeKnowledgeProvider(),
      splunk: new FakeSplunkProvider(),
      planner: new FakeHuntPlanner(canonicalHuntScript(HYPOTHESIS_ID)),
      queryBudget: DEFAULT_HUNT_BUDGET,
    })
  }

  it("runs backlog → hunt → register → metrics → report → next hunt, offline", async () => {
    const program = new HuntProgram()
    const item = program.addBacklogItem(backlogDraft())

    const built = await program.execute({
      backlogItemId: item.id,
      threat: SCENARIO,
      runner: { kind: "controller", runner: realController() },
    })

    // The hunt itself ran for real: the controller settled a status and walked
    // six planner turns.
    assert.ok(
      ["supported", "refuted", "inconclusive", "insufficient-environment"].includes(built.finalStatus),
      `the hunt did not settle a status: ${built.finalStatus}`,
    )
    assert.equal(built.termination, "concluded")
    assert.equal(built.sources.mapping, false)

    // The register is populated, and it says what the controller path CANNOT
    // tell us rather than pretending it saw nothing.
    const gaps = program.gaps()
    assert.ok(gaps.length > 0, "a controller-run hunt must produce at least the record-source gaps")
    assert.ok(
      gaps.some((gap) => gap.kind === "bounding-gap" && gap.subject.includes("mapping")),
      "the controller computes no mapping, so the unmapped-concept reading is UNKNOWN and must be reported",
    )

    // Metrics, derived.
    const metrics = program.metrics()
    assert.equal(metrics.hunts.total, 1)
    assert.equal(metrics.gaps.total, gaps.length)

    // The report keeps the two subjects apart.
    const report = program.report()
    assert.equal(report.findings.length, 1)
    assert.equal(report.gaps.length, gaps.length)
    assert.deepEqual(report.objectives.map((objective) => objective.backlogItemId), [item.id])
    assert.deepEqual(report.notHunted, [])
    assert.equal(report.metrics.hunts.total, 1)

    // And the loop closes: something we could not see becomes something to hunt.
    const next = program.proposeFromGap(gaps[0]?.id ?? "", "analyst-a")
    assert.equal(next.source, "gap")
    assert.equal(program.backlog({ status: "proposed" }).length, 1)
  })

  it("reports a gap seen in two hunts as ONE record with two occurrences", async () => {
    // The claim the whole layer exists for. Two runs of the same hunt, named
    // differently so the second is a deliberate re-run rather than a duplicate.
    const program = new HuntProgram()
    const item = program.addBacklogItem(backlogDraft())
    const runner = { kind: "controller" as const, runner: realController() }

    await program.execute({ backlogItemId: item.id, threat: SCENARIO, runner, huntId: "hunt-threat-1-run-1" })
    await program.execute({ backlogItemId: item.id, threat: SCENARIO, runner, huntId: "hunt-threat-1-run-2" })

    const recurring = program.gaps({ recurringOnly: true })
    assert.ok(recurring.length > 0, "a gap seen in both hunts must report two occurrences")

    for (const gap of recurring) {
      assert.equal(gap.occurrences.length, 2, `gap ${gap.id} did not record both sightings`)
      assert.notEqual(gap.occurrences[0]?.huntId, gap.occurrences[1]?.huntId)
    }

    // One record per gap, not two — the count is hunts per gap, not gaps per hunt.
    assert.equal(program.metrics().gaps.total, program.gaps().length)
    assert.equal(program.metrics().gaps.recurring, recurring.length)
    assert.equal(program.metrics().hunts.total, 2)
  })
})
