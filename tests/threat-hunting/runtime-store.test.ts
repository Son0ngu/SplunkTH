import assert from "node:assert/strict"
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { describe, it } from "node:test"

import { HuntApprovalStore } from "../../src/threat-hunting/runtime/approval-store.ts"
import { HuntCheckpointStore } from "../../src/threat-hunting/runtime/checkpoint-store.ts"
import { HuntEventStore } from "../../src/threat-hunting/runtime/event-store.ts"
import { HuntRunStore, StaleRunRevisionError } from "../../src/threat-hunting/runtime/run-store.ts"
import type { HuntApprovalRequest } from "../../src/threat-hunting/runtime/types.ts"
import type { ThreatInput } from "../../src/threat-hunting/types/threat.ts"

const THREAT: ThreatInput = {
  id: "runtime-test",
  kind: "threat-intelligence",
  title: "Suspicious credential access",
  text: "A process accesses credential material on a Windows host.",
}

function root(): string {
  return mkdtempSync(join(tmpdir(), "splunkth-runtime-store-"))
}

describe("durable hunt run store", () => {
  it("creates v2 state, advances revisions with CAS and refuses stale writes", () => {
    const store = new HuntRunStore(root())
    const created = store.create({
      runId: "run-1",
      threat: THREAT,
      startedBy: "soc-a",
      planner: "deepseek",
      startedAt: "2026-11-11T00:00:00.000Z",
    })
    assert.equal(created.revision, 1)
    assert.equal(created.state, "queued")

    const planning = store.update("run-1", 1, (current) => ({
      ...current,
      state: "planning",
      status: "planning the hunt",
      updatedAt: "2026-11-11T00:00:01.000Z",
    }))
    assert.equal(planning.revision, 2)
    assert.equal(store.get("run-1")?.state, "planning")
    assert.throws(
      () =>
        store.update("run-1", 1, (current) => ({
          ...current,
          state: "failed",
          updatedAt: "2026-11-11T00:00:02.000Z",
        })),
      StaleRunRevisionError,
    )
  })

  it("reads legacy flat artifacts without rewriting them", () => {
    const directory = root()
    const runs = join(directory, "runs")
    const store = new HuntRunStore(directory)
    store.create({
      runId: "placeholder",
      threat: THREAT,
      startedBy: "test",
      planner: "test",
      startedAt: "2026-11-11T00:00:00.000Z",
    })
    writeFileSync(
      join(runs, "legacy.json"),
      JSON.stringify({
        version: 1,
        runId: "legacy",
        threat: THREAT,
        state: "completed",
        startedAt: "2026-11-10T00:00:00.000Z",
        completedAt: "2026-11-10T00:01:00.000Z",
        status: "inconclusive",
        lines: ["verdict inconclusive"],
      }),
    )
    const legacy = store.get("legacy")
    assert.equal(legacy?.version, 2)
    assert.equal(legacy?.revision, 0)
    assert.equal(legacy?.state, "completed")
    assert.deepEqual(legacy?.lines, ["verdict inconclusive"])
  })
})

describe("durable event, approval and checkpoint stores", () => {
  it("sequences events and redacts secrets before persistence", () => {
    const directory = root()
    const events = new HuntEventStore(directory)
    events.append("run-events", {
      type: "run.created",
      at: "2026-11-11T00:00:00.000Z",
      payload: { message: "authorization: Bearer secret-token-value" },
    })
    events.append("run-events", {
      type: "phase.changed",
      at: "2026-11-11T00:00:01.000Z",
      payload: { state: "planning" },
    })
    const read = events.list("run-events")
    assert.deepEqual(read.map((event) => event.sequence), [1, 2])
    assert.doesNotMatch(JSON.stringify(read), /secret-token-value/)
    assert.match(readFileSync(join(directory, "runs", "run-events", "events.ndjson"), "utf8"), /redacted/)
  })

  it("records one immutable approval decision and makes retries idempotent", () => {
    const directory = root()
    const approvals = new HuntApprovalStore(directory)
    const request: HuntApprovalRequest = {
      version: 1,
      approvalId: "approval-1",
      runId: "run-approval",
      runRevision: 3,
      stepId: "step-evidence-1",
      kind: "evidence-search",
      status: "pending",
      reason: "raw evidence is required",
      toolName: "run_evidence_search",
      operation: "evidence",
      indexes: ["botsv1"],
      sourcetypes: ["XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"],
      lookbackSeconds: 3600,
      guardedSpl: "search index=botsv1 | head 5",
      risk: {
        usesAllIndexes: false,
        usesTransaction: false,
        usesJoin: false,
        usesMap: false,
        hasExplicitTimeBound: true,
        forbiddenCommands: [],
        evidence: [],
      },
      budgets: { maxRawEvents: 5, remainingSearches: 2 },
      requestDigest: "abc123",
      createdAt: "2026-11-11T00:00:00.000Z",
    }
    approvals.create(request)
    const decision = {
      kind: "allow-once" as const,
      operatorId: "soc-a",
      comment: "Scope and query reviewed.",
      decidedAt: "2026-11-11T00:01:00.000Z",
      idempotencyKey: "decision-1",
    }
    const first = approvals.decide("run-approval", "approval-1", 3, decision)
    const retry = approvals.decide("run-approval", "approval-1", 3, decision)
    assert.equal(first.status, "approved")
    assert.deepEqual(retry, first)
    assert.throws(
      () =>
        approvals.decide("run-approval", "approval-1", 3, {
          ...decision,
          idempotencyKey: "decision-2",
        }),
      /immutable decision/,
    )
    assert.equal(approvals.list("pending").length, 0)
    assert.equal(approvals.list("approved").length, 1)
  })

  it("requires monotonic checkpoint revisions", () => {
    const checkpoints = new HuntCheckpointStore(root())
    const first = checkpoints.save({
      version: 1,
      runId: "run-checkpoint",
      revision: 1,
      runRevision: 4,
      state: "awaiting-evidence-approval",
      nextStep: "execute-evidence",
      pendingApprovalId: "approval-1",
      plannerState: {},
      controllerState: {},
      executionReceipts: [],
      updatedAt: "2026-11-11T00:00:00.000Z",
    })
    assert.equal(first.revision, 1)
    assert.throws(() => checkpoints.save({ ...first, revision: 3 }), /advance by one/)
    assert.equal(checkpoints.get("run-checkpoint")?.nextStep, "execute-evidence")
  })
})
