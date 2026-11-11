import assert from "node:assert/strict"
import { mkdtempSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { describe, it } from "node:test"

import { HuntJobService } from "../../src/threat-hunting/runtime/job-service.ts"
import type { ThreatInput } from "../../src/threat-hunting/types/threat.ts"

const THREAT: ThreatInput = {
  id: "job-service-test",
  kind: "threat-intelligence",
  title: "Credential material access",
  text: "A process accessed Windows credential material.",
}

const NOW = (): Date => new Date("2026-11-11T00:00:00.000Z")

async function eventually<T>(read: () => T | undefined, timeoutMs = 2_000): Promise<T> {
  const deadline = Date.now() + timeoutMs
  for (;;) {
    const value = read()
    if (value !== undefined) return value
    if (Date.now() >= deadline) throw new Error("timed out waiting for durable job state")
    await new Promise((resolve) => setTimeout(resolve, 10))
  }
}

describe("HuntJobService", () => {
  it("persists a plan gate before invoking the runner", async () => {
    const root = mkdtempSync(join(tmpdir(), "splunkth-job-service-"))
    let calls = 0
    const service = new HuntJobService({
      rootDirectory: root,
      workingDirectory: root,
      planIndexes: ["botsv1"],
      now: NOW,
      runner: async () => {
        calls += 1
        return { exitCode: 0, status: "inconclusive (concluded)" }
      },
    })
    const run = service.submit({ threat: THREAT, startedBy: "soc-a", planner: "deepseek" })
    assert.equal(run.state, "awaiting-plan-approval")
    assert.equal(calls, 0)
    const approval = service.approvals.list("pending")[0]
    assert.equal(approval?.kind, "hunt-plan")
    assert.deepEqual(approval?.indexes, ["botsv1"])

    const planDecision = {
      approvalId: approval!.approvalId,
      expectedRevision: run.revision,
      decision: {
        kind: "allow-once",
        operatorId: "soc-a",
        comment: "Threat and index scope reviewed.",
        decidedAt: NOW().toISOString(),
        idempotencyKey: "approve-plan-1",
      },
    } as const
    await service.decideApproval(planDecision)
    const completed = await eventually(() => {
      const value = service.runs.get(run.runId)
      return value?.state === "completed" ? value : undefined
    })
    assert.equal(completed.status, "inconclusive (concluded)")
    assert.equal(calls, 1)
    const retried = await service.decideApproval(planDecision)
    assert.equal(retried.runId, completed.runId)
    assert.equal(calls, 1)
    await service.close()
  })

  it("suspends on exact evidence SPL and resumes only after an immutable SOC decision", async () => {
    const root = mkdtempSync(join(tmpdir(), "splunkth-job-evidence-"))
    const service = new HuntJobService({
      rootDirectory: root,
      workingDirectory: root,
      planIndexes: ["botsv1"],
      now: NOW,
      runner: async ({ actionExecutor, write }) => {
        write("mcp-spl       query-1 — search index=botsv1 earliest=-1h | head 5")
        const authorization = await actionExecutor.authorize({
          runId: "hunt-job",
          stepId: "query-1",
          operation: "evidence",
          indexes: ["botsv1"],
          lookbackSeconds: 3600,
          guardedSpl: "search index=botsv1 earliest=-1h | head 5",
          maxRawEvents: 5,
          remainingSearches: 2,
          reason: "Review five events for the candidate host.",
        })
        assert.equal(authorization.kind, "allowed")
        write("mcp-result    query-1 — status=ok events=5 rows=5")
        return { exitCode: 0, status: "supported (concluded)" }
      },
    })
    const submitted = service.submit({ threat: THREAT, startedBy: "soc-a", planner: "deepseek" })
    const plan = service.approvals.list("pending")[0]!
    await service.decideApproval({
      approvalId: plan.approvalId,
      expectedRevision: submitted.revision,
      decision: {
        kind: "allow-once",
        operatorId: "soc-a",
        comment: "Plan approved.",
        decidedAt: NOW().toISOString(),
        idempotencyKey: "approve-plan-evidence",
      },
    })

    const evidence = await eventually(() =>
      service.approvals.list("pending").find((approval) => approval.kind === "evidence-search"),
    )
    const waiting = service.runs.get(submitted.runId)!
    assert.equal(waiting.state, "awaiting-evidence-approval")
    assert.equal(evidence.guardedSpl, "search index=botsv1 earliest=-1h | head 5")
    assert.equal(evidence.risk.hasExplicitTimeBound, true)

    await service.decideApproval({
      approvalId: evidence.approvalId,
      expectedRevision: waiting.revision,
      decision: {
        kind: "allow-once",
        operatorId: "soc-b",
        comment: "Exact SPL and five-event cap reviewed.",
        decidedAt: NOW().toISOString(),
        idempotencyKey: "approve-evidence-1",
      },
    })
    const completed = await eventually(() => {
      const value = service.runs.get(submitted.runId)
      return value?.state === "completed" ? value : undefined
    })
    assert.equal(completed.status, "supported (concluded)")
    assert.ok(
      service.events.list(submitted.runId).some((event) => event.type === "approval.decided"),
    )
    await service.close()
  })

  it("cancels a waiting hunt without leaving an orphaned approval or worker", async () => {
    const root = mkdtempSync(join(tmpdir(), "splunkth-job-cancel-"))
    const service = new HuntJobService({
      rootDirectory: root,
      workingDirectory: root,
      planIndexes: ["botsv1"],
      now: NOW,
      runner: async ({ actionExecutor }) => {
        await actionExecutor.authorize({
          runId: "hunt-cancel",
          stepId: "evidence-cancel",
          operation: "evidence",
          indexes: ["botsv1"],
          lookbackSeconds: 3600,
          guardedSpl: "search index=botsv1 earliest=-1h | head 5",
          maxRawEvents: 5,
          remainingSearches: 1,
          reason: "inspect raw events",
        })
        return { exitCode: 0, status: "should not overwrite cancellation" }
      },
    })
    const submitted = service.submit({ threat: THREAT, startedBy: "soc-a", planner: "deepseek" })
    const plan = service.approvals.list("pending")[0]!
    await service.decideApproval({
      approvalId: plan.approvalId,
      expectedRevision: submitted.revision,
      decision: {
        kind: "allow-once",
        operatorId: "soc-a",
        comment: "Plan approved.",
        decidedAt: NOW().toISOString(),
        idempotencyKey: "approve-cancel-plan",
      },
    })
    const evidence = await eventually(() =>
      service.approvals.list("pending").find((approval) => approval.kind === "evidence-search"),
    )
    const waiting = service.runs.get(submitted.runId)!
    const cancelled = service.cancel(submitted.runId, waiting.revision, "soc-a", "The incident owner stopped the investigation.")
    assert.equal(cancelled.state, "cancelled")
    assert.equal(service.approvals.getById(evidence.approvalId)?.status, "superseded")
    await service.close()
    assert.equal(service.runs.get(submitted.runId)?.state, "cancelled")
  })

  it("keeps a pending evidence checkpoint intact across service restart", async () => {
    const root = mkdtempSync(join(tmpdir(), "splunkth-job-restart-"))
    const runner = async ({ actionExecutor }: Parameters<NonNullable<ConstructorParameters<typeof HuntJobService>[0]["runner"]>>[0]) => {
      const authorization = await actionExecutor.authorize({
        runId: "hunt-restart",
        stepId: "evidence-restart",
        operation: "evidence" as const,
        indexes: ["botsv1"],
        lookbackSeconds: 3600,
        guardedSpl: "search index=botsv1 earliest=-1h | head 5",
        maxRawEvents: 5,
        remainingSearches: 1,
        reason: "inspect raw events after restart",
      })
      assert.equal(authorization.kind, "allowed")
      return { exitCode: 0, status: "supported (concluded)" }
    }
    const first = new HuntJobService({
      rootDirectory: root,
      workingDirectory: root,
      planIndexes: ["botsv1"],
      now: NOW,
      runner,
    })
    const submitted = first.submit({ threat: THREAT, startedBy: "soc-a", planner: "deepseek" })
    const plan = first.approvals.list("pending")[0]!
    await first.decideApproval({
      approvalId: plan.approvalId,
      expectedRevision: submitted.revision,
      decision: {
        kind: "allow-once",
        operatorId: "soc-a",
        comment: "Plan approved.",
        decidedAt: NOW().toISOString(),
        idempotencyKey: "restart-plan",
      },
    })
    const pending = await eventually(() =>
      first.approvals.list("pending").find((approval) => approval.kind === "evidence-search"),
    )
    await first.close()
    assert.equal(first.runs.get(submitted.runId)?.state, "awaiting-evidence-approval")
    assert.equal(first.approvals.getById(pending.approvalId)?.status, "pending")

    const second = new HuntJobService({
      rootDirectory: root,
      workingDirectory: root,
      planIndexes: ["botsv1"],
      now: NOW,
      runner,
    })
    second.recover()
    const waiting = second.runs.get(submitted.runId)!
    await second.decideApproval({
      approvalId: pending.approvalId,
      expectedRevision: waiting.revision,
      decision: {
        kind: "allow-once",
        operatorId: "soc-b",
        comment: "Exact evidence query approved after restart.",
        decidedAt: NOW().toISOString(),
        idempotencyKey: "restart-evidence",
      },
    })
    const completed = await eventually(() => {
      const run = second.runs.get(submitted.runId)
      return run?.state === "completed" ? run : undefined
    })
    assert.equal(completed.status, "supported (concluded)")
    await second.close()
  })

  it("does not replay a query left uncertain between transport and checkpoint", async () => {
    const root = mkdtempSync(join(tmpdir(), "splunkth-job-receipt-restart-"))
    let transportCalls = 0
    const first = new HuntJobService({
      rootDirectory: root,
      workingDirectory: root,
      planIndexes: ["botsv1"],
      now: NOW,
      runner: async ({ actionExecutor, signal }) => {
        const authorization = await actionExecutor.authorize({
          runId: "hunt-receipt-restart",
          stepId: "aggregate-restart",
          operation: "aggregate",
          indexes: ["botsv1"],
          lookbackSeconds: 3600,
          guardedSpl: "search index=botsv1 earliest=-1h | stats count by host",
          maxResultRows: 100,
          remainingSearches: 1,
          reason: "surface candidate hosts",
        })
        assert.equal(authorization.kind, "allowed")
        transportCalls += 1
        await new Promise<void>((resolve) => {
          if (signal.aborted) resolve()
          else signal.addEventListener("abort", () => resolve(), { once: true })
        })
        return { exitCode: 0, status: "worker stopped after transport" }
      },
    })
    const submitted = first.submit({ threat: THREAT, startedBy: "soc-a", planner: "deepseek" })
    const plan = first.approvals.list("pending")[0]!
    await first.decideApproval({
      approvalId: plan.approvalId,
      expectedRevision: submitted.revision,
      decision: {
        kind: "allow-once",
        operatorId: "soc-a",
        comment: "Plan approved.",
        decidedAt: NOW().toISOString(),
        idempotencyKey: "receipt-plan",
      },
    })
    await eventually(() =>
      first.checkpoints.get(submitted.runId)?.executionReceipts.some(
        (receipt) => receipt.outcome === "started",
      )
        ? true
        : undefined,
    )
    await first.close()
    assert.equal(transportCalls, 1)

    const second = new HuntJobService({
      rootDirectory: root,
      workingDirectory: root,
      planIndexes: ["botsv1"],
      now: NOW,
      runner: async ({ actionExecutor }) => {
        const authorization = await actionExecutor.authorize({
          runId: "hunt-receipt-restart",
          stepId: "aggregate-restart",
          operation: "aggregate",
          indexes: ["botsv1"],
          lookbackSeconds: 3600,
          guardedSpl: "search index=botsv1 earliest=-1h | stats count by host",
          maxResultRows: 100,
          remainingSearches: 1,
          reason: "surface candidate hosts",
        })
        assert.equal(authorization.kind, "denied")
        if (authorization.kind === "denied") {
          assert.match(authorization.reason, /duplicate Splunk query/)
        }
        return { exitCode: 0, status: "inconclusive — prior transport outcome is uncertain" }
      },
    })
    second.recover()
    const completed = await eventually(() => {
      const run = second.runs.get(submitted.runId)
      return run?.state === "completed" ? run : undefined
    })
    assert.match(completed.status, /uncertain/)
    assert.equal(transportCalls, 1)
    await second.close()
  })
})
