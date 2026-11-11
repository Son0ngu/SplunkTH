import assert from "node:assert/strict"
import { mkdtempSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { describe, it } from "node:test"

import {
  ThreatHuntActionExecutor,
  type ThreatHuntApprovalPrompt,
} from "../../src/threat-hunting/runtime/action-executor.ts"

function executor(
  onApprovalRequired?: (prompt: ThreatHuntApprovalPrompt) => Promise<
    | { kind: "approve"; grant: { kind: "allow-once"; requestDigest: string } }
    | { kind: "deny"; reason: string }
  >,
  approvedIndexes?: readonly string[],
): ThreatHuntActionExecutor {
  return new ThreatHuntActionExecutor({
    workingDirectory: mkdtempSync(join(tmpdir(), "splunkth-action-executor-")),
    signal: new AbortController().signal,
    sessionId: "action-executor-test",
    ...(approvedIndexes === undefined ? {} : { approvedIndexes }),
    ...(onApprovalRequired === undefined ? {} : { onApprovalRequired }),
  })
}

describe("ThreatHuntActionExecutor", () => {
  it("allows metadata and aggregate through the shared permission runtime", async () => {
    const runtime = executor()
    const metadata = await runtime.authorize({
      runId: "run-1",
      stepId: "metadata-1",
      operation: "metadata",
      indexes: ["botsv1"],
      remainingSearches: 4,
      reason: "profile the estate",
    })
    const aggregate = await runtime.authorize({
      runId: "run-1",
      stepId: "aggregate-1",
      operation: "aggregate",
      indexes: ["botsv1"],
      lookbackSeconds: 3600,
      guardedSpl: "search index=botsv1 earliest=-1h | stats count by host",
      maxResultRows: 100,
      remainingSearches: 3,
      reason: "surface candidate hosts",
    })
    assert.equal(metadata.kind, "allowed")
    assert.equal(aggregate.kind, "allowed")
  })

  it("requires SOC for evidence and binds the grant to the exact request digest", async () => {
    const prompts: ThreatHuntApprovalPrompt[] = []
    const runtime = executor(async (prompt) => {
      prompts.push(prompt)
      return {
        kind: "approve",
        grant: { kind: "allow-once", requestDigest: prompt.requestDigest },
      }
    })
    const allowed = await runtime.authorize({
      runId: "run-2",
      stepId: "evidence-1",
      operation: "evidence",
      indexes: ["botsv1"],
      sourcetypes: ["XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"],
      lookbackSeconds: 3600,
      guardedSpl: "search index=botsv1 earliest=-1h | head 5",
      maxRawEvents: 5,
      remainingSearches: 2,
      reason: "inspect the candidate host",
    })
    assert.equal(allowed.kind, "allowed")
    assert.equal(prompts.length, 1)
    assert.equal(prompts[0]?.facts.resources[0]?.kind, "splunk-search")
    assert.equal(prompts[0]?.requestDigest, allowed.requestDigest)
  })

  it("fails closed when evidence has no SOC approval handler", async () => {
    const denied = await executor().authorize({
      runId: "run-3",
      stepId: "evidence-1",
      operation: "evidence",
      indexes: ["botsv1"],
      lookbackSeconds: 3600,
      guardedSpl: "search index=botsv1 earliest=-1h | head 5",
      maxRawEvents: 5,
      remainingSearches: 2,
      reason: "inspect raw events",
    })
    assert.equal(denied.kind, "denied")
    if (denied.kind === "denied") assert.match(denied.reason, /approval handler/)
  })

  it("asks SOC before an aggregate search expands beyond the approved plan indexes", async () => {
    const prompts: ThreatHuntApprovalPrompt[] = []
    const runtime = executor(async (prompt) => {
      prompts.push(prompt)
      return {
        kind: "approve",
        grant: { kind: "allow-once", requestDigest: prompt.requestDigest },
      }
    }, ["botsv1"])
    const result = await runtime.authorize({
      runId: "run-scope",
      stepId: "aggregate-outside-plan",
      operation: "aggregate",
      indexes: ["main"],
      lookbackSeconds: 3600,
      guardedSpl: "search index=main earliest=-1h | stats count by host",
      maxResultRows: 100,
      remainingSearches: 2,
      reason: "follow a candidate into a new index",
    })
    assert.equal(result.kind, "allowed")
    assert.equal(prompts.length, 1)
    assert.equal(prompts[0]?.approvalKind, "scope-expansion")
    assert.match(prompts[0]?.decision.reason ?? "", /outside the approved hunt plan/)
  })

  it("blocks automatic replay when an exact request has an uncertain started receipt", async () => {
    const runtime = new ThreatHuntActionExecutor({
      workingDirectory: mkdtempSync(join(tmpdir(), "splunkth-action-receipt-")),
      signal: new AbortController().signal,
      sessionId: "receipt-test",
      executionReceipts: [
        {
          idempotencyKey: "placeholder",
          stepId: "aggregate-uncertain",
          queryId: "aggregate-uncertain",
          startedAt: "2026-11-11T00:00:00.000Z",
          outcome: "started",
        },
      ],
    })
    const first = await runtime.authorize({
      runId: "run-receipt",
      stepId: "aggregate-uncertain",
      operation: "aggregate",
      indexes: ["botsv1"],
      lookbackSeconds: 3600,
      guardedSpl: "search index=botsv1 earliest=-1h | stats count by host",
      maxResultRows: 100,
      remainingSearches: 1,
      reason: "surface candidate hosts",
    })
    assert.equal(first.kind, "allowed")
    if (first.kind !== "allowed") return

    const replay = new ThreatHuntActionExecutor({
      workingDirectory: mkdtempSync(join(tmpdir(), "splunkth-action-replay-")),
      signal: new AbortController().signal,
      sessionId: "receipt-test",
      executionReceipts: [
        {
          idempotencyKey: first.requestDigest,
          stepId: "aggregate-uncertain",
          queryId: "aggregate-uncertain",
          startedAt: "2026-11-11T00:00:00.000Z",
          outcome: "started",
        },
      ],
    })
    const denied = await replay.authorize({
      runId: "run-receipt",
      stepId: "aggregate-uncertain",
      operation: "aggregate",
      indexes: ["botsv1"],
      lookbackSeconds: 3600,
      guardedSpl: "search index=botsv1 earliest=-1h | stats count by host",
      maxResultRows: 100,
      remainingSearches: 1,
      reason: "surface candidate hosts",
    })
    assert.equal(denied.kind, "denied")
    if (denied.kind === "denied") assert.match(denied.reason, /duplicate Splunk query/)
  })
})
