/**
 * PEAK-01-03: the derived metrics.
 *
 * WHAT THIS FILE IS DEFENDING AGAINST
 *
 * A metric is a number someone makes a decision with, so the failures that
 * matter here are the ones that produce a plausible number rather than an error:
 *
 *   **`insufficient-environment` merged into `inconclusive`.** The two have
 *   opposite remedies — one is more hunting, the other is more collection — and
 *   a program that reported a visibility problem as a hunting problem would send
 *   someone to write a query when they needed to onboard a data source. This is
 *   the assertion the whole file is organised around.
 *
 *   **A member that never occurred missing from a `by*` record.** A missing key
 *   reads as "not measured"; `0` reads as "measured, and none". Only one of those
 *   is true.
 *
 *   **`blockedByGap` counting a finished hunt.** The number exists to say what is
 *   in the way right now; if it grew forever as a program matured it would say
 *   nothing at all.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { deriveMetrics } from "../../../src/threat-hunting/program/metrics.ts"
import type {
  GapRecord,
  HuntBacklogItem,
  HuntExecution,
  HuntProposalSummary,
} from "../../../src/threat-hunting/types/program.ts"

// ── fixtures ────────────────────────────────────────────────────────────────

function execution(overrides: Partial<HuntExecution> = {}): HuntExecution {
  return {
    huntId: "hunt-1",
    objective: "determine whether PowerShell downloads are visible",
    startedAt: "2026-01-01T00:00:00.000Z",
    finishedAt: "2026-01-01T00:01:00.000Z",
    finalStatus: "inconclusive",
    termination: "planner-concluded",
    knowledgeAvailability: "available",
    evidenceAvailability: "available",
    snapshotId: "snap-1",
    reductionWarnings: [],
    reconciliationRecords: [],
    sources: { mapping: true, reconciliation: true, overlap: true, reduction: true },
    ...overrides,
  }
}

function gapRecord(overrides: Partial<GapRecord> = {}): GapRecord {
  const base = {
    id: "coverage-gap:acme:process.parent_process_name",
    kind: "coverage-gap" as const,
    subject: "acme:process.parent_process_name",
    occurrences: [
      {
        huntId: "hunt-1",
        snapshotId: "snap-1",
        at: "2026-01-01T00:01:00.000Z",
        detail: "live coverage is 12%",
        attestationIds: [],
      },
    ],
    firstSeenAt: "2026-01-01T00:01:00.000Z",
    lastSeenAt: "2026-01-01T00:01:00.000Z",
    detail: "live coverage is 12%",
    status: "open" as const,
  }
  return { ...base, ...overrides }
}

function backlogItem(overrides: Partial<HuntBacklogItem> = {}): HuntBacklogItem {
  return {
    id: "backlog-1",
    objective: "determine whether PowerShell downloads are visible",
    source: "threat-intelligence",
    priority: "high",
    requiredConcepts: ["process creation"],
    hypothesisToTest: "A process that downloads a payload is observable in acme:process.",
    status: "proposed",
    rationale: "vendor report",
    createdBy: "analyst-a",
    createdAt: "2026-01-01T00:00:00.000Z",
    ...overrides,
  }
}

function proposal(overrides: Partial<HuntProposalSummary> = {}): HuntProposalSummary {
  return {
    proposalId: "proposal-1",
    candidateId: "detection-1",
    hypothesisId: "hypothesis-1",
    outcomeKind: "no-firing",
    status: "awaiting-human",
    openQuestions: [],
    ...overrides,
  }
}

// ── hunts ───────────────────────────────────────────────────────────────────

describe("deriveMetrics — hunts", () => {
  it("keeps insufficient-environment apart from inconclusive", () => {
    const metrics = deriveMetrics({
      executions: [
        execution({ huntId: "hunt-1", finalStatus: "inconclusive" }),
        execution({ huntId: "hunt-2", finalStatus: "insufficient-environment" }),
        execution({ huntId: "hunt-3", finalStatus: "insufficient-environment" }),
      ],
      gaps: [],
      backlog: [],
      proposals: [],
    })

    assert.equal(metrics.hunts.byStatus.inconclusive, 1)
    assert.equal(metrics.hunts.byStatus["insufficient-environment"], 2)
    assert.equal(metrics.environmentLimitedRate, 2 / 3)
  })

  it("reports every status, including the ones that never occurred", () => {
    const metrics = deriveMetrics({ executions: [], gaps: [], backlog: [], proposals: [] })
    assert.deepEqual(metrics.hunts.byStatus, {
      open: 0,
      supported: 0,
      refuted: 0,
      inconclusive: 0,
      "insufficient-environment": 0,
    })
  })

  it("counts by termination reason", () => {
    const metrics = deriveMetrics({
      executions: [
        execution({ huntId: "hunt-1", termination: "planner-concluded" }),
        execution({ huntId: "hunt-2", termination: "planner-concluded" }),
        execution({ huntId: "hunt-3", termination: "budget-exhausted" }),
      ],
      gaps: [],
      backlog: [],
      proposals: [],
    })
    assert.deepEqual(metrics.hunts.byTermination, { "planner-concluded": 2, "budget-exhausted": 1 })
  })

  it("reports a zero rate rather than NaN when nothing has run", () => {
    const metrics = deriveMetrics({ executions: [], gaps: [], backlog: [], proposals: [] })
    assert.equal(metrics.hunts.total, 0)
    assert.equal(metrics.environmentLimitedRate, 0)
    assert.equal(Number.isNaN(metrics.environmentLimitedRate), false)
  })
})

// ── gaps ────────────────────────────────────────────────────────────────────

describe("deriveMetrics — gaps", () => {
  it("counts open and closed separately, and every kind", () => {
    const metrics = deriveMetrics({
      executions: [],
      gaps: [
        gapRecord({ id: "a", kind: "coverage-gap", status: "open" }),
        gapRecord({ id: "b", kind: "coverage-gap", status: "closed" }),
        gapRecord({ id: "c", kind: "telemetry-gap", subject: "signature_status", status: "open" }),
      ],
      backlog: [],
      proposals: [],
    })

    assert.equal(metrics.gaps.total, 3)
    assert.equal(metrics.gaps.open, 2)
    assert.equal(metrics.gaps.closed, 1)
    assert.equal(metrics.gaps.byKind["coverage-gap"], 2)
    assert.equal(metrics.gaps.byKind["telemetry-gap"], 1)
    assert.equal(metrics.gaps.byKind["bounding-gap"], 0)
    assert.deepEqual(Object.keys(metrics.gaps.byKind).sort(), [
      "bounding-gap",
      "coverage-gap",
      "detection-gap",
      "documentation-drift",
      "knowledge-gap",
      "telemetry-gap",
      "visibility-gap",
    ])
  })

  it("counts a gap seen twice as recurring — the number no single hunt can compute", () => {
    const metrics = deriveMetrics({
      executions: [],
      gaps: [
        gapRecord({
          id: "a",
          occurrences: [
            { huntId: "hunt-1", snapshotId: "s1", at: "2026-01-01T00:00:00.000Z", detail: "d", attestationIds: [] },
            { huntId: "hunt-2", snapshotId: "s2", at: "2026-02-01T00:00:00.000Z", detail: "d", attestationIds: [] },
          ],
        }),
        gapRecord({ id: "b", subject: "other" }),
      ],
      backlog: [],
      proposals: [],
    })

    assert.equal(metrics.gaps.recurring, 1)
  })
})

// ── detections ──────────────────────────────────────────────────────────────

describe("deriveMetrics — detections", () => {
  it("splits hunts by what they actually produced, and never claims a dashboard", () => {
    const metrics = deriveMetrics({
      executions: [
        execution({
          huntId: "hunt-1",
          detection: { id: "detection-1" } as HuntExecution["detection"],
        }),
        execution({ huntId: "hunt-2" }),
      ],
      gaps: [],
      backlog: [],
      proposals: [proposal({ status: "approved" }), proposal({ status: "rejected" })],
    })

    assert.equal(metrics.detections.candidates, 1)
    assert.equal(metrics.detections.byOutputLevel["analytics-in-code"], 1)
    // The hunt that built nothing has a finding served by the report and no more.
    assert.equal(metrics.detections.byOutputLevel.report, 1)
    // Reachable only through a human decision, so it is counted from the
    // decisions rather than from anything this layer can produce.
    assert.equal(metrics.detections.byOutputLevel.signature, 1)
    assert.equal(metrics.detections.byOutputLevel.dashboard, 0)
  })

  it("counts an awaiting-human proposal as neither approved nor rejected", () => {
    const metrics = deriveMetrics({
      executions: [],
      gaps: [],
      backlog: [],
      proposals: [proposal({ status: "awaiting-human" })],
    })
    assert.equal(metrics.detections.byOutputLevel.signature, 0)
  })
})

// ── backlog ─────────────────────────────────────────────────────────────────

describe("deriveMetrics — backlog", () => {
  it("reports every backlog status", () => {
    const metrics = deriveMetrics({ executions: [], gaps: [], backlog: [], proposals: [] })
    assert.deepEqual(metrics.backlog.byStatus, {
      proposed: 0,
      approved: 0,
      running: 0,
      completed: 0,
      abandoned: 0,
      blocked: 0,
    })
  })

  it("computes blockedByGap by joining required concepts against OPEN gaps", () => {
    const metrics = deriveMetrics({
      executions: [],
      gaps: [
        gapRecord({
          id: "telemetry-gap:signature status",
          kind: "telemetry-gap",
          subject: "signature status",
          concept: "signature status",
          status: "open",
        }),
      ],
      backlog: [
        backlogItem({ id: "backlog-1", requiredConcepts: ["signature status"] }),
        backlogItem({ id: "backlog-2", requiredConcepts: ["process creation"] }),
      ],
      proposals: [],
    })

    assert.equal(metrics.backlog.blockedByGap, 1)
  })

  it("matches a concept regardless of case and surrounding space", () => {
    const metrics = deriveMetrics({
      executions: [],
      gaps: [
        gapRecord({
          id: "telemetry-gap:signature status",
          kind: "telemetry-gap",
          subject: "signature status",
          concept: "signature status",
          status: "open",
        }),
      ],
      backlog: [backlogItem({ requiredConcepts: ["  Signature Status "] })],
      proposals: [],
    })
    assert.equal(metrics.backlog.blockedByGap, 1)
  })

  it("does NOT count a CLOSED gap as blocking anything", () => {
    const metrics = deriveMetrics({
      executions: [],
      gaps: [
        gapRecord({
          id: "telemetry-gap:signature status",
          kind: "telemetry-gap",
          subject: "signature status",
          concept: "signature status",
          status: "closed",
        }),
      ],
      backlog: [backlogItem({ requiredConcepts: ["signature status"] })],
      proposals: [],
    })
    assert.equal(metrics.backlog.blockedByGap, 0)
  })

  it("does NOT count a finished hunt as blocked by a gap", () => {
    const gaps = [
      gapRecord({
        id: "telemetry-gap:signature status",
        kind: "telemetry-gap",
        subject: "signature status",
        concept: "signature status",
        status: "open",
      }),
    ]
    const metrics = deriveMetrics({
      executions: [],
      gaps,
      backlog: [
        backlogItem({ id: "backlog-1", requiredConcepts: ["signature status"], status: "completed" }),
        backlogItem({ id: "backlog-2", requiredConcepts: ["signature status"], status: "abandoned" }),
      ],
      proposals: [],
    })
    assert.equal(metrics.backlog.blockedByGap, 0)
  })

  it("does not match a gap about the estate against an item's concept list", () => {
    const metrics = deriveMetrics({
      executions: [],
      gaps: [
        gapRecord({
          id: "visibility-gap:environment",
          kind: "visibility-gap",
          subject: "environment",
          status: "open",
        }),
      ],
      backlog: [backlogItem({ requiredConcepts: ["environment"] })],
      proposals: [],
    })
    // `environment` is the SUBJECT of a finding about the estate, not a telemetry
    // concept an item declared — the two vocabularies are not the same and the
    // join must not pretend they are. The gap carries no `concept`, so it cannot
    // reach an item's concept list even when the strings are identical.
    assert.equal(metrics.backlog.blockedByGap, 0)
  })

  it("counts an item blocked by a coverage-gap on a concept it declared", () => {
    const metrics = deriveMetrics({
      executions: [],
      gaps: [
        gapRecord({
          id: "coverage-gap:acme:process.parent_process_name",
          kind: "coverage-gap",
          subject: "acme:process.parent_process_name",
          concept: "process creation",
          status: "open",
        }),
      ],
      backlog: [backlogItem({ requiredConcepts: ["process creation"], status: "blocked" })],
      proposals: [],
    })
    assert.equal(metrics.backlog.blockedByGap, 1)
  })
})
