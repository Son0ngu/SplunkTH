/**
 * PEAK-01-05: the report, tested for what it must NOT let a reader conclude.
 *
 * WHAT THIS FILE IS DEFENDING AGAINST
 *
 * A report is read by someone who did not build the system, and every failure
 * that matters here is a TRUE sentence read as a different one:
 *
 *   "we could not look"     read as  "we looked and saw nothing"
 *   "the hunt was inconclusive" read as "the estate is fine"
 *   "a proposal exists"     read as  "a detection is coming"
 *
 * None of those is a bug in a line of code; each is a bug in the SHAPE of the
 * artifact. So the assertions below are mostly structural — which fields exist,
 * what is carried verbatim, what is computed rather than chosen — because that
 * is the level at which the failure would occur.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { buildHuntReport } from "../../../src/threat-hunting/program/hunt-report.ts"
import type {
  GapRecord,
  HuntBacklogItem,
  HuntExecution,
  HuntProposalSummary,
} from "../../../src/threat-hunting/types/program.ts"
import type { ReconciliationRecord } from "../../../src/threat-hunting/reconciliation/types.ts"

// ── fixtures ────────────────────────────────────────────────────────────────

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

function reconciliationRecord(overrides: Partial<ReconciliationRecord> = {}): ReconciliationRecord {
  return {
    id: "rec-1",
    snapshotId: "snap-1",
    concept: "process creation",
    subjectKind: "field",
    subject: "acme:process.parent_process_name",
    coordinate: "field:acme:process.parent_process_name",
    knowledgeFactIds: ["fact-1"],
    evidenceFactIds: ["ev-1"],
    state: "coverage-drift",
    executionAllowed: true,
    resolutionReason: "live coverage is 12%, below the group-by floor",
    timestamp: "2026-01-01T00:01:00.000Z",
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
  return {
    id: "coverage-gap:acme:process.parent_process_name",
    kind: "coverage-gap",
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
    status: "open",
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

function report(overrides: Partial<Parameters<typeof buildHuntReport>[0]> = {}) {
  return buildHuntReport({
    id: "report-1",
    generatedAt: "2026-01-02T00:00:00.000Z",
    executions: [],
    gaps: [],
    backlog: [],
    proposals: [],
    ...overrides,
  })
}

// ── the shape that keeps the sections apart ─────────────────────────────────

describe("the report's shape", () => {
  it("has no field in which a finding and a gap could be merged", () => {
    // The separation is structural, not a matter of wording: there is one field
    // for what we learned about the threat and another for what we learned about
    // the enterprise, and NO third field holding both. A later author adding one
    // breaks this assertion, which is the point of freezing the key list.
    assert.deepEqual(Object.keys(report()).sort(), [
      "caveats",
      "findings",
      "gaps",
      "generatedAt",
      "id",
      "metrics",
      "notHunted",
      "objectives",
      "openQuestions",
      "proposals",
    ])
  })

  it("carries findings and gaps as two lists with two counts, never one", () => {
    const built = report({
      executions: [execution(), execution({ huntId: "hunt-2" })],
      gaps: [gapRecord()],
    })

    assert.equal(built.findings.length, 2)
    assert.equal(built.gaps.length, 1)
    assert.equal(built.metrics.hunts.total, 2)
    assert.equal(built.metrics.gaps.total, 1)
  })

  it("states the standing caveats on every report, including an empty one", () => {
    const built = report()
    assert.ok(built.caveats.length >= 4, `expected standing caveats, found ${built.caveats.length}`)
  })

  it("never claims live verification — the caveat names the absence", () => {
    const built = report()
    assert.ok(
      built.caveats.some((caveat) => /No hunt in this report has been verified against a live/.test(caveat)),
      "a reader must be told no result here comes from a live deployment",
    )
    for (const caveat of built.caveats) {
      assert.doesNotMatch(caveat, /^\s*verified/i, `a caveat reads as a claim: ${caveat}`)
    }
  })

  it("says nothing was published or scheduled, because nothing can be", () => {
    assert.ok(
      report().caveats.some((caveat) => /has been published, deployed, enabled or scheduled/.test(caveat)),
    )
  })

  it("does not rank, score or recommend — there is no field in which to", () => {
    // Asserted over the artifact's FIELD NAMES rather than over its prose. The
    // caveats themselves say a count "is not a score", and a substring search
    // over the whole report would read that denial as the thing it denies —
    // the same mistake the boundary test avoids for `publish`.
    //
    // The claim is that the report cannot rank: there is no field anywhere in
    // it named for a ranking, a score, a recommendation or a priority. The
    // backlog's own `priority` deliberately does not travel into the artifact.
    const built = report({
      executions: [execution(), execution({ huntId: "hunt-2", finalStatus: "supported" })],
      backlog: [backlogItem({ priority: "high" })],
    })

    const ranked = fieldNames(built).filter((name) => /score|rank|recommend|priorit/i.test(name))
    assert.deepEqual(ranked, [])
  })
})

/** Every object key anywhere in a value, so a nested ranking field cannot hide. */
function fieldNames(value: unknown): string[] {
  if (Array.isArray(value)) return value.flatMap(fieldNames)
  if (typeof value !== "object" || value === null) return []
  return Object.entries(value).flatMap(([key, child]) => [key, ...fieldNames(child)])
}

// ── the split that matters most ─────────────────────────────────────────────

describe("the report — insufficient-environment", () => {
  it("carries it through untouched rather than rendering it as inconclusive", () => {
    const built = report({ executions: [execution({ finalStatus: "insufficient-environment" })] })

    assert.equal(built.findings[0]?.status, "insufficient-environment")
    assert.notEqual(built.findings[0]?.status, "inconclusive")
    // The two are counted apart as well, so the distinction survives to the
    // number a reader makes a decision with.
    assert.equal(built.metrics.hunts.byStatus["insufficient-environment"], 1)
    assert.equal(built.metrics.hunts.byStatus.inconclusive, 0)
    assert.equal(built.metrics.environmentLimitedRate, 1)
  })

  it("leaves an inconclusive hunt inconclusive — the two are not synonyms either way", () => {
    const built = report({ executions: [execution({ finalStatus: "inconclusive" })] })
    assert.equal(built.findings[0]?.status, "inconclusive")
    assert.equal(built.metrics.hunts.byStatus["insufficient-environment"], 0)
  })
})

describe("the report — findings", () => {
  it("computes the output level from what the hunt produced, never for effect", () => {
    const built = report({
      executions: [
        execution({ huntId: "hunt-1" }),
        execution({
          huntId: "hunt-2",
          detection: { id: "detection-1" } as HuntExecution["detection"],
        }),
      ],
    })

    assert.equal(built.findings[0]?.outputLevel, "report")
    assert.equal(built.findings[0]?.detectionId, undefined)
    assert.equal(built.findings[1]?.outputLevel, "analytics-in-code")
    assert.equal(built.findings[1]?.detectionId, "detection-1")
  })

  it("never claims `signature`, which only a human decision can produce", () => {
    const built = report({
      executions: [
        execution({
          huntId: "hunt-1",
          detection: { id: "detection-1" } as HuntExecution["detection"],
        }),
      ],
      proposals: [proposal({ status: "approved" })],
    })

    assert.ok(
      built.findings.every((finding) => finding.outputLevel !== "signature"),
      "a signature is reachable only through a human decision, not from a hunt",
    )
    // ...but the approval is not hidden: it is counted where it belongs.
    assert.equal(built.metrics.detections.byOutputLevel.signature, 1)
  })

  it("names the hypothesis that was tested, and says so plainly when there was none", () => {
    const backlog = [backlogItem()]
    const built = report({
      backlog,
      executions: [
        execution({ huntId: "hunt-1", backlogItemId: "backlog-1" }),
        execution({ huntId: "hunt-2", objective: "an ad-hoc browse" }),
      ],
    })

    const fromBacklog = built.findings.find((finding) => finding.huntId === "hunt-1")
    const adHoc = built.findings.find((finding) => finding.huntId === "hunt-2")

    assert.equal(fromBacklog?.hypothesisStatement, backlog[0]?.hypothesisToTest)
    // NOT the objective. "determine whether X" is a method and "X is observable"
    // is falsifiable; substituting one for the other would turn a browse into a
    // test in the retelling.
    assert.notEqual(adHoc?.hypothesisStatement, "an ad-hoc browse")
    assert.match(adHoc?.hypothesisStatement ?? "", /no hypothesis was stated before this hunt/)
  })

  it("carries the ids a reader walks to re-derive the finding", () => {
    const built = report({
      executions: [
        execution({
          snapshotId: "snap-1",
          reconciliationRecords: [reconciliationRecord({ id: "rec-1" }), reconciliationRecord({ id: "rec-2" })],
        }),
      ],
    })
    assert.deepEqual(built.findings[0]?.attestationIds, ["snap-1", "rec-1", "rec-2"])
  })
})

describe("the report — proposals", () => {
  it("carries a proposal's status verbatim rather than softening it", () => {
    const awaiting = proposal({ status: "awaiting-human" })
    const built = report({ proposals: [awaiting] })

    assert.equal(built.proposals[0]?.status, "awaiting-human")
    assert.equal(built.metrics.detections.byOutputLevel.signature, 0)
  })

  it("does not describe a rejected proposal as waiting, or a waiting one as approved", () => {
    const built = report({ proposals: [proposal({ proposalId: "p-1", status: "rejected" })] })
    assert.equal(built.proposals[0]?.status, "rejected")
    assert.ok(
      built.caveats.some((caveat) => /awaiting-human` is not an approval in progress/.test(caveat)),
      "the reader must be told a waiting proposal has not been decided",
    )
  })

  it("carries a proposal's open questions to the reviewer, naming the proposal", () => {
    const built = report({
      proposals: [proposal({ proposalId: "p-7", openQuestions: ["is the field populated in prod?"] })],
    })
    assert.deepEqual(built.openQuestions, ["`p-7`: is the field populated in prod?"])
  })
})

// ── what was NOT hunted ─────────────────────────────────────────────────────

describe("the report — objectives and notHunted", () => {
  it("lists as an objective only what was actually run", () => {
    const built = report({
      backlog: [backlogItem({ id: "backlog-1" }), backlogItem({ id: "backlog-2", objective: "wanted, not run" })],
      executions: [execution({ huntId: "hunt-1", backlogItemId: "backlog-1" })],
    })

    assert.deepEqual(
      built.objectives.map((objective) => objective.backlogItemId),
      ["backlog-1"],
    )
  })

  it("lists what was NOT hunted, because a report of findings alone misleads", () => {
    const built = report({
      backlog: [
        backlogItem({ id: "backlog-1" }),
        backlogItem({ id: "backlog-2", objective: "wanted, not run", status: "blocked" }),
      ],
      executions: [execution({ huntId: "hunt-1", backlogItemId: "backlog-1" })],
    })

    assert.deepEqual(built.notHunted, [
      { backlogItemId: "backlog-2", objective: "wanted, not run", status: "blocked" },
    ])
  })

  it("reports every backlog item as not hunted when nothing has run", () => {
    const built = report({ backlog: [backlogItem({ id: "backlog-1" })] })
    assert.equal(built.objectives.length, 0)
    assert.equal(built.notHunted.length, 1)
  })

  it("carries the techniques and source of an objective, so a reader can trace it", () => {
    const built = report({
      backlog: [backlogItem({ id: "backlog-1", techniqueIds: ["T1059.001"], source: "gap" })],
      executions: [execution({ huntId: "hunt-1", backlogItemId: "backlog-1" })],
    })

    assert.equal(built.objectives[0]?.source, "gap")
    assert.deepEqual(built.objectives[0]?.techniqueIds, ["T1059.001"])
  })

  it("reports an item with no techniques as an empty list rather than omitting it", () => {
    const built = report({
      backlog: [backlogItem({ id: "backlog-1", techniqueIds: undefined })],
      executions: [execution({ huntId: "hunt-1", backlogItemId: "backlog-1" })],
    })
    assert.deepEqual(built.objectives[0]?.techniqueIds, [])
  })
})

// ── what is unresolved ──────────────────────────────────────────────────────

describe("the report — open questions", () => {
  it("raises a hunt left open as a question standing, not as an answer", () => {
    const built = report({ executions: [execution({ finalStatus: "open", objective: "is X visible?" })] })
    assert.equal(built.openQuestions.length, 1)
    assert.match(built.openQuestions[0] ?? "", /is X visible\?/)
    assert.match(built.openQuestions[0] ?? "", /left open/)
  })

  it("raises no question for a hunt that reached a conclusion", () => {
    for (const status of ["supported", "refuted", "inconclusive", "insufficient-environment"] as const) {
      assert.deepEqual(report({ executions: [execution({ finalStatus: status })] }).openQuestions, [])
    }
  })

  it("does not restate the gap register as open questions", () => {
    // Gaps are section (3) in their own vocabulary. Restating them here would
    // give a reader the same finding twice and imply the two lists are one.
    const built = report({ gaps: [gapRecord()] })
    assert.deepEqual(built.openQuestions, [])
    assert.equal(built.gaps.length, 1)
  })
})

// ── the empty report ────────────────────────────────────────────────────────

describe("the report — nothing happened yet", () => {
  it("produces a readable report rather than zeros that read as results", () => {
    const built = report()

    assert.deepEqual(built.objectives, [])
    assert.deepEqual(built.findings, [])
    assert.deepEqual(built.gaps, [])
    assert.deepEqual(built.notHunted, [])
    assert.deepEqual(built.openQuestions, [])
    assert.equal(built.metrics.hunts.total, 0)
    assert.equal(built.metrics.environmentLimitedRate, 0)
    assert.equal(Number.isNaN(built.metrics.environmentLimitedRate), false)
    assert.ok(built.caveats.length > 0, "the caveats do not depend on there being anything to report")
  })

  it("carries the id and timestamp it was given rather than stamping its own", () => {
    const built = report({ id: "report-9", generatedAt: "2026-03-01T00:00:00.000Z" })
    assert.equal(built.id, "report-9")
    assert.equal(built.generatedAt, "2026-03-01T00:00:00.000Z")
  })
})
