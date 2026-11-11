/**
 * PEAK-01-02: the gap register.
 *
 * WHAT THIS FILE IS DEFENDING AGAINST
 *
 * The register is an ACCUMULATION, and an accumulation has exactly one way to be
 * quietly wrong: it can count one finding as two, or two as one. Both failures
 * are invisible in the output — a register that double-counts still looks like a
 * register, and one that never accumulates still looks like a register that has
 * only ever seen each gap once.
 *
 * So the tests come in three groups, and the third is the point of the module:
 *
 *   **the derivation** — each `GapKind` comes from the value the brief's table
 *   names, and the four things that are NOT gaps stay out. `live-only` is the
 *   one that matters most: `reconciliation/types.ts` says outright that an
 *   observed-but-undocumented sourcetype is "NOT an error", and a register that
 *   counted it would report a working sensor as a missing one.
 *
 *   **the exclusions that look like gaps** — `unknown` overlap is not `gap`,
 *   `no-rows` is not truncation, `unresolved` is not classified. Each is the
 *   one-line simplification that would be wrong.
 *
 *   **recurrence** — `occurrences.length` is the field no single hunt can
 *   compute, and therefore the only thing here that justifies a new layer.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { accumulateGaps, gapsInExecution } from "../../../src/threat-hunting/program/gap-register.ts"
import { gapId } from "../../../src/threat-hunting/types/program.ts"
import type {
  GapSourceAvailability,
  HuntExecution,
} from "../../../src/threat-hunting/types/program.ts"
import type { ReconciliationRecord } from "../../../src/threat-hunting/reconciliation/types.ts"

// ── fixtures ────────────────────────────────────────────────────────────────

/**
 * Every source present by default.
 *
 * A fixture that left them `false` would emit four `record-source` gaps into
 * every test and drown the derivation being asserted — which is itself the
 * argument for those gaps existing, and for testing them on purpose below.
 */
const ALL_SOURCES: GapSourceAvailability = {
  mapping: true,
  reconciliation: true,
  overlap: true,
  reduction: true,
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
    sources: ALL_SOURCES,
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
    timestamp: "2026-01-01T00:00:30.000Z",
    ...overrides,
  }
}

function ids(executions: readonly HuntExecution[]): readonly string[] {
  return accumulateGaps(executions).map((record) => record.id)
}

// ── identity ────────────────────────────────────────────────────────────────

describe("gapId", () => {
  it("normalises case and whitespace, so one subject is one gap", () => {
    assert.equal(
      gapId("coverage-gap", "  Acme:Process.Parent_Process_Name "),
      gapId("coverage-gap", "acme:process.parent_process_name"),
    )
  })

  it("keeps kinds apart, so two findings about one subject stay two gaps", () => {
    assert.notEqual(gapId("telemetry-gap", "x"), gapId("coverage-gap", "x"))
  })
})

// ── the derivation ──────────────────────────────────────────────────────────

describe("gapsInExecution — the derivation table", () => {
  it("derives a telemetry-gap from an unmapped concept", () => {
    const gaps = gapsInExecution(
      execution({
        mapping: {
          hypothesisId: "hypothesis-1",
          mappings: [],
          unmappedConcepts: [
            {
              concept: "payload download",
              reason: "no index carries this concept",
              knowledgeClaimsCoverage: false,
            },
          ],
          disagreements: [],
          sufficientForQueryPlanning: false,
        },
      }),
    )

    assert.deepEqual(
      gaps.map((gap) => gap.id),
      ["telemetry-gap:payload download"],
    )
  })

  it("says so when the documentation claims a coverage the environment does not have", () => {
    const gaps = gapsInExecution(
      execution({
        mapping: {
          hypothesisId: "hypothesis-1",
          mappings: [],
          unmappedConcepts: [
            {
              concept: "payload download",
              reason: "no index carries this concept",
              knowledgeClaimsCoverage: true,
            },
          ],
          disagreements: [],
          sufficientForQueryPlanning: false,
        },
      }),
    )

    assert.match(gaps[0]?.detail ?? "", /document and the environment disagree/)
  })

  it("derives a telemetry-gap from a knowledge-only reconciliation", () => {
    const gaps = gapsInExecution(
      execution({
        reconciliationRecords: [
          reconciliationRecord({ state: "knowledge-only", subject: "acme:proxy" }),
        ],
      }),
    )
    assert.deepEqual(
      gaps.map((gap) => gap.id),
      ["telemetry-gap:acme:proxy"],
    )
  })

  it("derives a documentation-drift from schema-drift, conflict and knowledge-stale", () => {
    const gaps = gapsInExecution(
      execution({
        reconciliationRecords: [
          reconciliationRecord({ id: "rec-1", state: "schema-drift", subject: "a" }),
          reconciliationRecord({ id: "rec-2", state: "conflict", subject: "b" }),
          reconciliationRecord({ id: "rec-3", state: "knowledge-stale", subject: "c" }),
        ],
      }),
    )
    assert.deepEqual(
      gaps.map((gap) => gap.id).sort(),
      ["documentation-drift:a", "documentation-drift:b", "documentation-drift:c"],
    )
  })

  it("derives a coverage-gap from coverage-drift, and carries the record id as attestation", () => {
    const gaps = gapsInExecution(
      execution({ reconciliationRecords: [reconciliationRecord({ id: "rec-7" })] }),
    )
    assert.deepEqual(
      gaps.map((gap) => gap.id),
      ["coverage-gap:acme:process.parent_process_name"],
    )
    assert.deepEqual(gaps[0]?.attestationIds, ["rec-7"])
  })

  it("derives a detection-gap from an overlap of `gap`, with the recommendation as the remedy", () => {
    const gaps = gapsInExecution(
      execution({
        detection: {
          behaviorCovered: ["process creation"],
        } as unknown as HuntExecution["detection"],
        overlap: {
          relationship: "gap",
          considered: ["detection-9"],
          recommendation: "write a rule for process creation with a download parent",
        },
      }),
    )

    assert.deepEqual(
      gaps.map((gap) => gap.id),
      ["detection-gap:process creation"],
    )
    assert.equal(
      gaps[0]?.remedy,
      "write a rule for process creation with a download parent",
    )
  })

  it("derives a visibility-gap from insufficient-environment", () => {
    const gaps = gapsInExecution(execution({ finalStatus: "insufficient-environment" }))
    assert.deepEqual(
      gaps.map((gap) => gap.id),
      ["visibility-gap:environment"],
    )
  })

  it("derives a visibility-gap from an evidence plane that did not answer", () => {
    const gaps = gapsInExecution(execution({ evidenceAvailability: "unavailable" }))
    assert.deepEqual(
      gaps.map((gap) => gap.id),
      ["visibility-gap:environment"],
    )
  })

  it("records no availability gap for a CANCELLED run", () => {
    // Cancellation reports both planes `unavailable` because nobody finished
    // asking. Reading that as a missing-telemetry gap would put "the estate is
    // blind" into the program's backlog on the strength of Ctrl-C.
    const gaps = gapsInExecution(
      execution({
        termination: "cancelled",
        finalStatus: "open",
        knowledgeAvailability: "unavailable",
        evidenceAvailability: "unavailable",
      }),
    )
    assert.deepEqual(gaps.map((gap) => gap.id), [])
  })

  it("derives a knowledge-gap from a knowledge plane that did not answer", () => {
    const gaps = gapsInExecution(execution({ knowledgeAvailability: "unavailable" }))
    assert.deepEqual(
      gaps.map((gap) => gap.id),
      ["knowledge-gap:environment"],
    )
  })

  it("derives a bounding-gap from each truncation warning", () => {
    const gaps = gapsInExecution(
      execution({
        reductionWarnings: [
          { code: "rows-truncated", message: "kept 1000 of 48000 rows" },
          { code: "high-cardinality", message: "42000 distinct process_name values" },
        ],
      }),
    )
    assert.deepEqual(
      gaps.map((gap) => gap.id).sort(),
      ["bounding-gap:high-cardinality", "bounding-gap:rows-truncated"],
    )
  })
})

// ── the exclusions — the one-line simplifications that would be wrong ───────

describe("gapsInExecution — what is NOT a gap", () => {
  it("does NOT count live-only, which the reconciliation types call not an error", () => {
    const gaps = gapsInExecution(
      execution({
        reconciliationRecords: [
          reconciliationRecord({ state: "live-only", subject: "acme:newsource" }),
        ],
      }),
    )
    assert.deepEqual(gaps, [])
  })

  it("does not count aligned or unresolved", () => {
    const gaps = gapsInExecution(
      execution({
        reconciliationRecords: [
          reconciliationRecord({ id: "rec-1", state: "aligned", subject: "a" }),
          reconciliationRecord({ id: "rec-2", state: "unresolved", subject: "b" }),
        ],
      }),
    )
    assert.deepEqual(gaps, [])
  })

  it("does NOT count an overlap of `unknown` as a gap — it is the absence of a lookup", () => {
    const gaps = gapsInExecution(
      execution({
        detection: { behaviorCovered: ["process creation"] } as unknown as HuntExecution["detection"],
        overlap: {
          relationship: "unknown",
          considered: [],
          recommendation: "establish detection coverage before writing a rule",
        },
      }),
    )
    assert.deepEqual(gaps, [])
  })

  it("does NOT count a covered or duplicate-risk overlap", () => {
    for (const relationship of ["covered", "partially-covered", "duplicate-risk"] as const) {
      const gaps = gapsInExecution(
        execution({
          detection: { behaviorCovered: ["process creation"] } as unknown as HuntExecution["detection"],
          overlap: { relationship, considered: ["detection-1"], recommendation: "—" },
        }),
      )
      assert.deepEqual(gaps, [], `expected no gap for ${relationship}`)
    }
  })

  it("does NOT count no-rows — a search that found nothing is a result, not a gap", () => {
    const gaps = gapsInExecution(
      execution({ reductionWarnings: [{ code: "no-rows", message: "no events matched" }] }),
    )
    assert.deepEqual(gaps, [])
  })

  it("does not count a degraded-but-answering plane", () => {
    const gaps = gapsInExecution(
      execution({ knowledgeAvailability: "partial", evidenceAvailability: "partial" }),
    )
    assert.deepEqual(gaps, [])
  })
})

// ── the record-source gaps ──────────────────────────────────────────────────

describe("gapsInExecution — a source that was never there", () => {
  it("reports a missing source as a bounding-gap rather than as silence", () => {
    const gaps = gapsInExecution(
      execution({ sources: { ...ALL_SOURCES, mapping: false } }),
    )
    assert.deepEqual(
      gaps.map((gap) => gap.id),
      ["bounding-gap:record-source:mapping"],
    )
    assert.match(gaps[0]?.detail ?? "", /UNKNOWN rather than absent/)
  })

  it("reports all four when none is present", () => {
    const gaps = gapsInExecution(
      execution({
        sources: { mapping: false, reconciliation: false, overlap: false, reduction: false },
      }),
    )
    assert.deepEqual(
      gaps.map((gap) => gap.id).sort(),
      [
        "bounding-gap:record-source:mapping",
        "bounding-gap:record-source:overlap",
        "bounding-gap:record-source:reconciliation",
        "bounding-gap:record-source:reduction",
      ],
    )
  })
})

// ── one hunt cannot count itself twice ──────────────────────────────────────

describe("gapsInExecution — one sighting per hunt", () => {
  it("collapses the two visibility conditions into ONE occurrence", () => {
    const gaps = gapsInExecution(
      execution({
        finalStatus: "insufficient-environment",
        evidenceAvailability: "unavailable",
      }),
    )
    assert.deepEqual(
      gaps.map((gap) => gap.id),
      ["visibility-gap:environment"],
    )
    assert.match(gaps[0]?.detail ?? "", /insufficient-environment/)
    assert.match(gaps[0]?.detail ?? "", /BLIND/)
  })

  it("collapses two records for one subject, keeping both attestation paths", () => {
    const gaps = gapsInExecution(
      execution({
        reconciliationRecords: [
          reconciliationRecord({ id: "rec-1", state: "coverage-drift" }),
          reconciliationRecord({ id: "rec-2", state: "coverage-drift" }),
        ],
      }),
    )

    // Two records, one identity. Counting them as two sightings would inflate
    // the one number this module exists to get right.
    assert.deepEqual(
      gaps.map((gap) => gap.id),
      ["coverage-gap:acme:process.parent_process_name"],
    )
    // The merge loses no walk-back path.
    assert.deepEqual(gaps[0]?.attestationIds, ["rec-1", "rec-2"])
  })

  it("does NOT collapse an unmapped concept and a coverage-drift on the same subject", () => {
    const gaps = gapsInExecution(
      execution({
        mapping: {
          hypothesisId: "hypothesis-1",
          mappings: [],
          unmappedConcepts: [
            {
              concept: "acme:process.parent_process_name",
              reason: "no usable telemetry",
              knowledgeClaimsCoverage: false,
            },
          ],
          disagreements: [],
          sufficientForQueryPlanning: false,
        },
        reconciliationRecords: [
          reconciliationRecord({
            subject: "acme:process.parent_process_name",
            state: "coverage-drift",
          }),
        ],
      }),
    )

    // Different KINDS are different findings about one subject: "we cannot see
    // it at all" and "we see it thinly" call for different work, so collapsing
    // them by subject alone would lose which one the estate actually has.
    assert.deepEqual(
      gaps.map((gap) => gap.id).sort(),
      [
        "coverage-gap:acme:process.parent_process_name",
        "telemetry-gap:acme:process.parent_process_name",
      ],
    )
  })

  it("collapses repeated warnings of the same code within one hunt", () => {
    const gaps = gapsInExecution(
      execution({
        reductionWarnings: [
          { code: "rows-truncated", message: "kept 1000 of 48000 rows" },
          { code: "rows-truncated", message: "kept 1000 of 9000 rows" },
        ],
      }),
    )
    assert.deepEqual(
      gaps.map((gap) => gap.id),
      ["bounding-gap:rows-truncated"],
    )
  })
})

// ── recurrence — the field no single hunt can compute ───────────────────────

describe("accumulateGaps", () => {
  it("counts a gap seen in two hunts as ONE record with two occurrences", () => {
    const first = execution({
      huntId: "hunt-1",
      snapshotId: "snap-1",
      finishedAt: "2026-01-01T00:01:00.000Z",
      reconciliationRecords: [reconciliationRecord({ id: "rec-1", snapshotId: "snap-1" })],
    })
    const second = execution({
      huntId: "hunt-2",
      snapshotId: "snap-2",
      finishedAt: "2026-02-01T00:01:00.000Z",
      reconciliationRecords: [
        reconciliationRecord({ id: "rec-2", snapshotId: "snap-2", timestamp: "2026-02-01T00:00:30.000Z" }),
      ],
    })

    const register = accumulateGaps([first, second])
    assert.equal(register.length, 1)

    const record = register[0]
    assert.equal(record?.id, "coverage-gap:acme:process.parent_process_name")
    assert.equal(record?.occurrences.length, 2)
    assert.deepEqual(
      record?.occurrences.map((occurrence) => occurrence.huntId),
      ["hunt-1", "hunt-2"],
    )
    assert.equal(record?.firstSeenAt, "2026-01-01T00:01:00.000Z")
    assert.equal(record?.lastSeenAt, "2026-02-01T00:01:00.000Z")
  })

  it("orders occurrences oldest first even when the store hands them back out of order", () => {
    const later = execution({
      huntId: "hunt-late",
      finishedAt: "2026-03-01T00:00:00.000Z",
      reconciliationRecords: [
        reconciliationRecord({ id: "rec-2", resolutionReason: "the LATER hunt's sentence" }),
      ],
    })
    const earlier = execution({
      huntId: "hunt-early",
      finishedAt: "2026-01-01T00:00:00.000Z",
      reconciliationRecords: [
        reconciliationRecord({ id: "rec-1", resolutionReason: "the EARLIER hunt's sentence" }),
      ],
    })

    const record = accumulateGaps([later, earlier])[0]
    assert.deepEqual(
      record?.occurrences.map((occurrence) => occurrence.huntId),
      ["hunt-early", "hunt-late"],
    )
    assert.equal(record?.firstSeenAt, "2026-01-01T00:00:00.000Z")
    assert.equal(record?.lastSeenAt, "2026-03-01T00:00:00.000Z")
    // The detail is the EARLIEST hunt's sentence, not whichever the store
    // happened to hand back first — a register reloaded from a file must say
    // the same thing as one accumulated in memory.
    assert.match(record?.detail ?? "", /the EARLIER hunt's sentence/)
  })

  it("keeps two gaps about one subject apart when their kinds differ", () => {
    const gaps = gapsInExecution(
      execution({
        mapping: {
          hypothesisId: "hypothesis-1",
          mappings: [],
          unmappedConcepts: [
            { concept: "signature_status", reason: "absent", knowledgeClaimsCoverage: false },
          ],
          disagreements: [],
          sufficientForQueryPlanning: false,
        },
        reconciliationRecords: [
          reconciliationRecord({ subject: "signature_status", state: "coverage-drift" }),
        ],
      }),
    )
    assert.deepEqual(
      gaps.map((gap) => gap.id).sort(),
      ["coverage-gap:signature_status", "telemetry-gap:signature_status"],
    )
  })

  it("carries a backlog item through to the occurrence when the hunt came from one", () => {
    const register = accumulateGaps([
      execution({
        backlogItemId: "backlog-1",
        reconciliationRecords: [reconciliationRecord()],
      }),
    ])
    assert.equal(register[0]?.occurrences[0]?.backlogItemId, "backlog-1")
  })

  it("applies a human's disposition, and defaults to open", () => {
    const executions = [
      execution({ reconciliationRecords: [reconciliationRecord()] }),
    ]
    const id = "coverage-gap:acme:process.parent_process_name"

    assert.equal(accumulateGaps(executions)[0]?.status, "open")
    assert.equal(accumulateGaps(executions, { [id]: "closed" })[0]?.status, "closed")
  })

  it("cannot be made to invent a gap from a disposition", () => {
    const register = accumulateGaps([], { "coverage-gap:invented": "open" })
    assert.deepEqual(register, [])
  })

  it("is pure — accumulating does not disturb the executions it was handed", () => {
    const input = [execution({ reconciliationRecords: [reconciliationRecord()] })]
    const before = JSON.stringify(input)
    accumulateGaps(input, { "coverage-gap:acme:process.parent_process_name": "closed" })
    assert.equal(JSON.stringify(input), before)
  })

  it("returns a deterministic order, so two runs agree", () => {
    const executions = [
      execution({
        mapping: {
          hypothesisId: "hypothesis-1",
          mappings: [],
          unmappedConcepts: [
            { concept: "zeta", reason: "r", knowledgeClaimsCoverage: false },
            { concept: "alpha", reason: "r", knowledgeClaimsCoverage: false },
          ],
          disagreements: [],
          sufficientForQueryPlanning: false,
        },
      }),
    ]
    assert.deepEqual(ids(executions), ids(executions))
    assert.deepEqual(ids(executions), ["telemetry-gap:alpha", "telemetry-gap:zeta"])
  })

  it("is empty when nothing has been hunted", () => {
    assert.deepEqual(accumulateGaps([]), [])
  })
})
