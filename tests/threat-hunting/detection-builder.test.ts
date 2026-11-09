/**
 * `DetectionBuilder` — the rule it emits for surfaces other than process.
 *
 * WHY THIS FILE EXISTS
 *
 * The builder's projection used to exist only when the mapping carried a
 * command-line field. A credential-access or file-creation mapping therefore
 * produced a rule with no `| fields`, and `BacktestQueryAdapter` refused it as
 * `no-projection` before it could be evaluated. The same code also fell back to
 * `process_command_line` for its exclusions even when the mapping was an auth or
 * file surface, naming a field the estate never certified.
 *
 * These tests pin the two properties that make a non-process rule usable:
 *
 *   1. it PROJECTS the fields the mapping actually has, so its rows describe
 *      something;
 *   2. it EXCLUDES on a field the mapping actually has, or states no exclusion
 *      at all — it never invents one.
 */

import { test, describe } from "node:test"
import assert from "node:assert/strict"

import { DetectionBuilder } from "../../src/threat-hunting/detection/detection-builder.ts"
import { parseDetection } from "../../src/threat-hunting/detection/detection-ir.ts"
import type { TelemetryMapping } from "../../src/threat-hunting/types/telemetry.ts"
import type { HuntingHypothesis } from "../../src/threat-hunting/types/hypothesis.ts"
import type { QueryIntent, SPLCandidate } from "../../src/threat-hunting/types/query.ts"
import type { EvidenceLedgerEntry } from "../../src/threat-hunting/types/evidence.ts"
import { derived } from "../../src/threat-hunting/types/provenance.ts"
import { searchWindow } from "../../src/threat-hunting/planning/search-window.ts"

// ── fixtures ───────────────────────────────────────────────────────────────

const WINDOW = searchWindow("2026-08-25T00:00:00.000Z", "2026-09-01T00:00:00.000Z")

function hypothesis(): HuntingHypothesis {
  const behavior = {
    id: "behavior-h",
    inputId: "input-h",
    summary: "credential material is accessed by a host process",
    actions: [],
    entities: [{ type: "process", value: "powershell.exe", role: "actor" as const }],
    process: { createsProcess: true, commandLineRelevant: true, parentChildRelevant: false, notes: [] },
    network: { makesNetworkConnection: false, contactsExternalEndpoint: false, downloadsPayload: false, notes: [] },
    authentication: { involvesLogon: false, touchesCredentials: true, modifiesAccounts: false, notes: [] },
    file: { createsFile: false, modifiesFile: false, writesThenExecutes: false, notes: [] },
    requiredTelemetryConcepts: ["credential access"],
    uncertainty: [],
    provenance: derived("input-h", 0.5),
  }
  return {
    id: "hypothesis-h",
    behaviorId: behavior.id,
    statement: "credential access is happening",
    behavior,
    requiredTelemetry: ["credential access"],
    expectedObservables: ["credential material access"],
    alternativeExplanations: [
      "Administrative scripts under C:\\ProgramData\\Acme\\Scheduled\\ run on a schedule.",
    ],
    status: "open",
    provenance: derived("input-h", 0.5),
  }
}

function mapping(fieldMapping: TelemetryMapping["fieldMapping"]): TelemetryMapping {
  return {
    id: "mapping-1",
    hypothesisId: "hypothesis-h",
    observable: "credential material access",
    concept: "credential access",
    index: "endpoint",
    sourcetype: "acme:process",
    fieldMapping,
    confidence: 0.9,
    provenance: derived("test", 0.9),
    verification: "verified",
    reason: "test fixture",
  }
}

function intent(): QueryIntent {
  return {
    id: "intent-1",
    hypothesisId: "hypothesis-h",
    purpose: "test",
    concept: "credential access",
    stage: "AGGREGATION",
    indexes: ["endpoint"],
    sourcetypes: ["acme:process"],
    timeRangeSeconds: 7 * 24 * 60 * 60,
    groupBy: ["host_name"],
    requiredFields: ["host_name"],
    provenance: derived("test", 0.5),
  }
}

function candidate(): SPLCandidate {
  return {
    id: "candidate-1",
    intentId: "intent-1",
    spl: "search index=endpoint sourcetype=acme:process | stats count by host_name",
    window: WINDOW,
    appliedGuidelines: [],
    usesDataModel: false,
    rationale: ["test fixture"],
  }
}

function evidence(): readonly EvidenceLedgerEntry[] {
  return [
    {
      id: "ledger-1",
      hypothesisId: "hypothesis-h",
      queryId: "query-1",
      stance: "supporting",
      finding: "the credential access was observed",
      confidence: 0.6,
      provenance: derived("test", 0.6),
      supportingValues: [],
      sampleReferences: [],
      timestamp: "2026-09-01T00:00:00.000Z",
    },
  ]
}

function build(fieldMapping: TelemetryMapping["fieldMapping"]): string {
  const built = new DetectionBuilder().build({
    hypothesis: hypothesis(),
    mapping: mapping(fieldMapping),
    huntIntent: intent(),
    huntCandidate: candidate(),
    evidence: evidence(),
    existingDetection: {
      relationship: "gap",
      considered: [],
      recommendation: "No existing detection covers this behaviour.",
    },
    snapshotId: "snap-test",
  })
  assert.ok(built !== undefined, "the fixture is expected to produce a candidate")
  return built.spl
}

// ── projection ─────────────────────────────────────────────────────────────

describe("DetectionBuilder — the rule projects the fields its mapping has", () => {
  test("a process mapping keeps the host/user/process/command-line projection", () => {
    const spl = build({
      host: "host_name",
      user: "user_name",
      "process name": "process_name",
      "command line": "process_command_line",
    })
    assert.ok(
      spl.endsWith(" | fields host_name user_name process_name process_command_line"),
      `expected the four mapped fields, got: ${spl}`,
    )
    // The exclusion lives on the field the mapping actually has.
    assert.match(spl, /NOT \(process_command_line="C:\\\\ProgramData\\\\Acme\\\\Scheduled\\\\\*"\)/)
  })

  test("a credential-access mapping with no command line still projects", () => {
    const spl = build({
      host: "host_name",
      user: "user_name",
      "process name": "process_name",
    })

    // The row has to carry something. Before this fix the rule ended at
    // `process_name="powershell.exe"` with no projection, and the backtest
    // adapter refused it as `no-projection`.
    assert.ok(
      spl.endsWith(" | fields host_name user_name process_name"),
      `expected the mapped fields, got: ${spl}`,
    )

    const ir = parseDetection({
      id: "detection-synthetic",
      hypothesisId: "hypothesis-h",
      name: "synthetic",
      description: "synthetic",
      behaviorCovered: [],
      spl,
      huntVersusDetection: {
        huntSpl: candidate().spl,
        whyNotIdentical: "per-event",
        additionsForProduction: ["per-event evaluation"],
      },
      requiredTelemetry: ["credential access"],
      knownFalsePositives: [],
      assumptions: [],
      validationPlan: {
        steps: ["run it"],
        successCriteria: ["every firing is attributable"],
        proposedLookbackSeconds: 604800,
      },
      evidenceReferences: ["ledger-1"],
      existingDetection: {
        relationship: "gap",
        considered: [],
        recommendation: "no existing detection",
      },
      snapshotId: "snap-test",
      status: "candidate",
      provenance: derived("test", 0.7),
      timestamp: "2026-09-01T00:00:00.000Z",
    })
    assert.deepEqual(ir.fieldsProjected, ["host_name", "user_name", "process_name"])
  })

  test("a surface with no command line never invents one for its exclusions", () => {
    // Authentication has no path-bearing field. The alternatives still name a
    // path, but a `process_command_line` clause here would name a field the
    // estate does not certify — `field-not-in-mapping`, not a stronger rule.
    const spl = build({ host: "host_name", user: "user_name", action: "action" })

    assert.ok(!spl.includes("NOT ("), `no exclusion field exists on this mapping, got: ${spl}`)
    assert.ok(!spl.includes("process_command_line"), `the rule invented a field, got: ${spl}`)
    assert.ok(
      spl.endsWith(" | fields host_name user_name action"),
      `expected the mapped fields, got: ${spl}`,
    )
  })
})
