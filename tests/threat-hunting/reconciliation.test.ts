/**
 * `ReconciliationEngine` — brief §4–§12, §16, §17, §23.
 *
 * UNIT tests: they drive the engine directly with constructed planes rather
 * than through the orchestrator. That is deliberate and it is the opposite of
 * what `environment-snapshot.test.ts` does. The orchestrator's job is to wire
 * the engine up; the engine's job is to decide. A test that only went through
 * the orchestrator would be asserting on the synthetic corpus's shape, and
 * would go green or red when the corpus changed rather than when the policy
 * did.
 *
 * The states are a LADDER, not a bag (§5), and the two rungs most likely to be
 * conflated by a careless implementation are the ones most heavily tested here:
 *
 *   coverage-drift  the field IS observed, just thinly   — §9
 *   knowledge-only  the field was NOT observed at all     — §6
 *
 * A rule written as "if it is not aligned it is knowledge-only" merges them,
 * and the merged version is wrong in both directions at once: it tells a
 * planner to avoid a field that works, and it fails to record that a documented
 * field is missing. §9 says so explicitly — "Do not treat 12% as 'field
 * absent'" — and the consequence of getting it backwards is a hunt that either
 * silently drops 88% of the population or refuses a usable field.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { ReconciliationEngine } from "../../src/threat-hunting/reconciliation/engine.ts"
import { InMemoryReconciliationLedger } from "../../src/threat-hunting/reconciliation/ledger.ts"
import { MIN_GROUPBY_COVERAGE } from "../../src/threat-hunting/planning/telemetry-mapper.ts"
import { knowledge } from "../../src/threat-hunting/types/provenance.ts"
import type {
  DataModelKnowledge,
  EnterpriseKnowledge,
  ExistingDetection,
  FieldKnowledge,
  FieldProfile,
  IndexKnowledge,
  LiveIndex,
  SplunkEnvironmentProfile,
  SourcetypeKnowledge,
} from "../../src/threat-hunting/types/telemetry.ts"

const AT = "2026-09-01T00:00:00.000Z"

// ── plane constructors ──────────────────────────────────────────────────────
//
// Every builder takes the ONE thing the case is about and gives everything else
// a boring default, so a test reads as the difference between two environments
// rather than as fifteen lines of fixture.

function knowledgePlane(overrides: Partial<EnterpriseKnowledge> = {}): EnterpriseKnowledge {
  return {
    indexes: [],
    sourcetypes: [],
    fields: [],
    guidelines: [],
    existingDetections: [],
    dataModels: [],
    sourceId: "SPLUNK-DOCS",
    retrievedAt: AT,
    availability: "available",
    ...overrides,
  }
}

function livePlane(overrides: Partial<SplunkEnvironmentProfile> = {}): SplunkEnvironmentProfile {
  return {
    indexes: [],
    sourcetypes: [],
    fields: [],
    guidelines: [],
    disagreements: [],
    dataModels: [],
    lastVerifiedAt: AT,
    ...overrides,
  }
}

function documentedField(name: string, of: string, renamedTo?: string): FieldKnowledge {
  return {
    name,
    of,
    type: "string",
    ...(renamedTo !== undefined ? { renamedTo } : {}),
    provenance: knowledge(`SPLUNK-DOCS#field.${of}.${name}`, 0.9, AT),
  }
}

function liveField(name: string, sourcetype: string, coverage: number): FieldProfile {
  return {
    name,
    sourcetype,
    type: "string",
    coverage,
    sampleValues: [],
    verifiedAt: AT,
  }
}

function documentedIndex(name: string): IndexKnowledge {
  return {
    name,
    description: `${name} index`,
    provenance: knowledge(`SPLUNK-DOCS#index.${name}`, 0.9, AT),
  }
}

function liveIndex(name: string, overSeconds: number): LiveIndex {
  return { name, eventCount: 1000, overSeconds }
}

function documentedSourcetype(name: string, index: string): SourcetypeKnowledge {
  return {
    name,
    index,
    description: `${name}`,
    provenance: knowledge(`SPLUNK-DOCS#sourcetype.${name}`, 0.9, AT),
  }
}

function documentedModel(name: string, fields: readonly string[]): DataModelKnowledge {
  return {
    name,
    model: name,
    fields: [...fields],
    accelerated: true,
    provenance: knowledge(`SPLUNK-DOCS#datamodel.${name}`, 0.9, AT),
  }
}

/** The engine never writes to a ledger; these tests pass what the caller would. */
function reconcile(
  knowledgePlaneIn: EnterpriseKnowledge,
  livePlaneIn: SplunkEnvironmentProfile,
  evidenceAvailability: "available" | "partial" | "unavailable" = "available",
) {
  return new ReconciliationEngine().reconcile({
    knowledge: knowledgePlaneIn,
    profile: livePlaneIn,
    snapshotId: "snap-unit",
    knowledgeAvailability: knowledgePlaneIn.availability ?? "available",
    evidenceAvailability,
  })
}

/** Find the field whose SELECTED name is `name` — the one a planner would use. */
function selectedField(outcome: ReturnType<typeof reconcile>, name: string) {
  return outcome.environment.fields.find((field) => field.name === name)
}

/**
 * The resolved view for a knowledge name that was SUPERSEDED — the schema-drift
 * record, found by the documented name it retained.
 *
 * A rename produces TWO reconciled fields named `process_command_line`: the
 * live-first pass files the observation, and the documented-field pass files the
 * drift against it. `selectedField()` returns whichever came first, which is the
 * live one, so a §8 assertion written against it would silently be asserting on
 * the wrong record.
 */
function driftedField(outcome: ReturnType<typeof reconcile>, knowledgeName: string) {
  return outcome.environment.fields.find((field) => field.knowledgeName === knowledgeName)
}

/**
 * §11: retention claims arrive through `ReconcileInput`, not through
 * `IndexKnowledge` — the domain type has no retention field because the
 * knowledge plane never carried one, and inventing it here would be the
 * vocabulary-invention §16 forbids. The caller passes what it knows.
 */
function reconcileRetention(
  knowledgeRetentionSeconds: Readonly<Record<string, number>>,
  livePlaneIn: SplunkEnvironmentProfile = livePlane({
    indexes: [liveIndex("endpoint", 30 * 24 * 60 * 60)],
  }),
) {
  return new ReconciliationEngine().reconcile({
    knowledge: knowledgePlane({ indexes: [documentedIndex("endpoint")] }),
    profile: livePlaneIn,
    snapshotId: "snap-unit",
    knowledgeAvailability: "available",
    evidenceAvailability: "available",
    knowledgeRetentionSeconds,
  })
}

// ── §2, §3: both planes retained ────────────────────────────────────────────

describe("§2/§3 — reconciliation preserves both planes rather than merging them", () => {
  it("holds the ORIGINAL knowledge and profile objects, not copies", () => {
    const knowledgePlaneIn = knowledgePlane({
      fields: [documentedField("CommandLine", "acme:process", "process_command_line")],
    })
    const livePlaneIn = livePlane({ fields: [liveField("process_command_line", "acme:process", 0.96)] })

    const outcome = reconcile(knowledgePlaneIn, livePlaneIn)

    assert.equal(outcome.environment.knowledge, knowledgePlaneIn)
    assert.equal(outcome.environment.profile, livePlaneIn)
  })

  it("retains the documented fact under a schema drift, unmodified", () => {
    // §8: "Retain links to: old KnowledgeFact, migration KnowledgeFact, live
    // EvidenceFact." The knowledge field object is the same one that went in —
    // nothing rewrote it to match live.
    const superseded = documentedField("CommandLine", "acme:process", "process_command_line")
    const outcome = reconcile(
      knowledgePlane({ fields: [superseded] }),
      livePlane({ fields: [liveField("process_command_line", "acme:process", 0.96)] }),
    )

    assert.equal(outcome.environment.knowledge.fields[0], superseded)
    assert.equal(superseded.name, "CommandLine")
    assert.equal(superseded.renamedTo, "process_command_line")
  })

  it("records BOTH the superseded and the superseding knowledge fact on one record", () => {
    // §8's headline requirement. A record that named only the old fact would
    // lose the migration fact; one that named only the new would lose the
    // contradiction. Both ids must be on the SAME record, because the record is
    // the only thing that relates them.
    const outcome = new ReconciliationEngine().reconcile({
      knowledge: knowledgePlane({
        fields: [
          documentedField("CommandLine", "acme:process", "process_command_line"),
          documentedField("process_command_line", "acme:process"),
        ],
      }),
      profile: livePlane({ fields: [liveField("process_command_line", "acme:process", 0.96)] }),
      snapshotId: "snap-unit",
      knowledgeAvailability: "available",
      evidenceAvailability: "available",
      knowledgeFactIds: {
        "field:acme:process.CommandLine": ["kf-old"],
        "field:acme:process.process_command_line": ["kf-migration"],
      },
      evidenceFactIds: { "field:acme:process.process_command_line": ["ev-1"] },
    })

    const drift = outcome.environment.records.find((record) => record.state === "schema-drift")
    assert.ok(drift !== undefined, "no schema-drift record was filed")
    assert.deepEqual([...drift.knowledgeFactIds].sort(), ["kf-migration", "kf-old"])
    assert.deepEqual([...drift.evidenceFactIds], ["ev-1"])
  })
})

// ── §5: confidence is never arithmetic ──────────────────────────────────────

describe("§5 — resolution never compares numeric confidence", () => {
  it("a confident stale document loses to a verified live observation", () => {
    // The knowledge claim is 0.99; live is 1.0 by construction. If the engine
    // resolved by arithmetic this would be a coin-flip dressed as a decision.
    // It resolves by VERIFICATION CLASS, so the outcome is not close.
    const outcome = reconcile(
      knowledgePlane({
        fields: [
          {
            ...documentedField("status", "acme:process"),
            provenance: knowledge("SPLUNK-DOCS#field.acme:process.status", 0.99, AT),
          },
        ],
      }),
      livePlane({ fields: [liveField("status", "acme:process", 0.04)] }),
    )

    const field = selectedField(outcome, "status")
    assert.equal(field?.state, "coverage-drift")
    assert.equal(field?.coverage, 0.04)
  })
})

// ── §6: knowledge-only is not executable ────────────────────────────────────

describe("§6 — a documented fact live cannot verify is not executable", () => {
  it("files `knowledge-only` and denies execution", () => {
    const outcome = reconcile(
      knowledgePlane({ fields: [documentedField("signature_status", "acme:process")] }),
      livePlane({ fields: [liveField("process_name", "acme:process", 0.99)] }),
    )

    const field = outcome.environment.fields.find((candidate) => candidate.name === "signature_status")
    assert.equal(field?.state, "knowledge-only")
    assert.equal(field?.executionAllowed, false)
    assert.equal(field?.coverage, undefined)
  })

  it("denies execution for a documented index live observation did not find", () => {
    const outcome = reconcile(
      knowledgePlane({ indexes: [documentedIndex("endpoint")] }),
      livePlane({ indexes: [liveIndex("network", 2592000)] }),
    )

    const endpoint = outcome.environment.indexes.find((index) => index.name === "endpoint")
    assert.equal(endpoint?.state, "knowledge-only")
    assert.equal(endpoint?.executionAllowed, false)
  })

  it("the reason says the field was NOT observed, not that it was thinly populated", () => {
    // The distinction this file exists for, asserted on the text a reviewer
    // reads. §9's example — "Do not treat 12% as 'field absent'" — has a mirror
    // image: do not treat 0% as "present but sparse".
    const outcome = reconcile(
      knowledgePlane({ fields: [documentedField("gone", "acme:process")] }),
      livePlane({ fields: [liveField("present", "acme:process", 0.9)] }),
    )

    const field = outcome.environment.fields.find((candidate) => candidate.name === "gone")
    const record = outcome.environment.records.find((entry) => entry.id === field?.recordId)
    assert.ok(record !== undefined)
    assert.ok(
      !/coverage|populated/i.test(record.resolutionReason),
      `a never-observed field was described as coverage: ${record.resolutionReason}`,
    )
  })
})

// ── §7: live-only is not an error ───────────────────────────────────────────

describe("§7 — live-only telemetry is usable, not a defect", () => {
  it("files `live-only` and ALLOWS execution", () => {
    const outcome = reconcile(
      knowledgePlane(),
      livePlane({ fields: [liveField("new_field", "acme:process", 0.88)] }),
    )

    const field = selectedField(outcome, "new_field")
    assert.equal(field?.state, "live-only")
    assert.equal(field?.executionAllowed, true)
  })

  it("explains that undocumented is not the same as wrong", () => {
    const outcome = reconcile(
      knowledgePlane(),
      livePlane({ fields: [liveField("new_field", "acme:process", 0.88)] }),
    )
    const field = selectedField(outcome, "new_field")
    const record = outcome.environment.records.find((entry) => entry.id === field?.recordId)
    assert.ok(
      record !== undefined && /no documentation/i.test(record.resolutionReason),
      `expected an "undocumented but usable" reason, got: ${record?.resolutionReason}`,
    )
  })
})

// ── §8: schema drift ────────────────────────────────────────────────────────

describe("§8 — schema drift is resolved by the DECLARED rename", () => {
  it("selects the superseding name and allows execution", () => {
    const outcome = reconcile(
      knowledgePlane({ fields: [documentedField("CommandLine", "acme:process", "process_command_line")] }),
      livePlane({ fields: [liveField("process_command_line", "acme:process", 0.96)] }),
    )

    const field = driftedField(outcome, "CommandLine")
    assert.equal(field?.state, "schema-drift")
    assert.equal(field?.name, "process_command_line")
    assert.equal(field?.executionAllowed, true)
  })

  it("names the superseded value as what knowledge claimed", () => {
    const outcome = reconcile(
      knowledgePlane({ fields: [documentedField("CommandLine", "acme:process", "process_command_line")] }),
      livePlane({ fields: [liveField("process_command_line", "acme:process", 0.96)] }),
    )
    const record = outcome.environment.records.find((entry) => entry.state === "schema-drift")
    assert.equal(record?.knowledgeValue, "CommandLine")
    assert.equal(record?.selectedValue, "process_command_line")
  })

  it("does NOT report drift when the declared successor was not observed either", () => {
    // The relation is real but its destination is unverified. Reporting
    // schema-drift here would assert a live fact that does not exist; the honest
    // verdict is knowledge-only, and the reason must mention the rename so the
    // reader knows the difference between "renamed to something missing" and
    // "documented and never seen".
    const outcome = reconcile(
      knowledgePlane({ fields: [documentedField("OldName", "acme:process", "NewName")] }),
      livePlane({ fields: [liveField("unrelated", "acme:process", 0.9)] }),
    )

    const field = outcome.environment.fields.find((candidate) => candidate.name === "OldName")
    assert.equal(field?.state, "knowledge-only")
    assert.equal(field?.executionAllowed, false)

    const record = outcome.environment.records.find((entry) => entry.id === field?.recordId)
    assert.ok(
      record !== undefined && /NewName/.test(record.resolutionReason),
      `the reason did not name the unobserved successor: ${record?.resolutionReason}`,
    )
  })

  it("does NOT infer a rename from live absence alone", () => {
    // §16: "Encode environment-truth policy in code", and the corollary — do not
    // infer a relation from the shape of the data. Two fields, one documented
    // and absent, one live and undocumented, with NOTHING linking them. A engine
    // that correlated them would be guessing, and the guess would be
    // indistinguishable from a declared migration to any downstream reader.
    const outcome = reconcile(
      knowledgePlane({ fields: [documentedField("CommandLine", "acme:process")] }),
      livePlane({ fields: [liveField("process_command_line", "acme:process", 0.96)] }),
    )

    assert.equal(
      outcome.environment.records.some((record) => record.state === "schema-drift"),
      false,
      "a rename was inferred from live absence with no declared relation",
    )
    assert.equal(outcome.drift.schemaDrift.length, 0)
  })
})

// ── §9: coverage drift ──────────────────────────────────────────────────────

describe("§9 — coverage drift distinguishes absent from thinly populated", () => {
  it("files `coverage-drift` for a field below the group-by threshold", () => {
    const outcome = reconcile(
      knowledgePlane({ fields: [documentedField("parent_process_name", "acme:process")] }),
      livePlane({ fields: [liveField("parent_process_name", "acme:process", 0.12)] }),
    )

    const field = selectedField(outcome, "parent_process_name")
    assert.equal(field?.state, "coverage-drift")
    assert.equal(field?.coverage, 0.12)
  })

  it("keeps the field EXECUTABLE — it exists and a filter on it works", () => {
    // §9's point. The field is real. Excluding it from GROUP BY is the planner's
    // existing coverage rule; declaring it non-executable would be a second,
    // disagreeing authority on the same question (§17).
    const outcome = reconcile(
      knowledgePlane({ fields: [documentedField("parent_process_name", "acme:process")] }),
      livePlane({ fields: [liveField("parent_process_name", "acme:process", 0.12)] }),
    )

    const field = selectedField(outcome, "parent_process_name")
    assert.equal(field?.executionAllowed, true)
  })

  it("the threshold is the mapper's own constant, not a second one", () => {
    // Just below the real threshold drifts; just at it does not. Pinning the
    // boundary to MIN_GROUPBY_COVERAGE rather than to the literal 0.5 means the
    // day the mapper's rule changes, this test follows it instead of silently
    // asserting the old number.
    const below = reconcile(
      knowledgePlane({ fields: [documentedField("f", "acme:process")] }),
      livePlane({ fields: [liveField("f", "acme:process", MIN_GROUPBY_COVERAGE - 0.01)] }),
    )
    const at = reconcile(
      knowledgePlane({ fields: [documentedField("f", "acme:process")] }),
      livePlane({ fields: [liveField("f", "acme:process", MIN_GROUPBY_COVERAGE)] }),
    )

    assert.equal(selectedField(below, "f")?.state, "coverage-drift")
    assert.equal(selectedField(at, "f")?.state, "aligned")
  })

  it("a zero-coverage field is ABSENT, not thinly populated", () => {
    // The profile lists every field the sourcetype declares, including ones
    // observation found on no event. Calling that "present, usable for
    // filtering" is false, and it also shadows the rename path — a field
    // documented as renamed away arrives exactly like this.
    const outcome = reconcile(
      knowledgePlane({ fields: [documentedField("gone", "acme:process")] }),
      livePlane({ fields: [liveField("gone", "acme:process", 0)] }),
    )

    const field = outcome.environment.fields.find((candidate) => candidate.name === "gone")
    assert.equal(field?.state, "knowledge-only")
    assert.equal(field?.executionAllowed, false)
    assert.equal(outcome.drift.coverageDrift.length, 0)
  })
})

// ── §11: retention drift ────────────────────────────────────────────────────

describe("§11 — the discovery window is not a retention bound", () => {
  it("bounds planning by the documented claim, not by the window discovery counted over", () => {
    // `liveRetentionSeconds` is `IndexProfile.overSeconds`: the interval the
    // event count was taken over. Discovery asks about a short window, so
    // treating that number as retention capped every hunt at the discovery
    // horizon even when the enterprise documented months of history.
    const outcome = reconcileRetention({ endpoint: 90 * 24 * 60 * 60 })

    assert.equal(outcome.environment.planningBoundSeconds, 90 * 24 * 60 * 60)
  })

  it("records BOTH retentions rather than only the winner", () => {
    // §11: "Record: knowledge retention, live retention, selected planning
    // bound. Do not silently rewrite Knowledge." A record carrying only the
    // selected bound would make the disagreement invisible, and the
    // disagreement is the finding.
    const outcome = reconcileRetention({ endpoint: 90 * 24 * 60 * 60 })

    const decision = outcome.environment.retention.find((entry) => entry.subject === "endpoint")
    assert.equal(decision?.knowledgeRetentionSeconds, 90 * 24 * 60 * 60)
    assert.equal(decision?.liveRetentionSeconds, 30 * 24 * 60 * 60)
    assert.equal(decision?.selectedPlanningBoundSeconds, 90 * 24 * 60 * 60)
    // `coverage-drift`, in retention's vocabulary: the document claims MORE
    // history than the index actually holds. The state names the direction that
    // matters — an overclaim of coverage — rather than "stale", which would
    // describe a document that is merely old.
    assert.equal(decision?.state, "coverage-drift")
  })

  it("falls back to the DOCUMENTED claim when live was not observed, and says it is unverified", () => {
    // The documented window is a real claim even with no observation, so it is
    // the bound — refusing to plan at all would discard information the
    // enterprise did provide. What matters is that the record says the claim is
    // UNVERIFIED, so a reader does not mistake a document for an observation.
    const outcome = reconcileRetention({ endpoint: 90 * 24 * 60 * 60 }, livePlane())

    assert.equal(outcome.environment.planningBoundSeconds, 90 * 24 * 60 * 60)

    const decision = outcome.environment.retention.find((entry) => entry.subject === "endpoint")
    assert.equal(decision?.liveRetentionSeconds, undefined)
    assert.equal(decision?.state, "knowledge-only")

    const record = outcome.environment.records.find((entry) => entry.id === decision?.recordId)
    assert.ok(
      record !== undefined && /unverified/i.test(record.resolutionReason),
      `a documented-only window was not flagged as unverified: ${record?.resolutionReason}`,
    )
  })

  it("leaves the bound UNDEFINED — not zero — when NEITHER plane states a window", () => {
    // §28. `0` would mean "the environment is zero seconds deep" and every query
    // planned against it would be refused as unbounded; `undefined` means "no
    // window is known", and the planner keeps its own default.
    const outcome = new ReconciliationEngine().reconcile({
      knowledge: knowledgePlane(),
      profile: livePlane(),
      snapshotId: "snap-unit",
      knowledgeAvailability: "available",
      evidenceAvailability: "available",
    })

    assert.equal(outcome.environment.planningBoundSeconds, undefined)
  })

  it("a live window with no documented claim yields NO bound", () => {
    // The observation is a DISCOVERY window — a day, here. Reading it as "the
    // index holds one day" would cap the hunt for no reason the estate gave.
    // The number is retained on the decision; it is not used as a bound.
    const outcome = new ReconciliationEngine().reconcile({
      knowledge: knowledgePlane(),
      profile: livePlane({ indexes: [liveIndex("endpoint", 86_400)] }),
      snapshotId: "snap-unit",
      knowledgeAvailability: "available",
      evidenceAvailability: "available",
    })

    assert.equal(outcome.environment.planningBoundSeconds, undefined)
    const decision = outcome.environment.retention.find((entry) => entry.subject === "endpoint")
    assert.equal(decision?.liveRetentionSeconds, 86_400, "the observation is still recorded")
    assert.equal(decision?.selectedPlanningBoundSeconds, undefined)
  })
})

// ── §10: data model drift ───────────────────────────────────────────────────

describe("§10 — acceleration must be verified, not merely documented", () => {
  it("an unverified claim is `unresolved` with no selected value", () => {
    // Nothing populates `dataModelCapabilities` today, so this is the state of
    // every model in the system: documented as accelerated, never probed.
    const outcome = reconcile(
      knowledgePlane({ dataModels: [documentedModel("Endpoint.Processes", ["host_name"])] }),
      livePlane(),
    )

    const model = outcome.environment.dataModels[0]
    assert.equal(model?.state, "unresolved")
    assert.equal(model?.capabilityVerified, false)
    assert.equal(outcome.environment.records.find((r) => r.id === model?.recordId)?.selectedValue, undefined)
  })

  it("a live-verified capability that DISAGREES is a conflict, not a silent downgrade", () => {
    const outcome = reconcile(
      knowledgePlane({ dataModels: [documentedModel("Endpoint.Processes", ["host_name"])] }),
      livePlane({
        dataModelCapabilities: [
          { name: "Endpoint.Processes", accelerated: false, verifiedAt: AT, provenance: knowledge("fake-splunk#datamodel", 1, AT) },
        ],
      }),
    )

    const model = outcome.environment.dataModels[0]
    assert.equal(model?.state, "conflict")
    assert.equal(model?.capabilityVerified, true)
    assert.equal(model?.liveAccelerated, false)
  })

  it("a live-verified accelerated capability is `aligned` and records the verification", () => {
    const outcome = reconcile(
      knowledgePlane({ dataModels: [documentedModel("Endpoint.Processes", ["host_name"])] }),
      livePlane({
        dataModelCapabilities: [
          { name: "Endpoint.Processes", accelerated: true, verifiedAt: AT, provenance: knowledge("fake-splunk#datamodel", 1, AT) },
        ],
      }),
    )

    const model = outcome.environment.dataModels[0]
    assert.equal(model?.state, "aligned")
    assert.equal(model?.capabilityVerified, true)
    assert.equal(model?.liveAccelerated, true)
  })
})

// ── §12: detection enablement ───────────────────────────────────────────────

describe("§12 — documented detection is never collapsed into active detection", () => {
  /**
   * A rule whose SPL names only fields live observation FOUND.
   *
   * `stale-documentation` is supportable without a saved-search inspection — it
   * is a claim about the rule's telemetry, which the evidence plane can check —
   * so the enablement decision keys on whether the SPL names a field live
   * positively lacks. This fixture deliberately names none, which is what leaves
   * `status-unknown` reachable.
   */
  const documented: ExistingDetection = {
    id: "det-1",
    name: "Suspicious PowerShell",
    description: "documented rule",
    spl: "index=endpoint sourcetype=acme:process process_name=powershell.exe | stats count",
    indexes: ["endpoint"],
    coversTelemetryConcepts: ["process creation"],
    provenance: knowledge("SPLUNK-DOCS#detection.det-1", 0.9, AT),
  }

  /**
   * A rule whose SPL names a field live observation positively shows ABSENT.
   *
   * The mirror image, and the reason both states are tested: a `status-unknown`
   * answer for this rule would be under-claiming (the telemetry is gone, which
   * IS knowable), and a `stale-documentation` answer for the rule above would be
   * inventing a verdict no evidence supports.
   */
  const documentedAgainstMissing: ExistingDetection = {
    ...documented,
    id: "det-2",
    name: "Legacy signature rule",
    spl: "index=endpoint sourcetype=acme:process signature_status=signed | stats count",
  }

  it("reports `status-unknown` when no provider can inspect saved searches", () => {
    // The live plane must actually CARRY the fields this rule names — otherwise
    // the staleness check fires for the trivial reason that the evidence plane
    // was empty, and the test would pass while asserting nothing about §12.
    const outcome = reconcile(
      knowledgePlane({ existingDetections: [documented] }),
      livePlane({ fields: [liveField("process_name", "acme:process", 0.99)] }),
    )

    assert.equal(outcome.environment.detections[0]?.enablement, "status-unknown")
    assert.equal(outcome.environment.detections[0]?.state, "knowledge-only")
    assert.equal(outcome.environment.detections[0]?.records.length, 0)
  })

  it("reports `stale-documentation` when the rule names telemetry live shows absent", () => {
    // §12's "only where supported by actual provider capabilities". This one IS
    // supportable: the evidence plane can see that `signature_status` is gone,
    // so calling the rule stale is a finding rather than a guess.
    const outcome = reconcile(
      knowledgePlane({ existingDetections: [documentedAgainstMissing] }),
      livePlane({ fields: [liveField("process_name", "acme:process", 0.99)] }),
    )

    assert.equal(outcome.environment.detections[0]?.enablement, "stale-documentation")
  })

  it("NEVER reports a documented rule as production-active", () => {
    // The collapse §12 forbids, asserted from the other side: whatever the
    // enablement, the record denies execution and the reason says documented
    // is not active.
    const outcome = reconcile(
      knowledgePlane({ existingDetections: [documented, documentedAgainstMissing] }),
      livePlane({ fields: [liveField("process_name", "acme:process", 0.99)] }),
    )

    for (const detection of outcome.environment.detections) {
      assert.equal(detection.state, "knowledge-only")
      const record = outcome.environment.records.find((entry) => entry.subject === detection.detectionId)
      assert.equal(record?.executionAllowed, false)
      assert.ok(
        record !== undefined && /documented is not active|stale/i.test(record.resolutionReason),
        `a detection record did not distinguish documented from active: ${record?.resolutionReason}`,
      )
    }
  })

  it("NEVER reports `live-verified`, because no probe backs it", () => {
    // §12: "If SplunkProvider cannot inspect saved searches/detections yet:
    // leave live state UNKNOWN. Do not invent validation." `SplunkProvider`
    // has no such method, so there is no input to this decision that could
    // produce `live-verified` — and this asserts the whole reachable vocabulary
    // rather than one case, so adding a reachable path fails here.
    const reachable = new Set<string>()
    for (const detections of [[], [documented]]) {
      for (const blind of [false, true]) {
        const outcome = reconcile(
          knowledgePlane({ existingDetections: detections }),
          livePlane(),
          blind ? "unavailable" : "available",
        )
        for (const entry of outcome.environment.detections) reachable.add(entry.enablement)
      }
    }

    assert.equal(reachable.has("live-verified"), false, `live-verified is reachable: ${[...reachable]}`)
    assert.ok(reachable.size > 0, "no detection outcome was produced at all")
  })
})

// ── §21, §22: degraded evidence ─────────────────────────────────────────────

describe("§21/§22 — a blind evidence plane is not an empty environment", () => {
  it("does NOT turn knowledge into current-environment truth when evidence is unavailable", () => {
    const outcome = reconcile(
      knowledgePlane({ fields: [documentedField("process_name", "acme:process")] }),
      livePlane(),
      "unavailable",
    )

    const field = outcome.environment.fields.find((candidate) => candidate.name === "process_name")
    assert.equal(field?.executionAllowed, false)
  })

  it("says the field could not be CHECKED, not that it is missing", () => {
    // §28: "Evidence failure != absent". A reason that said "documented but not
    // observed" would be a false claim about Splunk made from a failure to ask.
    const outcome = reconcile(
      knowledgePlane({ fields: [documentedField("process_name", "acme:process")] }),
      livePlane(),
      "unavailable",
    )

    const field = outcome.environment.fields.find((candidate) => candidate.name === "process_name")
    const record = outcome.environment.records.find((entry) => entry.id === field?.recordId)
    assert.ok(
      record !== undefined && /unavailable|could not be checked/i.test(record.resolutionReason),
      `the reason blamed the environment for an outage: ${record?.resolutionReason}`,
    )
  })

  it("plans no bound at all rather than a zero one", () => {
    const outcome = reconcile(knowledgePlane(), livePlane(), "unavailable")
    assert.equal(outcome.environment.planningBoundSeconds, undefined)
  })
})

// ── §23: the drift report ───────────────────────────────────────────────────

describe("§23 — drift is reported by category, not as a flat list", () => {
  it("classifies each finding into exactly the category that names it", () => {
    const outcome = reconcile(
      knowledgePlane({
        fields: [
          documentedField("CommandLine", "acme:process", "process_command_line"),
          documentedField("parent_process_name", "acme:process"),
          documentedField("never_seen", "acme:process"),
        ],
        sourcetypes: [documentedSourcetype("acme:ghost", "endpoint")],
        dataModels: [documentedModel("Endpoint.Processes", ["host_name"])],
      }),
      livePlane({
        fields: [
          liveField("process_command_line", "acme:process", 0.96),
          liveField("parent_process_name", "acme:process", 0.12),
          liveField("undocumented", "acme:process", 0.8),
        ],
      }),
    )

    assert.ok(outcome.drift.schemaDrift.some((entry) => entry.subject === "acme:process.CommandLine"))
    assert.ok(outcome.drift.coverageDrift.some((entry) => entry.subject === "acme:process.parent_process_name"))
    assert.ok(outcome.drift.knowledgeOnlyTelemetry.some((entry) => entry.subject === "acme:ghost"))
    assert.ok(outcome.drift.liveOnlyTelemetry.length > 0)
    assert.ok(outcome.drift.dataModelDrift.some((entry) => entry.subject === "Endpoint.Processes"))
  })

  it("every entry carries a reason and the record that explains it", () => {
    // §23's "later TH7 can use it" is only true if a consumer can follow an
    // entry to the full resolution without re-deriving anything.
    const outcome = reconcile(
      knowledgePlane({ fields: [documentedField("CommandLine", "acme:process", "process_command_line")] }),
      livePlane({ fields: [liveField("process_command_line", "acme:process", 0.96)] }),
    )

    const ids = new Set(outcome.environment.records.map((record) => record.id))
    for (const category of Object.values(outcome.drift)) {
      if (!Array.isArray(category)) continue
      for (const entry of category) {
        assert.ok(entry.resolutionReason.length > 0, `${entry.subject} has no reason`)
        assert.ok(ids.has(entry.recordId), `${entry.subject} points at a record that does not exist`)
      }
    }
  })

  it("names the snapshot it describes", () => {
    const outcome = reconcile(knowledgePlane(), livePlane())
    assert.equal(outcome.drift.snapshotId, "snap-unit")
  })
})

// ── §15: the ledger, and the engine's purity ────────────────────────────────

describe("§15 — reconciliation records are the engine's output, not its side effect", () => {
  it("the engine writes nothing; the caller decides what to record", () => {
    // Purity matters here for a reason that is not stylistic: a test that wants
    // to reconcile the SAME planes twice (§27) must be able to do so without the
    // first call having consumed a ledger slot or changed what the second sees.
    const engine = new ReconciliationEngine()
    const ledger = new InMemoryReconciliationLedger()

    const first = engine.reconcile({
      knowledge: knowledgePlane({ fields: [documentedField("CommandLine", "acme:process", "process_command_line")] }),
      profile: livePlane({ fields: [liveField("process_command_line", "acme:process", 0.96)] }),
      snapshotId: "snap-0",
      knowledgeAvailability: "available",
      evidenceAvailability: "available",
    })
    const second = engine.reconcile({
      knowledge: knowledgePlane({ fields: [documentedField("CommandLine", "acme:process", "process_command_line")] }),
      profile: livePlane({ fields: [liveField("process_command_line", "acme:process", 0.96)] }),
      snapshotId: "snap-1",
      knowledgeAvailability: "available",
      evidenceAvailability: "available",
    })

    assert.equal(ledger.all().length, 0, "the engine wrote to a ledger it was never given")

    for (const draft of first.drafts) ledger.record("snap-0", draft)
    for (const draft of second.drafts) ledger.record("snap-1", draft)

    assert.equal(ledger.forSnapshot("snap-0").length, first.drafts.length)
    assert.equal(ledger.forSnapshot("snap-1").length, second.drafts.length)
    assert.equal(ledger.all().length, first.drafts.length + second.drafts.length)
  })

  it("mints ids that resolve — a record's id is its ledger id", () => {
    // The engine names drafts and the ledger names records. If those two
    // numbering schemes drift apart, every `recordId` on every reconciled
    // subject and every drift entry points at nothing, silently.
    const outcome = reconcile(
      knowledgePlane({
        fields: [
          documentedField("CommandLine", "acme:process", "process_command_line"),
          documentedField("never_seen", "acme:process"),
        ],
      }),
      livePlane({ fields: [liveField("process_command_line", "acme:process", 0.96)] }),
    )
    const ledger = new InMemoryReconciliationLedger()
    const minted = outcome.drafts.map((draft) => ledger.record("snap-unit", draft))

    const referenced = [
      ...outcome.environment.fields.map((field) => field.recordId),
      ...outcome.environment.indexes.map((index) => index.recordId),
      ...outcome.environment.sourcetypes.map((sourcetype) => sourcetype.recordId),
      ...outcome.environment.dataModels.map((model) => model.recordId),
      ...outcome.environment.detections.flatMap((detection) =>
        detection.records.map((record) => record.id),
      ),
    ]

    assert.ok(referenced.length > 0)
    for (const id of referenced) {
      assert.ok(minted.includes(id), `record id ${id} was referenced but never minted`)
    }
  })

  it("stamps the timestamp itself, so a draft cannot claim one", () => {
    const outcome = reconcile(knowledgePlane(), livePlane())
    const ledger = new InMemoryReconciliationLedger()
    const id = ledger.record("snap-unit", { concept: "environment", subjectKind: "field", subject: "x", coordinate: "field:acme:process.x", knowledgeFactIds: [], evidenceFactIds: [], state: "unresolved", resolutionReason: "r", executionAllowed: false })
    const stored = ledger.all().find((record) => record.id === id)
    assert.ok(stored !== undefined)
    assert.ok(stored.timestamp.length > 0)
    assert.equal(stored.snapshotId, "snap-unit")
    assert.ok(outcome.drafts.every((draft) => !("timestamp" in draft)))
  })
})

// ── §26-adjacent: the cross-sourcetype trap ─────────────────────────────────

describe("the verdict is per SUBJECT, not per field name", () => {
  it("does not treat one sourcetype's observation as another's", () => {
    // `host_name` is documented on two sourcetypes and observed on one. A
    // membership test on the bare name would mark BOTH observed, and the
    // undocumented one would enter a mapping it has no live evidence for.
    const outcome = reconcile(
      knowledgePlane({
        fields: [
          documentedField("host_name", "acme:process"),
          documentedField("host_name", "acme:proxy"),
        ],
      }),
      livePlane({ fields: [liveField("host_name", "acme:process", 0.98)] }),
    )

    const process = outcome.environment.fields.find(
      (field) => field.subject === "acme:process" && field.name === "host_name",
    )
    const proxy = outcome.environment.fields.find(
      (field) => field.subject === "acme:proxy" && field.name === "host_name",
    )

    assert.equal(process?.state, "aligned")
    assert.equal(process?.executionAllowed, true)
    assert.equal(proxy?.state, "knowledge-only")
    assert.equal(proxy?.executionAllowed, false)
  })
})
