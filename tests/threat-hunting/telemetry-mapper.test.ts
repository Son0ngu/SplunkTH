/**
 * The mapper against an enterprise whose names are not the synthetic ones.
 *
 * WHAT THIS PINS
 *
 *   1. `coversConcepts` is how an enterprise says which sourcetype carries a
 *      concept. Without it the mapper can only guess from a fixed candidate
 *      list, and a real estate's names match none of it.
 *   2. Role matching is case-insensitive and uses the OBSERVED spelling. BOTSv1
 *      documents `process_command_line` while the event carries
 *      `Process_Command_Line`; a query must use the latter.
 *   3. A documented-but-absent field does not shadow a later candidate that was
 *      actually observed.
 */

import { test, describe } from "node:test"
import assert from "node:assert/strict"

import { TelemetryMapper } from "../../src/threat-hunting/planning/telemetry-mapper.ts"
import type { EnterpriseKnowledge } from "../../src/threat-hunting/types/telemetry.ts"
import type { SplunkEnvironmentProfile } from "../../src/threat-hunting/types/telemetry.ts"
import type { HuntingHypothesis } from "../../src/threat-hunting/types/hypothesis.ts"
import { derived, knowledge } from "../../src/threat-hunting/types/provenance.ts"

function hypothesis(): HuntingHypothesis {
  const behavior = {
    id: "behavior-h",
    inputId: "input-h",
    summary: "cmd.exe process creation",
    actions: [],
    entities: [{ type: "process", value: "cmd.exe", role: "actor" as const }],
    process: { createsProcess: true, commandLineRelevant: true, parentChildRelevant: false, notes: [] },
    network: { makesNetworkConnection: false, contactsExternalEndpoint: false, downloadsPayload: false, notes: [] },
    authentication: { involvesLogon: false, touchesCredentials: false, modifiesAccounts: false, notes: [] },
    file: { createsFile: false, modifiesFile: false, writesThenExecutes: false, notes: [] },
    requiredTelemetryConcepts: ["process creation"],
    uncertainty: [],
    provenance: derived("input-h", 0.5),
  }
  return {
    id: "hypothesis-h",
    behaviorId: behavior.id,
    statement: "cmd.exe is creating processes",
    behavior,
    requiredTelemetry: ["process creation"],
    expectedObservables: ["process execution of cmd.exe"],
    alternativeExplanations: [],
    status: "open",
    provenance: derived("input-h", 0.5),
  }
}

const SOURCE = "bots-lab"

function knowledgeBase(
  sourcetype: string,
  fields: readonly string[],
): EnterpriseKnowledge {
  return {
    indexes: [
      {
        name: "botsv1",
        description: "BOTSv1",
        provenance: knowledge(`${SOURCE}#index.botsv1`, 0.9),
      },
    ],
    sourcetypes: [
      {
        name: sourcetype,
        index: "botsv1",
        description: "Windows event log",
        coversConcepts: ["process creation"],
        provenance: knowledge(`${SOURCE}#sourcetype.${sourcetype}`, 0.9),
      },
    ],
    fields: fields.map((name) => ({
      name,
      of: sourcetype,
      provenance: knowledge(`${SOURCE}#field.${sourcetype}.${name}`, 0.8),
    })),
    dataModels: [],
    guidelines: [],
    existingDetections: [],
    sourceId: SOURCE,
    retrievedAt: "2026-11-09T00:00:00.000Z",
  }
}

function environment(
  sourcetype: string,
  fields: readonly { name: string; coverage: number }[],
): SplunkEnvironmentProfile {
  return {
    indexes: [
      { name: "botsv1", eventCount: 1_000_000, overSeconds: 86_400 },
    ],
    sourcetypes: [
      {
        name: sourcetype,
        index: "botsv1",
        eventCount: 1_000_000,
        lastSeen: "2016-08-08T00:00:00.000Z",
      },
    ],
    fields: fields.map((field) => ({
      name: field.name,
      type: "string",
      coverage: field.coverage,
      sampleValues: ["sample"],
      sourcetype,
      verifiedAt: "2026-11-09T00:00:00.000Z",
    })),
    dataModels: [],
    guidelines: [],
    disagreements: [],
    lastVerifiedAt: "2026-11-09T00:00:00.000Z",
  }
}

describe("TelemetryMapper — an enterprise names its own layout", () => {
  test("coversConcepts selects a sourcetype the candidate vocabulary never guessed", () => {
    const mapper = new TelemetryMapper()
    const result = mapper.map(
      hypothesis(),
      knowledgeBase("XmlWinEventLog", ["Image", "CommandLine", "Computer", "User"]),
      environment("XmlWinEventLog", [
        { name: "Image", coverage: 1 },
        { name: "CommandLine", coverage: 0.96 },
        { name: "Computer", coverage: 0.99 },
        { name: "User", coverage: 0.93 },
      ]),
    )

    assert.equal(result.mappings.length, 1, JSON.stringify(result.unmappedConcepts))
    const mapping = result.mappings[0]!
    assert.equal(mapping.index, "botsv1")
    assert.equal(mapping.sourcetype, "XmlWinEventLog")
    // The observed spellings, not the lowercase candidates.
    assert.equal(mapping.fieldMapping["process name"], "Image")
    assert.equal(mapping.fieldMapping["command line"], "CommandLine")
    assert.equal(mapping.fieldMapping["host"], "Computer")
    assert.equal(mapping.fieldMapping["user"], "User")
    assert.equal(mapping.verification, "verified")
  })

  test("case-insensitive roles use the live spelling, and a missing documented field does not shadow a live one", () => {
    const mapper = new TelemetryMapper()
    // The knowledge dictionary says `process_name`; the event carries
    // `new_process_name`. The live candidate must win.
    const result = mapper.map(
      hypothesis(),
      knowledgeBase("WinEventLog", [
        "process_name",
        "process_command_line",
        "computername",
        "account_name",
        "parent_process_name",
      ]),
      environment("WinEventLog", [
        { name: "new_process_name", coverage: 0.99 },
        { name: "Process_Command_Line", coverage: 0.98 },
        { name: "ComputerName", coverage: 0.99 },
        { name: "Account_Name", coverage: 0.95 },
        { name: "parent_process_name", coverage: 0.9 },
      ]),
    )

    assert.equal(result.mappings.length, 1, JSON.stringify(result.unmappedConcepts))
    const mapping = result.mappings[0]!
    assert.equal(mapping.fieldMapping["process name"], "new_process_name")
    assert.equal(mapping.fieldMapping["process"], "new_process_name")
    assert.equal(mapping.fieldMapping["command line"], "Process_Command_Line")
    assert.equal(mapping.fieldMapping["host"], "ComputerName")
    assert.equal(mapping.fieldMapping["user"], "Account_Name")
    // The dictionary documents `process_name`, which the estate does not carry;
    // the live `new_process_name` wins, and the mapping is honestly unverified
    // because no documentation names the field that was actually used.
    assert.equal(mapping.verification, "unverified")
  })
})
