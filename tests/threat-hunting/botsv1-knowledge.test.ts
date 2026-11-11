import { describe, test } from "node:test"
import assert from "node:assert/strict"

import { BOTSV1_KNOWLEDGE } from "../../src/threat-hunting/knowledge/botsv1-knowledge.ts"
import { ThreatInterpreter } from "../../src/threat-hunting/planning/threat-interpreter.ts"
import { HypothesisBuilder } from "../../src/threat-hunting/planning/hypothesis-builder.ts"
import { TelemetryMapper } from "../../src/threat-hunting/planning/telemetry-mapper.ts"
import type { EnterpriseKnowledge, SplunkEnvironmentProfile } from "../../src/threat-hunting/types/telemetry.ts"

describe("BOTSv1 reviewed knowledge", () => {
  test("does not mistake process telemetry for credential-access telemetry", () => {
    const windows = BOTSV1_KNOWLEDGE.sourcetypes.filter((source) =>
      source.name === "WinEventLog" || source.name === "XmlWinEventLog",
    )

    assert.equal(windows.length, 2)
    for (const source of windows) {
      assert.equal(source.coversConcepts?.includes("credential access"), false)
    }

    const processAccessFields = new Set([
      "TargetImage",
      "SourceImage",
      "GrantedAccess",
      "CallTrace",
    ])
    assert.equal(
      BOTSV1_KNOWLEDGE.fields.some((field) => processAccessFields.has(field.name)),
      false,
    )
  })

  test("reports an LSASS access brief as an unmapped telemetry gap", () => {
    const threat = {
      id: "lsass-access",
      kind: "threat-intelligence" as const,
      title: "Suspicious access to Windows credential material",
      text: "A process accesses credential material associated with lsass.exe on a Windows host.",
    }
    const behavior = new ThreatInterpreter().interpret(threat)
    const hypothesis = new HypothesisBuilder().build(threat, behavior)
    const knowledge: EnterpriseKnowledge = {
      indexes: BOTSV1_KNOWLEDGE.indexes,
      sourcetypes: BOTSV1_KNOWLEDGE.sourcetypes,
      fields: BOTSV1_KNOWLEDGE.fields,
      dataModels: BOTSV1_KNOWLEDGE.dataModels ?? [],
      guidelines: BOTSV1_KNOWLEDGE.guidelines ?? [],
      existingDetections: [],
      sourceId: BOTSV1_KNOWLEDGE.sourceId,
      retrievedAt: "2026-11-10T00:00:00.000Z",
    }
    const environment: SplunkEnvironmentProfile = {
      indexes: [{ name: "botsv1", eventCount: 1, overSeconds: 3_600 }],
      sourcetypes: [
        { name: "WinEventLog", index: "botsv1", eventCount: 1, lastSeen: "2016-08-29T05:58:59.000Z" },
        { name: "XmlWinEventLog", index: "botsv1", eventCount: 1, lastSeen: "2016-08-29T05:58:59.000Z" },
      ],
      fields: BOTSV1_KNOWLEDGE.fields.map((field) => ({
        name: field.name,
        type: field.type ?? "string",
        coverage: 1,
        sampleValues: ["observed"],
        sourcetype: field.of,
        verifiedAt: "2026-11-10T00:00:00.000Z",
      })),
      dataModels: [],
      guidelines: [],
      disagreements: [],
      lastVerifiedAt: "2026-11-10T00:00:00.000Z",
    }

    const mapped = new TelemetryMapper().map(hypothesis, knowledge, environment)
    assert.equal(mapped.sufficientForQueryPlanning, false)
    assert.deepEqual(mapped.mappings, [])
    assert.equal(mapped.unmappedConcepts[0]?.concept, "credential access")
  })

  test("maps a proactive public-web scanning hypothesis to live HTTP request telemetry", () => {
    const threat = {
      id: "web-recon-outlier",
      kind: "threat-intelligence" as const,
      title: "High-volume vulnerability scanning against public web applications",
      text: "Hunt across BOTSv1 HTTP telemetry for external source addresses generating abnormally high request volume, broad URI coverage, scanner-like user agents, error-heavy responses or repeated requests to administrative and CMS paths.",
    }
    const behavior = new ThreatInterpreter().interpret(threat)
    const hypothesis = new HypothesisBuilder().build(threat, behavior)
    const knowledge: EnterpriseKnowledge = {
      indexes: BOTSV1_KNOWLEDGE.indexes,
      sourcetypes: BOTSV1_KNOWLEDGE.sourcetypes,
      fields: BOTSV1_KNOWLEDGE.fields,
      dataModels: BOTSV1_KNOWLEDGE.dataModels ?? [],
      guidelines: BOTSV1_KNOWLEDGE.guidelines ?? [],
      existingDetections: [],
      sourceId: BOTSV1_KNOWLEDGE.sourceId,
      retrievedAt: "2026-11-11T00:00:00.000Z",
    }
    const httpFields = ["c_ip", "dest_ip", "request", "http_method", "http_user_agent", "site"]
    const environment: SplunkEnvironmentProfile = {
      indexes: [{ name: "botsv1", eventCount: 15_074, overSeconds: 604_800 }],
      sourcetypes: [
        { name: "XmlWinEventLog", index: "botsv1", eventCount: 415, lastSeen: "2016-08-29T05:58:59.000Z" },
        { name: "stream:http", index: "botsv1", eventCount: 15_074, lastSeen: "2016-08-29T05:58:59.000Z" },
      ],
      fields: httpFields.map((name) => ({
        name,
        type: "string",
        coverage: name === "http_user_agent" ? 0.93 : 1,
        sampleValues: ["observed"],
        sourcetype: "stream:http",
        verifiedAt: "2026-11-11T00:00:00.000Z",
      })),
      dataModels: [],
      guidelines: [],
      disagreements: [],
      lastVerifiedAt: "2026-11-11T00:00:00.000Z",
    }

    assert.deepEqual(behavior.requiredTelemetryConcepts, ["http request"])
    assert.match(hypothesis.statement, /HTTP requests.*received by the web application/)

    const mapped = new TelemetryMapper().map(hypothesis, knowledge, environment)
    assert.equal(mapped.sufficientForQueryPlanning, true, JSON.stringify(mapped.unmappedConcepts))
    assert.equal(mapped.mappings.length, 1)
    assert.equal(mapped.mappings[0]?.concept, "http request")
    assert.equal(mapped.mappings[0]?.sourcetype, "stream:http")
    assert.equal(mapped.mappings[0]?.fieldMapping["source"], "c_ip")
    assert.equal(mapped.mappings[0]?.fieldMapping["request"], "request")
    assert.equal(mapped.mappings[0]?.fieldMapping["user_agent"], "http_user_agent")
    assert.equal(mapped.mappings[0]?.verification, "verified")
  })
})
