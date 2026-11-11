/**
 * Credential-access evidence is recognised by its own surface.
 *
 * Before this, the analyzer only knew download markers, concealment markers and
 * populated file fields. A hunt for credential material access could observe
 * LSASS on twenty hosts and still be called "too few events to narrow" — the
 * evidence was there, the vocabulary was not.
 *
 * The host is read from the MAPPING, not from a hard-coded `host_name`: an
 * estate calls it `ComputerName`, `host`, or something else again.
 */

import { test, describe } from "node:test"
import assert from "node:assert/strict"

import { EvidenceAnalyzer } from "../../src/threat-hunting/analysis/evidence-analyzer.ts"
import type { HuntingHypothesis } from "../../src/threat-hunting/types/hypothesis.ts"
import type { QueryIntent } from "../../src/threat-hunting/types/query.ts"
import type { TelemetryMappingResult } from "../../src/threat-hunting/types/telemetry.ts"
import type { ReducedEvidence } from "../../src/threat-hunting/types/evidence.ts"
import { derived } from "../../src/threat-hunting/types/provenance.ts"

function hypothesis(): HuntingHypothesis {
  const behavior = {
    id: "behavior-h",
    inputId: "input-h",
    summary: "credential material is accessed",
    actions: [],
    entities: [{ type: "process", value: "lsass.exe", role: "actor" as const }],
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
    statement: "credentials are accessed from memory",
    behavior,
    requiredTelemetry: ["credential access"],
    expectedObservables: ["credential material access"],
    alternativeExplanations: [],
    status: "open",
    provenance: derived("input-h", 0.5),
  }
}

const INTENT: QueryIntent = {
  id: "intent-ev",
  hypothesisId: "hypothesis-h",
  purpose: "retrieve credential-access evidence",
  concept: "credential access",
  stage: "EVIDENCE",
  indexes: ["botsv1"],
  sourcetypes: ["WinEventLog"],
  timeRangeSeconds: 3_600,
  groupBy: [],
  requiredFields: ["new_process_name", "ComputerName"],
  provenance: derived("test", 0.5),
}

const MAPPING: TelemetryMappingResult = {
  hypothesisId: "hypothesis-h",
  mappings: [
    {
      id: "mapping-1",
      hypothesisId: "hypothesis-h",
      observable: "credential material access",
      concept: "credential access",
      index: "botsv1",
      sourcetype: "WinEventLog",
      fieldMapping: {
        "process name": "new_process_name",
        process: "new_process_name",
        user: "Account_Name",
        host: "ComputerName",
      },
      confidence: 0.8,
      provenance: derived("test", 0.8),
      verification: "verified",
      reason: "test fixture",
    },
  ],
  unmappedConcepts: [],
  disagreements: [],
  sufficientForQueryPlanning: true,
}

function evidence(): ReducedEvidence {
  return {
    queryId: "query-1",
    hypothesisId: "hypothesis-h",
    totalEvents: 2,
    returnedRows: 2,
    timeRangeSeconds: 3_600,
    outcome: "complete",
    topValues: [],
    distributions: [],
    entities: [
      { field: "ComputerName", value: "host-a", count: 1 },
      { field: "ComputerName", value: "host-b", count: 1 },
    ],
    representativeSamples: [
      {
        queryId: "query-1",
        fields: {
          new_process_name: "lsass.exe",
          ComputerName: "host-a",
          Process_Command_Line: "C:\\Windows\\system32\\lsass.exe",
        },
        selectedBecause: "raw event retained within the evidence budget",
      },
      {
        queryId: "query-1",
        fields: {
          new_process_name: "lsass.exe",
          ComputerName: "host-b",
          Process_Command_Line: "C:\\Windows\\system32\\lsass.exe",
        },
        selectedBecause: "raw event retained within the evidence budget",
      },
    ],
    warnings: [],
    reduction: { inputRows: 2, outputTopValues: 0, samplesKept: 2, samplesDropped: 0 },
  }
}

describe("EvidenceAnalyzer — credential-access surface", () => {
  test("recognises LSASS across hosts, using the mapping's host field", () => {
    const assessment = new EvidenceAnalyzer().analyze({
      hypothesis: hypothesis(),
      intent: INTENT,
      evidence: evidence(),
      mapping: MAPPING,
    })

    assert.equal(assessment.verdict, "supported", assessment.reasoning)
    assert.match(assessment.reasoning, /credential-access indicator "lsass"/)
    // Both hosts, named by the PHYSICAL field `ComputerName`, not `host_name`.
    assert.match(assessment.reasoning, /host-a/)
    assert.match(assessment.reasoning, /host-b/)
  })
})

describe("EvidenceAnalyzer — proactive HTTP scanning", () => {
  const webHypothesis = (): HuntingHypothesis => {
    const base = hypothesis()
    return {
      ...base,
      statement: "an external source is performing automated web reconnaissance",
      requiredTelemetry: ["http request"],
      behavior: {
        ...base.behavior,
        process: { createsProcess: false, commandLineRelevant: false, parentChildRelevant: false, notes: [] },
        network: { makesNetworkConnection: true, contactsExternalEndpoint: true, downloadsPayload: false, notes: [] },
        authentication: { involvesLogon: false, touchesCredentials: false, modifiesAccounts: false, notes: [] },
        requiredTelemetryConcepts: ["http request"],
      },
    }
  }

  const webIntent: QueryIntent = {
    ...INTENT,
    purpose: "inspect HTTP evidence for the source-volume outlier",
    concept: "http request",
    sourcetypes: ["stream:http"],
    requiredFields: ["c_ip", "request", "http_user_agent", "dest_ip", "site"],
  }

  const webMapping: TelemetryMappingResult = {
    ...MAPPING,
    mappings: [{
      ...MAPPING.mappings[0]!,
      concept: "http request",
      sourcetype: "stream:http",
      fieldMapping: {
        source: "c_ip",
        destination: "dest_ip",
        request: "request",
        user_agent: "http_user_agent",
        site: "site",
      },
    }],
  }

  function httpEvidence(userAgent: string, requests: readonly string[]): ReducedEvidence {
    return {
      ...evidence(),
      totalEvents: requests.length,
      returnedRows: requests.length,
      entities: [{ field: "c_ip", value: "40.80.148.42", count: requests.length }],
      representativeSamples: requests.map((request) => ({
        queryId: "query-http",
        fields: {
          c_ip: "40.80.148.42",
          dest_ip: "192.168.250.70",
          request,
          http_user_agent: userAgent,
          site: "imreallynotbatman.com",
        },
        selectedBecause: "raw event retained within the evidence budget",
      })),
      reduction: {
        inputRows: requests.length,
        outputTopValues: 0,
        samplesKept: requests.length,
        samplesDropped: 0,
      },
    }
  }

  test("supports scanning from one external source when raw HTTP evidence carries a scanner signature", () => {
    const assessment = new EvidenceAnalyzer().analyze({
      hypothesis: webHypothesis(),
      intent: webIntent,
      evidence: httpEvidence("Mozilla/5.0 (Acunetix Web Vulnerability Scanner)", [
        "/", "/admin", "/wp-admin", "/xmlrpc.php", "/phpmyadmin", "/.git/config",
      ]),
      mapping: webMapping,
    })

    assert.equal(assessment.verdict, "supported", assessment.reasoning)
    assert.match(assessment.reasoning, /scanner user-agent.*acunetix/i)
    assert.match(assessment.reasoning, /40\.80\.148\.42/)
    assert.match(assessment.reasoning, /source\(s\)/)
  })

  test("does not treat HTTP volume or URI breadth alone as proof of scanning", () => {
    const assessment = new EvidenceAnalyzer().analyze({
      hypothesis: webHypothesis(),
      intent: webIntent,
      evidence: httpEvidence("Mozilla/5.0 Chrome/120", [
        "/", "/products", "/products/1", "/products/2", "/about", "/contact",
      ]),
      mapping: webMapping,
    })

    assert.notEqual(assessment.verdict, "supported", assessment.reasoning)
  })
})
