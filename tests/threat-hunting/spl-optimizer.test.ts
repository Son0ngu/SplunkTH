/**
 * The optimizer's raw-evidence SPL must PROJECT with a command.
 *
 * `fields` is a pipe command. Emitting `... latest=… fields a b | head 10`
 * turns the word into a search term and the retrieval returns zero rows — a
 * query that looks well-formed in the ledger and answers nothing. The synthetic
 * provider cannot catch this because it pattern-matches the query instead of
 * parsing it; the live BOTSv1 hunt did.
 */

import { test, describe } from "node:test"
import assert from "node:assert/strict"

import { SplOptimizer } from "../../src/threat-hunting/planning/spl-optimizer.ts"
import type { QueryIntent } from "../../src/threat-hunting/types/query.ts"
import type { TelemetryMapping } from "../../src/threat-hunting/types/telemetry.ts"
import type { SplunkEnvironmentProfile } from "../../src/threat-hunting/types/telemetry.ts"
import { derived } from "../../src/threat-hunting/types/provenance.ts"

const ENVIRONMENT: SplunkEnvironmentProfile = {
  indexes: [{ name: "endpoint", eventCount: 1_000, overSeconds: 86_400 }],
  sourcetypes: [
    {
      name: "acme:process",
      index: "endpoint",
      eventCount: 1_000,
      lastSeen: "2026-09-01T00:00:00.000Z",
    },
  ],
  fields: [],
  dataModels: [],
  guidelines: [],
  disagreements: [],
  estateWindow: {
    earliest: "2026-08-01T00:00:00.000Z",
    latest: "2026-09-01T00:00:00.000Z",
  },
  lastVerifiedAt: "2026-09-01T00:00:00.000Z",
}

const MAPPING: TelemetryMapping = {
  id: "mapping-1",
  hypothesisId: "hypothesis-1",
  observable: "process execution",
  concept: "process creation",
  index: "endpoint",
  sourcetype: "acme:process",
  fieldMapping: { "process name": "process_name", host: "host_name" },
  confidence: 0.9,
  provenance: derived("test", 0.9),
  verification: "verified",
  reason: "test fixture",
}

function intent(): QueryIntent {
  return {
    id: "intent-ev",
    hypothesisId: "hypothesis-1",
    purpose: "retrieve raw evidence",
    concept: "process creation",
    stage: "EVIDENCE",
    indexes: ["endpoint"],
    sourcetypes: ["acme:process"],
    timeRangeSeconds: 3_600,
    groupBy: [],
    requiredFields: ["process_name", "host_name", "process_name"],
    provenance: derived("test", 0.5),
  }
}

describe("SplOptimizer — raw evidence", () => {
  test("projects with a PIPED fields command, deduped", () => {
    const candidate = new SplOptimizer().optimize(intent(), MAPPING, ENVIRONMENT)
    assert.match(
      candidate.spl,
      /\| fields process_name host_name(?: |$)/,
      `the projection must be a pipe command: ${candidate.spl}`,
    )
    assert.doesNotMatch(
      candidate.spl,
      /latest=\d+ fields /,
      `a bare 'fields' after the time terms is a search term, not a projection: ${candidate.spl}`,
    )
    assert.match(candidate.spl, /\| head \d+$/, "the retrieval stays bounded")
  })

  test("samples distinct HTTP request shapes before applying the raw-event cap", () => {
    const mapping: TelemetryMapping = {
      ...MAPPING,
      concept: "http request",
      sourcetype: "stream:http",
      fieldMapping: {
        source: "c_ip",
        request: "uri_path",
        user_agent: "http_user_agent",
      },
    }
    const httpIntent: QueryIntent = {
      ...intent(),
      concept: "http request",
      sourcetypes: ["stream:http"],
      requiredFields: ["c_ip", "uri_path", "http_user_agent"],
    }

    const candidate = new SplOptimizer().optimize(httpIntent, mapping, ENVIRONMENT)
    assert.match(
      candidate.spl,
      /\| fields c_ip uri_path http_user_agent \| dedup uri_path \| head \d+$/,
      candidate.spl,
    )
  })
})

describe("SplOptimizer — fields the events must carry", () => {
  const describeOne = (present: readonly string[]): QueryIntent => ({
    ...intent(),
    stage: "AGGREGATION",
    aggregate: { kind: "describe", sample: 1 },
    requiredFields: [],
    present,
  })

  test("renders each as a presence term before the window, so one event that carries them all is read", () => {
    const candidate = new SplOptimizer().optimize(describeOne(["process_name", "parent.process"]), MAPPING, ENVIRONMENT)
    assert.match(candidate.spl, /^search index=endpoint sourcetype=acme:process process_name=\* parent\.process=\* earliest=\S+ latest=\S+ \| head 1 \|/, candidate.spl)
  })

  test("refuses a name that would be SPL syntax", () => {
    assert.throws(() => new SplOptimizer().optimize(describeOne(["a OR index=*"]), MAPPING, ENVIRONMENT), /not a field name/)
  })
})
