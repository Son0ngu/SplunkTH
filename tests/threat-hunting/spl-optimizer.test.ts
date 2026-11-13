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

describe("SplOptimizer — a ranking carries its whole population", () => {
  const POPULATION = " | eventstats count as population_size median(count) as population_median sum(count) as population_total | sort - count"
  const ranking = (extra: Partial<QueryIntent>): QueryIntent => ({ ...intent(), stage: "AGGREGATION", requiredFields: [], groupBy: ["host_name"], ...extra })
  const spl = (extra: Partial<QueryIntent>): string => new SplOptimizer().optimize(ranking(extra), MAPPING, ENVIRONMENT).spl

  test("counts the groups, their median and their sum before the sort, for every one-field ranking", () => {
    assert.ok(spl({}).endsWith(`| stats count by host_name${POPULATION}`), spl({}))
    assert.ok(spl({ aggregate: { kind: "distinct", field: "process_name" } }).endsWith(`| stats dc(process_name) as count by host_name${POPULATION}`))
    assert.ok(spl({ aggregate: { kind: "max-length", field: "process_name" } }).endsWith(`| stats max(measured_length) as count by host_name${POPULATION}`))
    // A profile's variety column gets its own median over every group: breadth is measured against all of them.
    assert.ok(
      spl({ aggregate: { kind: "profile", fields: ["process_name"] } }).endsWith(
        "max(_time) as last_seen by host_name | eventstats count as population_size median(count) as population_median sum(count) as population_total median(dc_1) as population_median_dc_1 | sort - count",
      ),
    )
  })

  test("adds none where there is no single population: two fields, a rare ranking, a description", () => {
    for (const extra of [{ groupBy: ["host_name", "process_name"] }, { aggregate: { kind: "rare" } as const }, { groupBy: [], aggregate: { kind: "describe" } as const }]) {
      assert.doesNotMatch(spl(extra), /eventstats/, JSON.stringify(extra))
    }
  })

  test("refuses to group by a name the search itself writes", () => {
    assert.throws(() => spl({ groupBy: ["population_size"] }), /the search writes a column of that name/)
  })
})

describe("SplOptimizer — a value a search would read as a wildcard", () => {
  const ranking = (extra: Partial<QueryIntent>): QueryIntent => ({ ...intent(), stage: "AGGREGATION", groupBy: ["host_name"], requiredFields: ["host_name"], ...extra })
  const build = (extra: Partial<QueryIntent>) => () => new SplOptimizer().optimize(ranking(extra), MAPPING, ENVIRONMENT)

  test("is not narrowed to, left out or followed: the search would mean something else", () => {
    // Narrowed to `*` it would count every value; left out, it would empty the ranking behind it.
    assert.throws(build({ entities: [{ field: "process_name", value: "*" }] }), /a value of process_name holds "\*", which a search reads as a wildcard/)
    assert.throws(build({ exclude: [{ field: "process_name", value: "del *.tmp" }] }), /cannot be narrowed to, left out or followed exactly/)
    assert.throws(build({ terms: [{ origin: "file_name", value: "a*b" }] }), /a value of file_name holds "\*"/)
  })

  test("leaves every other value as it was written", () => {
    const spl = build({ entities: [{ field: "process_name", value: "cmd.exe /c dir C:\\Users" }], exclude: [{ field: "host_name", value: "web-01" }] })().spl
    assert.ok(spl.includes('process_name="cmd.exe /c dir C:\\\\Users"'), spl)
    assert.ok(spl.includes('NOT host_name="web-01"'), spl)
  })
})
