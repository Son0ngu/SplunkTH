/**
 * Identifiers that are interpolated into SPL must be bare names.
 *
 * Every field, index and sourcetype in the model-facing surface is composed into
 * query text. A value containing whitespace or `|` therefore does not narrow a
 * search — it ends the term and starts a command. Three independent layers check
 * the same strings because they are composed in three places: the tool that
 * accepts them, the action validator that admits the planner's payload, and the
 * guard that sees the finished SPL.
 *
 * The tests drive the real surfaces rather than calling the predicate: a test
 * that only exercised `isBareFieldIdentifier` would stay green if nobody called
 * it.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import {
  createThreatHuntingTools,
  GuardedQueryRefused,
} from "../src/threat-hunting/tools/register-threat-hunting-tools.ts"
import { FakeKnowledgeProvider } from "../src/threat-hunting/knowledge/fake-knowledge-provider.ts"
import { FakeSplunkProvider } from "../src/threat-hunting/splunk/fake-splunk-provider.ts"
import { validateAction } from "../src/threat-hunting/autonomy/action-validator.ts"
import { QueryGuard } from "../src/threat-hunting/planning/query-guard.ts"
import {
  renderWindow,
  searchWindow,
  type SearchWindow,
} from "../src/threat-hunting/planning/search-window.ts"
import { derived } from "../src/threat-hunting/types/provenance.ts"
import type { QueryBudget, QueryIntent, SPLCandidate } from "../src/threat-hunting/types/query.ts"
import type { SplunkEnvironmentProfile } from "../src/threat-hunting/types/telemetry.ts"
import type { JsonValue } from "../src/types/json.ts"

const BOTS_FIRST = "2016-08-01T00:00:00.000Z"

const WINDOW: SearchWindow = searchWindow(BOTS_FIRST, "2016-08-01T01:00:00.000Z")

const BUDGET: QueryBudget = {
  maxLookbackSeconds: 30 * 24 * 60 * 60,
  maxResultRows: 100,
  maxRawEvents: 20,
  maxConcurrentSearches: 1,
  allowAllIndexes: false,
  allowRawEvidence: true,
  maxEvidenceSamples: 10,
}

const ENVIRONMENT: SplunkEnvironmentProfile = {
  indexes: [{ name: "endpoint", eventCount: 1_000_000, overSeconds: 28 * 24 * 60 * 60 }],
  sourcetypes: [
    { name: "acme:process", index: "endpoint", eventCount: 1_000_000, lastSeen: BOTS_FIRST },
  ],
  fields: [],
  dataModels: [],
  guidelines: [],
  disagreements: [],
  lastVerifiedAt: BOTS_FIRST,
}

function candidateFor(overrides: Partial<SPLCandidate> = {}): SPLCandidate {
  return {
    id: "candidate-ident",
    intentId: "intent-ident",
    spl: `search index=endpoint sourcetype=acme:process ${renderWindow(WINDOW)} | stats count by host_name`,
    window: WINDOW,
    appliedGuidelines: [],
    usesDataModel: false,
    rationale: ["test fixture"],
    ...overrides,
  }
}

function intentFor(overrides: Partial<QueryIntent> = {}): QueryIntent {
  return {
    id: "intent-ident",
    hypothesisId: "hypothesis-ident",
    purpose: "test intent",
    concept: "process creation",
    stage: "AGGREGATION",
    indexes: ["endpoint"],
    sourcetypes: ["acme:process"],
    window: WINDOW,
    timeRangeSeconds: WINDOW.widthSeconds,
    groupBy: ["host_name"],
    requiredFields: ["host_name"],
    provenance: derived("test", 0.5),
    ...overrides,
  }
}

function toolHarness(): {
  execute: (name: string, input: JsonValue) => Promise<unknown>
  splunk: FakeSplunkProvider
} {
  const splunk = new FakeSplunkProvider()
  const tools = createThreatHuntingTools({
    knowledge: new FakeKnowledgeProvider(),
    splunk,
  })
  return {
    splunk,
    execute: async (name, input) => {
      const tool = tools.find((entry) => entry.descriptor.name === name)
      assert.ok(tool !== undefined, `tool \`${name}\` is not registered`)
      const callable = tool.descriptor as unknown as {
        execute: (value: JsonValue) => Promise<unknown>
      }
      return await callable.execute(input)
    },
  }
}

describe("the tool layer refuses an identifier that is really syntax", () => {
  it("refuses a groupBy entry containing a pipe, before any search runs", async () => {
    const h = toolHarness()
    await assert.rejects(
      () =>
        h.execute("run_aggregate_search", {
          indexes: ["endpoint"],
          sourcetypes: ["acme:process"],
          groupBy: ["host | delete"],
          lookbackSeconds: 3600,
        }),
      /not a bare field identifier/,
    )
    assert.equal(h.splunk.executedSearches.length, 0)
  })

  it("refuses an index containing a pipe", async () => {
    const h = toolHarness()
    await assert.rejects(
      () =>
        h.execute("run_aggregate_search", {
          indexes: ["endpoint | delete"],
          sourcetypes: ["acme:process"],
          groupBy: ["host_name"],
          lookbackSeconds: 3600,
        }),
      (error: unknown) => {
        assert.ok(error instanceof GuardedQueryRefused, `expected a guard refusal, got ${error}`)
        assert.ok(error.codes.includes("invalid-identifier"))
        return true
      },
    )
    assert.equal(h.splunk.executedSearches.length, 0)
  })

  it("refuses an evidence filter whose field is not a bare identifier", async () => {
    const h = toolHarness()
    await assert.rejects(
      () =>
        h.execute("run_evidence_search", {
          indexes: ["endpoint"],
          sourcetypes: ["acme:process"],
          filters: [{ field: "host | delete", value: "x" }],
          lookbackSeconds: 3600,
        }),
      /not a bare field identifier/,
    )
    assert.equal(h.splunk.executedSearches.length, 0)
  })
})

describe("the action validator refuses the same payload", () => {
  it("reports invalid-identifier for a groupBy that is not a field name", () => {
    const result = validateAction({
      type: "RUN_AGGREGATE_SEARCH",
      reason: "count matching processes",
      hypothesisId: "h-1",
      objective: "establish how many hosts ran the process",
      concepts: ["process creation"],
      groupBy: ["host | delete"],
      desiredTimeRangeSeconds: 3600,
    })
    assert.equal(result.ok, false)
    if (result.ok) return
    assert.ok(
      result.violations.some((violation) => violation.code === "invalid-identifier"),
      `expected invalid-identifier, got ${result.violations.map((v) => v.code).join(", ")}`,
    )
  })
})

describe("the guard refuses an intent whose identifiers are syntax", () => {
  const guard = new QueryGuard()

  it("DENIES a groupBy that is not a bare field identifier", () => {
    const decision = guard.evaluate(
      candidateFor(),
      intentFor({ groupBy: ["host | delete"], requiredFields: ["host_name"] }),
      BUDGET,
      ENVIRONMENT,
    )
    assert.equal(decision.status, "DENY")
    assert.ok(decision.reasons.some((reason) => reason.code === "invalid-identifier"))
  })

  it("does not reject a legitimate entity field or a colon-bearing sourcetype", () => {
    const decision = guard.evaluate(
      candidateFor(),
      intentFor({
        indexes: ["endpoint"],
        sourcetypes: ["acme:process"],
        groupBy: ["host_name"],
        requiredFields: ["host_name", "process_name"],
        entities: [{ field: "process.name", value: "cmd.exe" }],
      }),
      BUDGET,
      ENVIRONMENT,
    )
    assert.ok(
      !decision.reasons.some((reason) => reason.code === "invalid-identifier"),
      `legitimate identifiers were refused: ${decision.reasons.map((r) => r.code).join(", ")}`,
    )
  })

  it("keeps the index-wildcard code when an all-index intent is refused", () => {
    const decision = guard.evaluate(
      candidateFor({ spl: `search index=* ${renderWindow(WINDOW)} | stats count` }),
      intentFor({ indexes: ["*"] }),
      BUDGET,
      ENVIRONMENT,
    )
    assert.equal(decision.status, "DENY")
    assert.ok(decision.reasons.some((reason) => reason.code === "index-wildcard"))
  })
})

describe("the guard refuses commands that write, exfiltrate, or execute", () => {
  const guard = new QueryGuard()

  it("DENIES a pipeline carrying `delete`", () => {
    const decision = guard.evaluate(
      candidateFor({
        spl: `search index=endpoint sourcetype=acme:process ${renderWindow(WINDOW)} | stats count | delete`,
      }),
      intentFor(),
      BUDGET,
      ENVIRONMENT,
    )
    assert.equal(decision.status, "DENY")
    assert.ok(decision.reasons.some((reason) => reason.code === "forbidden-command"))
  })

  it("does not flag the word `delete` inside a quoted value", () => {
    const decision = guard.evaluate(
      candidateFor({
        spl:
          `search index=endpoint sourcetype=acme:process status="delete" ${renderWindow(WINDOW)} ` +
          `| stats count`,
      }),
      intentFor(),
      BUDGET,
      ENVIRONMENT,
    )
    assert.ok(
      !decision.reasons.some((reason) => reason.code === "forbidden-command"),
      "a quoted value is data, not a command position",
    )
  })

  it("does not flag an ordinary stats query", () => {
    const decision = guard.evaluate(candidateFor(), intentFor(), BUDGET, ENVIRONMENT)
    assert.ok(!decision.reasons.some((reason) => reason.code === "forbidden-command"))
  })
})
