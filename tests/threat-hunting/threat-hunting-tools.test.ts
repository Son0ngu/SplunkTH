/**
 * GUARD-01: the model-facing tools, and the guard they did not consult.
 *
 * WHAT THIS FILE IS DEFENDING AGAINST
 *
 * The eight tools in `register-threat-hunting-tools.ts` are the surface a model
 * is given. Three of them run searches, and until GUARD-01 was fixed all three
 * built a `GuardedSearch` with the literal `"ALLOW"` without ever calling
 * `QueryGuard.evaluate` — so on that path `index=*` reached the provider with no
 * guard having looked at it, and the file's own comments asserted the opposite
 * ("there is no unguarded path even for costing"). The module had no test file,
 * which is why the literal and the comments could drift apart unnoticed.
 *
 * The load-bearing assertions here are therefore not "the tool returns rows":
 *
 *   **The guard is handed the query that actually runs.** A `RecordingGuard`
 *   captures the candidate it was given, and the test compares that SPL against
 *   the SPL the provider executed. If someone deletes the `evaluate` call, the
 *   recording is empty and this fails — which is the regression that matters,
 *   because every other assertion here would still pass.
 *
 *   **A refused query does not run.** `splunk.executedSearches.length === 0` is
 *   the assertion, not "it threw" — a refusal that still executed would satisfy
 *   the second and not the first.
 *
 *   **`admitSearch` is the only constructor.** A source scan counts
 *   `guardedSearch(` in the module and requires exactly one, inside
 *   `admitSearch`. A new tool that reaches for the literal `"ALLOW"` again
 *   fails here rather than in production.
 *
 *   **An empty index list is refused before a query exists.** `[].join(...)` is
 *   `""`, so a missing `indexes` composes `search index= | stats count` — which
 *   names no index and therefore searches every readable one, and which the
 *   guard's `all-indexes-not-allowed` check does NOT catch, because the term is
 *   present and merely empty.
 */

import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { describe, it } from "node:test"

import {
  createThreatHuntingTools,
  GuardedQueryRefused,
} from "../../src/threat-hunting/tools/register-threat-hunting-tools.ts"
import type { ThreatHuntingToolDeps } from "../../src/threat-hunting/tools/register-threat-hunting-tools.ts"
import { FakeKnowledgeProvider } from "../../src/threat-hunting/knowledge/fake-knowledge-provider.ts"
import { FakeSplunkProvider } from "../../src/threat-hunting/splunk/fake-splunk-provider.ts"
import type {
  AggregateSearchResult,
  EvidenceSearchResult,
  GuardedSearch,
  SearchOutcome,
} from "../../src/threat-hunting/splunk/splunk-provider.ts"
import { QueryGuard } from "../../src/threat-hunting/planning/query-guard.ts"
import type {
  GuardDecision,
  QueryBudget,
  QueryIntent,
  SPLCandidate,
} from "../../src/threat-hunting/types/query.ts"
import type { SplunkEnvironmentProfile } from "../../src/threat-hunting/types/telemetry.ts"
import type { JsonValue } from "../../src/types/json.ts"

const TOOL_NAMES = [
  "knowledge_lookup",
  "discover_telemetry",
  "profile_fields",
  "estimate_search",
  "run_aggregate_search",
  "run_evidence_search",
  "get_existing_detection",
  "run_hunt",
] as const

const SEARCH_TOOLS = ["estimate_search", "run_aggregate_search", "run_evidence_search"] as const

/** A guard that records what it was asked to judge, then behaves normally. */
class RecordingGuard extends QueryGuard {
  readonly seen: { spl: string; stage: string; indexes: readonly string[] }[] = []

  override evaluate(
    candidate: SPLCandidate,
    intent: QueryIntent,
    budget: QueryBudget,
    environment: SplunkEnvironmentProfile,
  ): GuardDecision {
    this.seen.push({ spl: candidate.spl, stage: intent.stage, indexes: intent.indexes })
    return super.evaluate(candidate, intent, budget, environment)
  }
}

interface ToolHandle {
  descriptor: { execute: (input: JsonValue) => Promise<{ kind: string; text: string }> }
  permission: { deriveFacts: (input: JsonValue) => Promise<unknown> }
}

interface Harness {
  splunk: FakeSplunkProvider
  guard: RecordingGuard
  tool: (name: string) => ToolHandle
}

/**
 * The provider is injectable so a test can hold the RUN fixed and vary only what
 * the run REPORTED — which is the whole of TW-08's subject. Every existing caller
 * takes the default.
 */
function harness(splunk: FakeSplunkProvider = new FakeSplunkProvider()): Harness {
  const guard = new RecordingGuard()
  const deps: ThreatHuntingToolDeps = {
    knowledge: new FakeKnowledgeProvider(),
    splunk,
    guard,
  }
  const tools = createThreatHuntingTools(deps)
  return {
    splunk,
    guard,
    tool: (name) => {
      const found = tools.find((candidate) => candidate.descriptor.name === name)
      assert.ok(found !== undefined, `tool \`${name}\` is not registered`)
      return found as unknown as ToolHandle
    },
  }
}

describe("GUARD-01 — the tool surface", () => {
  it("registers exactly the eight typed tools", () => {
    const tools = createThreatHuntingTools({
      knowledge: new FakeKnowledgeProvider(),
      splunk: new FakeSplunkProvider(),
    })
    assert.deepEqual(
      tools.map((tool) => tool.descriptor.name),
      [...TOOL_NAMES],
    )
  })

  it("gives no tool a field in which SPL could be passed", () => {
    // §17's rule is about the SURFACE, not about any one tool's implementation:
    // a single property named `spl` would make the guard optional for whoever
    // held it. The scan is over property names, so a new tool is covered by
    // construction rather than by being remembered.
    const tools = createThreatHuntingTools({
      knowledge: new FakeKnowledgeProvider(),
      splunk: new FakeSplunkProvider(),
    })
    for (const tool of tools) {
      const schema = tool.descriptor.inputSchema as { properties?: Record<string, unknown> }
      for (const property of Object.keys(schema.properties ?? {})) {
        assert.doesNotMatch(
          property,
          /^(spl|query|search_query|splunk_search|raw_query)$/i,
          `tool \`${tool.descriptor.name}\` exposes a property named \`${property}\``,
        )
      }
    }
  })
})

describe("GUARD-01 — the guard is consulted on every search path", () => {
  it("hands the guard the very SPL the provider then executes", async () => {
    const h = harness()
    await h.tool("run_aggregate_search").descriptor.execute({
      indexes: ["endpoint"],
      lookbackSeconds: 3600,
      groupBy: ["host_name"],
    })

    assert.equal(h.guard.seen.length, 1, "QueryGuard.evaluate was not called")
    assert.equal(h.splunk.executedSearches.length, 1, "the search did not run")
    assert.equal(
      h.guard.seen[0]?.spl,
      h.splunk.executedSearches[0]?.spl,
      "the guard judged a different query from the one that ran",
    )
  })

  it("records a guard status that came from the guard, not from a literal", async () => {
    const h = harness()
    await h.tool("run_aggregate_search").descriptor.execute({
      indexes: ["endpoint"],
      lookbackSeconds: 3600,
    })
    assert.equal(h.splunk.executedSearches[0]?.guardStatus, "ALLOW")
  })

  it("refuses index=* on all three search tools, and nothing runs", async () => {
    for (const name of SEARCH_TOOLS) {
      const h = harness()
      await assert.rejects(
        () =>
          h.tool(name).descriptor.execute({
            indexes: ["*"],
            lookbackSeconds: 3600,
          }),
        (error: unknown) => {
          assert.ok(error instanceof GuardedQueryRefused, `${name} did not refuse index=*`)
          assert.ok(
            error.codes.includes("index-wildcard"),
            `${name} refused for the wrong reason: ${error.codes.join(", ")}`,
          )
          return true
        },
        `${name} accepted index=*`,
      )
      assert.equal(
        h.splunk.executedSearches.length,
        0,
        `${name} refused the query but ran it anyway`,
      )
    }
  })

  it("refuses a lookback beyond the budget", async () => {
    const h = harness()
    // DEFAULT_HUNT_BUDGET allows 30 days; ask for 90.
    await assert.rejects(
      () =>
        h.tool("run_aggregate_search").descriptor.execute({
          indexes: ["endpoint"],
          lookbackSeconds: 90 * 24 * 60 * 60,
        }),
      (error: unknown) => {
        assert.ok(error instanceof GuardedQueryRefused)
        assert.ok(error.codes.includes("time-range-exceeds-budget"))
        return true
      },
    )
    assert.equal(h.splunk.executedSearches.length, 0)
  })

  it("refuses a raw-event request above maxRawEvents", async () => {
    const h = harness()
    // DEFAULT_HUNT_BUDGET.maxRawEvents is 20.
    await assert.rejects(
      () =>
        h.tool("run_evidence_search").descriptor.execute({
          indexes: ["endpoint"],
          lookbackSeconds: 3600,
          maxEvents: 25,
        }),
      (error: unknown) => {
        assert.ok(error instanceof GuardedQueryRefused)
        assert.ok(error.codes.includes("too-many-raw-events"))
        return true
      },
    )
    assert.equal(h.splunk.executedSearches.length, 0)
  })

  it("runs the guard's rewrite when the guard rewrites", async () => {
    const h = harness()
    // 15 exceeds maxEvidenceSamples (10) but not maxRawEvents (20): the guard's
    // answer is a rewrite rather than a refusal, and the tool must run the
    // REWRITE — the same choice `HuntOrchestrator.execute` makes.
    await h.tool("run_evidence_search").descriptor.execute({
      indexes: ["endpoint"],
      lookbackSeconds: 3600,
      maxEvents: 15,
    })
    const executed = h.splunk.executedSearches[0]
    assert.ok(executed !== undefined)
    assert.equal(executed.guardStatus, "REWRITE_REQUIRED")
    assert.match(executed.spl, /\|\s*head\s+10\b/, "the rewritten SPL was not the one executed")
  })

  it("judges an evidence search at the EVIDENCE stage", async () => {
    const h = harness()
    await h.tool("run_evidence_search").descriptor.execute({
      indexes: ["endpoint"],
      lookbackSeconds: 3600,
      maxEvents: 5,
    })
    assert.equal(h.guard.seen[0]?.stage, "EVIDENCE")
  })
})

describe("GUARD-01 — input hygiene", () => {
  it("refuses an empty index list rather than composing `search index=`", async () => {
    for (const name of SEARCH_TOOLS) {
      const h = harness()
      await assert.rejects(
        () => h.tool(name).descriptor.execute({ indexes: [], lookbackSeconds: 3600 }),
        /requires at least one index/,
        `${name} accepted an empty index list`,
      )
      assert.equal(h.splunk.executedSearches.length, 0)
    }
  })

  it("still declares the caller's scope to the permission layer", async () => {
    const h = harness()
    const facts = (await h.tool("run_aggregate_search").permission.deriveFacts({
      indexes: ["endpoint"],
      lookbackSeconds: 3600,
    })) as { resources: { operation: string; indexes: readonly string[] }[] }
    assert.equal(facts.resources[0]?.operation, "aggregate")
    assert.deepEqual(facts.resources[0]?.indexes, ["endpoint"])
  })

  it("declares an empty index list to policy as `*`, not as nothing", async () => {
    // Honest reporting rather than a hole: policy is told the request is
    // unscoped, so a profile that denies `*` denies it. The guard is the second
    // control, and the tools refuse this before either sees a query.
    const h = harness()
    const facts = (await h.tool("run_aggregate_search").permission.deriveFacts({
      indexes: [],
      lookbackSeconds: 3600,
    })) as { resources: { indexes: readonly string[] }[] }
    assert.deepEqual(facts.resources[0]?.indexes, ["*"])
  })
})

// ── TW-08: the run's own outcome on the model-facing surface ────────────────

/**
 * A provider whose RUN is unchanged and whose REPORTED outcome is fixed.
 *
 * The assertion below cannot be made with the default fake: that one derives
 * `outcome` from the rows it found, so a tool that hardcoded a value, or dropped
 * the field and left the counts to speak, would look identical to one that
 * propagated it honestly. Forcing `search-failed` over an otherwise ordinary run
 * separates the two, because no row count can produce that value.
 */
class ReportingSplunk extends FakeSplunkProvider {
  readonly #outcome: SearchOutcome

  constructor(outcome: SearchOutcome) {
    super()
    this.#outcome = outcome
  }

  override async runAggregateSearch(search: GuardedSearch): Promise<AggregateSearchResult> {
    const result = await super.runAggregateSearch(search)
    return { ...result, meta: { ...result.meta, outcome: this.#outcome } }
  }

  override async runEvidenceSearch(search: GuardedSearch): Promise<EvidenceSearchResult> {
    const result = await super.runEvidenceSearch(search)
    return { ...result, meta: { ...result.meta, outcome: this.#outcome } }
  }
}

/** Every value of the union, so a seventh cannot be added without a decision. */
const OUTCOME_VOCABULARY: readonly SearchOutcome[] = [
  "complete",
  "no-data",
  "partial",
  "search-failed",
  "insufficient-environment",
  "unknown",
]

/** The tool's own return value, as the model receives it. */
async function outcomeOf(handle: ToolHandle, input: JsonValue): Promise<unknown> {
  const result = await handle.descriptor.execute(input)
  return (JSON.parse(result.text) as Record<string, unknown>)["outcome"]
}

const AGGREGATE_INPUT: JsonValue = {
  indexes: ["endpoint"],
  lookbackSeconds: 3600,
  groupBy: ["host_name"],
}
const EVIDENCE_INPUT: JsonValue = { indexes: ["endpoint"], lookbackSeconds: 3600, maxEvents: 5 }

describe("TW-08 — the run's outcome reaches the model, not only its counts", () => {
  it("returns an outcome from the vocabulary on BOTH search tools", async () => {
    // The surface defect §28's whole vocabulary exists to prevent: `totalEvents`
    // is a number, and a model handed `0` cannot tell a search that failed from
    // an estate that was quiet. Both tools now carry the sentence that says what
    // the number is a number OF.
    const h = harness()
    const aggregate = await outcomeOf(h.tool("run_aggregate_search"), AGGREGATE_INPUT)
    const evidence = await outcomeOf(h.tool("run_evidence_search"), EVIDENCE_INPUT)

    assert.ok(
      OUTCOME_VOCABULARY.includes(aggregate as SearchOutcome),
      `run_aggregate_search returned \`${String(aggregate)}\`, which is not in the vocabulary`,
    )
    assert.ok(
      OUTCOME_VOCABULARY.includes(evidence as SearchOutcome),
      `run_evidence_search returned \`${String(evidence)}\`, which is not in the vocabulary`,
    )
  })

  it("reports a run that did not happen as its own outcome, over an empty row set", async () => {
    // The two payloads below are numerically IDENTICAL to a quiet estate's, and
    // mean the opposite thing. That is the assertion: the counts cannot carry
    // the distinction, so the field must.
    const h = harness(new ReportingSplunk("search-failed"))

    const aggregate = (await h.tool("run_aggregate_search").descriptor.execute(
      AGGREGATE_INPUT,
    )) as { text: string }
    const aggregatePayload = JSON.parse(aggregate.text) as Record<string, unknown>
    assert.equal(aggregatePayload["totalEvents"], 0)
    assert.equal(aggregatePayload["outcome"], "search-failed")

    const evidence = (await h.tool("run_evidence_search").descriptor.execute(
      EVIDENCE_INPUT,
    )) as { text: string }
    const evidencePayload = JSON.parse(evidence.text) as Record<string, unknown>
    assert.deepEqual(evidencePayload["events"], [])
    assert.equal(evidencePayload["outcome"], "search-failed")
  })
})

describe("GUARD-01 — the structural regression", () => {
  it("constructs a GuardedSearch in exactly one place, through the guard", () => {
    const source = readFileSync(
      new URL(
        "../../src/threat-hunting/tools/register-threat-hunting-tools.ts",
        import.meta.url,
      ),
      "utf8",
    )
    const calls = source.match(/\bguardedSearch\s*\(/g) ?? []
    assert.equal(
      calls.length,
      1,
      `guardedSearch is called ${calls.length} times; it must be called once, inside admitSearch`,
    )
    // And the single call must sit AFTER a guard evaluation, inside the function
    // that admits. A count alone would pass if the one call were the unguarded
    // one; the ordering is what makes this the regression that matters.
    const admitAt = source.indexOf("function admitSearch(")
    const evaluateAt = source.indexOf(".evaluate(", admitAt)
    const constructAt = source.indexOf("guardedSearch(", admitAt)
    assert.ok(admitAt >= 0, "admitSearch is gone")
    assert.ok(
      evaluateAt > admitAt && evaluateAt < constructAt,
      "the only guardedSearch call is not preceded by a QueryGuard.evaluate call",
    )
  })
})
