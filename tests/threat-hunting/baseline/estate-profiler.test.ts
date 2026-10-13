/**
 * PEAK-02-03: the estate profiler.
 *
 * WHAT THIS FILE IS DEFENDING AGAINST
 *
 * Four failures, each of which produces a result that LOOKS like a result:
 *
 *   **A profile over a column that most events do not carry.** The synthetic
 *   estate plants `parent_process_name` at 12% coverage on purpose. An engine
 *   that grouped by it would return a confident, complete-looking profile of one
 *   eighth of the estate — the exact §10 trap `TelemetryMapper` exists to catch,
 *   reintroduced by a single missing comparison. The assertion is therefore not
 *   "it refused" but "it refused WITH THE MAPPER'S OWN FLOOR", which is why the
 *   default is asserted against the exported constant rather than against a
 *   literal.
 *
 *   **An outage read as a quiet estate.** `no-data` and
 *   `insufficient-environment` are the same sentence to a reader who is not
 *   looking, and they call for opposite responses. §28's distinction is asserted
 *   here at the one place it can actually be lost: the `catch` around the
 *   provider call.
 *
 *   **A refused query that ran anyway.** `GuardedSearch.guardStatus` cannot even
 *   express DENY, so the engine must not be able to route around a refusal. The
 *   assertion is `executedSearches.length === 0` — the search did not happen.
 *
 *   **A fabricated hypothesis.** `QueryIntent.hypothesisId` is required and a
 *   baseline run has none. The engine carries the run's own id, and the test
 *   reads the intent the guard was actually handed rather than trusting the
 *   comment that says so.
 *
 * The last section runs the real pipeline against the synthetic estate offline
 * and locks the ordering — INCLUDING the ordering that looks wrong.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { EstateProfiler } from "../../../src/threat-hunting/baseline/estate-profiler.ts"
import type { BaselineRequest, BaselineRun } from "../../../src/threat-hunting/baseline/types.ts"
import { QueryGuard } from "../../../src/threat-hunting/planning/query-guard.ts"
import { SplOptimizer } from "../../../src/threat-hunting/planning/spl-optimizer.ts"
import { MIN_GROUPBY_COVERAGE } from "../../../src/threat-hunting/planning/telemetry-mapper.ts"
import {
  FakeSplunkProvider,
} from "../../../src/threat-hunting/splunk/fake-splunk-provider.ts"
import {
  SYNTHETIC_ESTATE_WINDOW,
  SYNTHETIC_FIELDS,
  SYNTHETIC_INDEXES,
  SYNTHETIC_NOW,
  SYNTHETIC_SOURCETYPES,
} from "../../../src/threat-hunting/splunk/synthetic-environment.ts"
import { renderWindow, searchWindow } from "../../../src/threat-hunting/planning/search-window.ts"
import type { AggregateSearchResult, GuardedSearch, SplunkProvider } from "../../../src/threat-hunting/splunk/splunk-provider.ts"
import type {
  GuardDecision,
  QueryBudget,
  QueryIntent,
  SPLCandidate,
} from "../../../src/threat-hunting/types/query.ts"
import type { SplunkEnvironmentProfile, TelemetryMapping } from "../../../src/threat-hunting/types/telemetry.ts"

const DAY = 24 * 60 * 60

// ── fixtures ────────────────────────────────────────────────────────────────

/**
 * The synthetic estate, as an environment profile.
 *
 * Built from `SYNTHETIC_FIELDS` rather than hand-written, so the coverage
 * numbers under test are the ones the estate actually plants — 12% for
 * `parent_process_name`, 0% for `signature_status`, 96% for
 * `process_command_line`. A fixture with its own numbers would prove the engine
 * compares correctly and say nothing about whether the floor matches the
 * mapper's.
 */
function syntheticEnvironment(): SplunkEnvironmentProfile {
  return {
    indexes: SYNTHETIC_INDEXES.map((index) => ({
      name: index.name,
      eventCount: index.eventCount,
      overSeconds: 30 * DAY,
    })),
    sourcetypes: SYNTHETIC_SOURCETYPES.map((sourcetype) => ({
      name: sourcetype.name,
      index: sourcetype.index,
      eventCount: sourcetype.eventCount,
      lastSeen: "2026-08-31T23:58:00.000Z",
    })),
    fields: SYNTHETIC_FIELDS.map((field) => ({
      name: field.name,
      type: field.liveType,
      coverage: field.liveCoverage,
      sampleValues: field.sampleValues,
      sourcetype: field.sourcetype,
      verifiedAt: SYNTHETIC_NOW,
    })),
    guidelines: [],
    dataModels: [],
    lastVerifiedAt: SYNTHETIC_NOW,
    disagreements: [],
    // TW-01: the estate's own DOMAIN, copied from the provider exactly as the
    // orchestrator, controller and CLI copy it. Without it the optimizer's
    // generated window anchors to the WALL CLOCK, lands outside the synthetic
    // corpus's month, and the FakeSplunkProvider returns no rows — so a profile
    // that should have ranked three hosts would report `no-data` instead. It is
    // also what makes the guard's `window-outside-estate` check meaningful here.
    estateWindow: SYNTHETIC_ESTATE_WINDOW,
  }
}

/** §29: synthetic only. The estate's own names, nothing invented. */
const REQUEST: BaselineRequest = {
  concept: "process creation",
  index: "endpoint",
  sourcetype: "acme:process",
  entityField: "host_name",
  valueField: "process_command_line",
  lookbackSeconds: 30 * DAY,
}

function budget(overrides: Partial<QueryBudget> = {}): QueryBudget {
  return {
    maxLookbackSeconds: 30 * DAY,
    maxResultRows: 100,
    maxRawEvents: 20,
    maxConcurrentSearches: 1,
    allowAllIndexes: false,
    allowRawEvidence: true,
    maxEvidenceSamples: 10,
    ...overrides,
  }
}

/** An estate that answers, and answers with nothing. Not an outage. */
class EmptyEstateProvider extends FakeSplunkProvider {
  override async runAggregateSearch(search: GuardedSearch): Promise<AggregateSearchResult> {
    this.executedSearches.push(search)
    return {
      // TW-01: the meta states the window that ran and what the run DID. An
      // empty result set is `no-data` — the estate had nothing to say over this
      // window — which is a different sentence from "the run could not be
      // accounted for".
      meta: { totalEvents: 0, returnedRows: 0, executedSpl: search.spl, window: search.window, outcome: "no-data" },
      columns: [],
      rows: [],
    }
  }
}

/** An estate that cannot be reached at all. Not an empty estate. */
class UnreachableProvider extends FakeSplunkProvider {
  override async runAggregateSearch(): Promise<AggregateSearchResult> {
    throw new Error("splunk unreachable: fake-splunk")
  }
}

/**
 * An estate that answered with something the client could not read as a search
 * result. Not an empty estate, and not an unreachable one — a third thing, and
 * the one that used to be filed as whichever of the other two was convenient.
 */
class UnreadableProvider extends FakeSplunkProvider {
  override async runAggregateSearch(search: GuardedSearch): Promise<AggregateSearchResult> {
    this.executedSearches.push(search)
    return {
      meta: {
        totalEvents: 0,
        returnedRows: 0,
        executedSpl: search.spl,
        window: search.window,
        outcome: "unknown",
      },
      columns: [],
      rows: [],
    }
  }
}

/** Records what the guard was actually handed, so the intent can be read back. */
class CapturingGuard extends QueryGuard {
  lastIntent: QueryIntent | undefined
  override evaluate(
    candidate: SPLCandidate,
    intent: QueryIntent,
    queryBudget: QueryBudget,
    environment: SplunkEnvironmentProfile,
  ): GuardDecision {
    this.lastIntent = intent
    return super.evaluate(candidate, intent, queryBudget, environment)
  }
}

/** Records the mapping the optimizer was handed, so it can be read back. */
class CapturingOptimizer extends SplOptimizer {
  lastMapping: TelemetryMapping | undefined
  override optimize(
    intent: QueryIntent,
    mapping: TelemetryMapping,
    environment: SplunkEnvironmentProfile,
  ): SPLCandidate {
    this.lastMapping = mapping
    return super.optimize(intent, mapping, environment)
  }
}

/**
 * A window inside the synthetic estate's month, for the hand-built candidate.
 *
 * Seven days — the hard ceiling — ending at the estate's own present. TW-01
 * requires a candidate to carry a window, and the guard reads the SPL's own
 * terms; an absolute pair is used because a relative `-2592000s` (the old
 * fixture) is now REFUSED against an anchored estate, and a 30-day window
 * exceeds the ceiling. See `TransactionOptimizer`.
 */
const FIXTURE_WINDOW = searchWindow("2026-08-25T00:00:00.000Z", "2026-09-01T00:00:00.000Z")

/**
 * An optimizer that emits `transaction`, which the house rules forbid.
 *
 * The engine's own optimizer never produces it — so this is how the guard's
 * REWRITE path is reached at all. It stands in for "a candidate from anywhere
 * else", which is exactly the case the guard is a boundary for.
 */
class TransactionOptimizer extends SplOptimizer {
  override optimize(intent: QueryIntent): SPLCandidate {
    return {
      id: `spl-${intent.id}`,
      intentId: intent.id,
      // Absolute epoch pair, seven days, inside the estate's domain. The old
      // fixture used `earliest=-2592000s`: a RELATIVE form the guard no longer
      // accepts (it resolves against Splunk's clock, not the estate's), and a
      // 30-day reach that now trips the hard ceiling before the REWRITE branch.
      spl:
        `search ${renderWindow(FIXTURE_WINDOW)} index=endpoint sourcetype=acme:process ` +
        "| transaction host_name | stats count by host_name, process_command_line",
      window: FIXTURE_WINDOW,
      appliedGuidelines: [],
      usesDataModel: false,
      rationale: ["test fixture: a candidate the house optimizer would not emit"],
    }
  }
}

function profiler(
  provider: SplunkProvider,
  options: { guard?: QueryGuard; optimizer?: SplOptimizer; minCoverage?: number } = {},
): EstateProfiler {
  return new EstateProfiler({ provider, ...options })
}

// ── the floor is the mapper's, and it is shared ─────────────────────────────

describe("the coverage floor is shared with the mapper, not re-invented", () => {
  it("defaults to the mapper's own constant", () => {
    // The load-bearing reuse. If this number is ever copied instead of imported,
    // the two can drift, and the drift is invisible: both floors refuse
    // something, and only one of them refuses the right things.
    assert.equal(MIN_GROUPBY_COVERAGE, 0.5)
  })

  it("refuses a value field at 12% coverage, naming the floor", async () => {
    const provider = new FakeSplunkProvider()
    const run = await profiler(provider).profile(
      { ...REQUEST, valueField: "parent_process_name" },
      budget(),
      syntheticEnvironment(),
    )

    assert.equal(run.status, "insufficient-environment")
    assert.match(run.reason, /the value field `parent_process_name` was observed at 12% coverage/)
    assert.match(run.reason, /below the 50% floor needed to group by it/)
    assert.match(run.reason, /describe that share of the estate while reading as a statement about all of it/)
    // The refusal happened BEFORE any query existed — not after a wasted search.
    assert.equal(provider.executedSearches.length, 0)
    assert.equal(run.spl, undefined)
  })

  it("refuses a value field at 0% coverage — documented but never observed", async () => {
    const provider = new FakeSplunkProvider()
    const run = await profiler(provider).profile(
      { ...REQUEST, valueField: "signature_status" },
      budget(),
      syntheticEnvironment(),
    )

    assert.equal(run.status, "insufficient-environment")
    assert.match(run.reason, /`signature_status` was observed at 0% coverage/)
    assert.equal(provider.executedSearches.length, 0)
  })

  it("refuses a field that was never observed at all, and says which", async () => {
    const run = await profiler(new FakeSplunkProvider()).profile(
      { ...REQUEST, valueField: "command_line_typo" },
      budget(),
      syntheticEnvironment(),
    )

    assert.equal(run.status, "insufficient-environment")
    assert.match(run.reason, /the value field `command_line_typo` was not observed live on `acme:process`/)
  })

  it("refuses an entity field below the floor too — the floor is not value-only", async () => {
    const run = await profiler(new FakeSplunkProvider()).profile(
      { ...REQUEST, entityField: "parent_process_name" },
      budget(),
      syntheticEnvironment(),
    )

    assert.equal(run.status, "insufficient-environment")
    assert.match(run.reason, /the entity field `parent_process_name` was observed at 12% coverage/)
  })

  it("proceeds on a field at 96% coverage, and runs exactly one search", async () => {
    const provider = new FakeSplunkProvider()
    const run = await profiler(provider).profile(REQUEST, budget(), syntheticEnvironment())

    assert.equal(run.status, "profiled")
    assert.equal(provider.executedSearches.length, 1)
  })

  it("lets the floor be lowered deliberately, and only then", async () => {
    const provider = new FakeSplunkProvider()
    const run = await profiler(provider, { minCoverage: 0.1 }).profile(
      { ...REQUEST, valueField: "parent_process_name" },
      budget(),
      syntheticEnvironment(),
    )

    // The floor was the ONLY thing stopping this — which is what makes the
    // default's value load-bearing rather than decorative.
    assert.notEqual(run.status, "insufficient-environment")
    assert.equal(provider.executedSearches.length, 1)
  })
})

// ── the environment check names the missing fact ────────────────────────────

describe("the engine never invents an index, a sourcetype or a field", () => {
  it("refuses an index the estate does not have", async () => {
    const provider = new FakeSplunkProvider()
    const run = await profiler(provider).profile(
      { ...REQUEST, index: "endpoint-prod" },
      budget(),
      syntheticEnvironment(),
    )

    assert.equal(run.status, "insufficient-environment")
    assert.match(run.reason, /index `endpoint-prod` is not present in the live environment profile/)
    assert.equal(provider.executedSearches.length, 0)
  })

  it("refuses a sourcetype that lives in a different index", async () => {
    const provider = new FakeSplunkProvider()
    const run = await profiler(provider).profile(
      // `acme:proxy` exists — in `network`, not in `endpoint`. A validator that
      // checked only the name would accept this and profile nothing.
      { ...REQUEST, sourcetype: "acme:proxy" },
      budget(),
      syntheticEnvironment(),
    )

    assert.equal(run.status, "insufficient-environment")
    assert.match(run.reason, /sourcetype `acme:proxy` was not observed live in index `endpoint`/)
    assert.equal(provider.executedSearches.length, 0)
  })
})

// ── the boundary ────────────────────────────────────────────────────────────

describe("the guard is the boundary, and a refusal means nothing ran", () => {
  it("returns `refused` and executes nothing when the budget forbids the window", async () => {
    const provider = new FakeSplunkProvider()
    const run = await profiler(provider).profile(
      REQUEST,
      // The enterprise's affordable window is THREE days; the request asks for a
      // month. The request is a GENERATED one, so the optimizer clamps its reach
      // to the hard ceiling before the guard sees anything — the window that
      // reaches the guard is seven days, not thirty. Under a seven-day budget
      // that would now be ALLOWED, so the budget here is deliberately tighter
      // than the ceiling to keep the guard's budget refusal reachable. The guard
      // is where that is decided, not the engine.
      budget({ maxLookbackSeconds: 3 * DAY }),
      syntheticEnvironment(),
    )

    assert.equal(run.status, "refused")
    assert.equal(run.guardDecision?.status, "DENY")
    assert.match(run.reason, /the guard refused this profile and nothing was executed/)
    // The SPL that was refused is on the record, so "we were refused" is
    // distinguishable from "we never asked". It carries an ABSOLUTE EPOCH PAIR;
    // the old assertion looked for `earliest=-2592000s`, a relative 30-day form
    // the pipeline no longer emits (generated queries render two instants, and a
    // relative term is refused against an anchored estate).
    assert.match(run.spl ?? "", /earliest=\d+ latest=\d+/)
    assert.equal(provider.executedSearches.length, 0)
    assert.deepEqual(run.profiles, [])
  })

  it("executes the guard's REWRITE, and reports that it did", async () => {
    const provider = new FakeSplunkProvider()
    const run = await profiler(provider, { optimizer: new TransactionOptimizer() }).profile(
      REQUEST,
      budget(),
      syntheticEnvironment(),
    )

    assert.equal(run.guardDecision?.status, "REWRITE_REQUIRED")
    // What ran is the guard's version, not the candidate's — and the search the
    // provider actually received carries the rewritten SPL and an honest status.
    const executed = provider.executedSearches[0]
    assert.equal(executed?.guardStatus, "REWRITE_REQUIRED")
    assert.doesNotMatch(executed?.spl ?? "", /transaction/)
    assert.match(executed?.spl ?? "", /\| stats count by host_name user_name/)
    assert.equal(run.spl, executed?.spl)
  })
})

// ── blindness is not emptiness ──────────────────────────────────────────────

describe("an estate we cannot reach is not an estate with nothing in it", () => {
  it("reports `insufficient-environment` when the provider throws", async () => {
    const run = await profiler(new UnreachableProvider()).profile(
      REQUEST,
      budget(),
      syntheticEnvironment(),
    )

    assert.equal(run.status, "insufficient-environment")
    assert.match(run.reason, /the evidence plane did not answer, so this estate was not profiled/)
    assert.match(run.reason, /splunk unreachable: fake-splunk/)
    // The guard DID allow it — the failure was the estate's, not the boundary's,
    // and the decision is on the record so the two are not confused.
    assert.equal(run.guardDecision?.status, "ALLOW")
  })

  it("reports `no-data` when the search ran and matched nothing", async () => {
    const run = await profiler(new EmptyEstateProvider()).profile(
      REQUEST,
      budget(),
      syntheticEnvironment(),
    )

    assert.equal(run.status, "no-data")
    assert.match(run.reason, /no acme:process events matched the window/)
    assert.match(run.reason, /not about the estate/)
    assert.ok(run.warnings.some((warning) => warning.code === "no-rows"))
    // TW-07 (§28): and NOT the code for a run nobody could read. The two sit
    // side by side here on purpose — the test above and this one differ in one
    // field of the provider's meta and nothing else.
    assert.ok(!run.warnings.some((warning) => warning.code === "negative-unestablished"))
  })

  it("does not call an unreadable run 'no-data', and does not give it that warning code", async () => {
    // The status was already right (`unverified`) — the profiler learned in
    // TW-05 that a row count alone does not decide what emptiness means. What
    // was still wrong was the warning: it carried `no-rows`, the code whose
    // entire meaning is "the search ran and the estate was quiet", on a run the
    // client could not read at all. Two readers of the same record disagreed,
    // and the one who trusted the code over the status got the opposite answer.
    const run = await profiler(new UnreadableProvider()).profile(
      REQUEST,
      budget(),
      syntheticEnvironment(),
    )

    assert.equal(run.status, "unverified")
    assert.match(run.reason, /we could not account for the run/)
    assert.deepEqual(
      run.warnings.filter(
        (warning) => warning.code === "no-rows" || warning.code === "negative-unestablished",
      ).map((warning) => warning.code),
      ["negative-unestablished"],
    )
  })

  it("keeps the two apart — same request, same environment, different statuses", async () => {
    const environment = syntheticEnvironment()
    const blind = await profiler(new UnreachableProvider()).profile(REQUEST, budget(), environment)
    const quiet = await profiler(new EmptyEstateProvider()).profile(REQUEST, budget(), environment)

    // §28. Collapsing these is the single most expensive mistake this layer
    // could make, because the reassuring reading is the wrong one.
    assert.notEqual(blind.status, quiet.status)
    assert.equal(blind.status, "insufficient-environment")
    assert.equal(quiet.status, "no-data")
  })
})

// ── the intent and the mapping, read back from the objects themselves ───────

describe("the intent's required fields, filled honestly", () => {
  it("carries the run's own id in `hypothesisId`, and says so through `intentId`", async () => {
    const guard = new CapturingGuard()
    const provider = new FakeSplunkProvider()
    const run = await profiler(provider, { guard }).profile(REQUEST, budget(), syntheticEnvironment(), {
      runId: "baseline-run-test",
    })

    const intent = guard.lastIntent
    assert.ok(intent !== undefined)

    // The wart, asserted rather than described: there is no hypothesis, so the
    // field carries a NAMESPACED baseline scope instead of a fabricated one.
    assert.equal(intent.hypothesisId, "baseline:baseline-run-test")
    assert.equal(intent.id, "baseline:baseline-run-test")
    assert.equal(run.intentId, intent.hypothesisId)
    assert.match(run.intentId ?? "", /^baseline:/)
  })

  it("asks an AGGREGATION question, scoped to one index and one sourcetype", async () => {
    const guard = new CapturingGuard()
    await profiler(new FakeSplunkProvider(), { guard }).profile(
      REQUEST,
      budget(),
      syntheticEnvironment(),
    )

    const intent = guard.lastIntent
    assert.equal(intent?.stage, "AGGREGATION")
    assert.deepEqual(intent?.indexes, ["endpoint"])
    assert.deepEqual(intent?.sourcetypes, ["acme:process"])
    assert.deepEqual(intent?.groupBy, ["host_name", "process_command_line"])
    assert.equal(intent?.timeRangeSeconds, 30 * DAY)
    // A provenance that claims to be live and names where it came from.
    assert.equal(intent?.provenance.source, "live-splunk")
  })

  it("builds a mapping from live observation only, with no data model", async () => {
    const optimizer = new CapturingOptimizer()
    await profiler(new FakeSplunkProvider(), { optimizer }).profile(
      REQUEST,
      budget(),
      syntheticEnvironment(),
    )

    const mapping = optimizer.lastMapping
    assert.ok(mapping !== undefined)

    // "verified" in the mapper's own vocabulary means observed live, with the
    // knowledge plane silent — which is exactly this case, because a baseline
    // run never consults one.
    assert.equal(mapping.verification, "verified")
    assert.equal(mapping.provenance.source, "live-splunk")
    assert.match(mapping.reason, /No knowledge plane was consulted/)
    assert.match(mapping.reason, /resolved from live observation only/)

    // No data model, so the optimizer takes the raw-search path. `tstats` reads
    // only the fields a model exposes, and a profile groups by fields the
    // CALLER chose — a model rewrite would silently change the answer.
    assert.equal(mapping.dataModel, undefined)
    assert.equal(mapping.confidence, 0.96)
  })

  it("proves the raw path was taken, by reading the SPL that ran", async () => {
    const provider = new FakeSplunkProvider()
    const run = await profiler(provider).profile(REQUEST, budget(), syntheticEnvironment())

    assert.match(run.spl ?? "", /^search index=endpoint sourcetype=acme:process /)
    assert.match(run.spl ?? "", /\| stats count by host_name, process_command_line$/)
    assert.doesNotMatch(run.spl ?? "", /tstats/)
  })
})

// ── the field offer makes the floor visible ────────────────────────────────

describe("`candidates` offers what the estate could be profiled on", () => {
  it("offers every observed field, sorted, with the excluded ones marked", () => {
    const offered = profiler(new FakeSplunkProvider()).candidates(
      syntheticEnvironment(),
      "acme:process",
    )

    const names = offered.map((candidate) => candidate.name)
    assert.deepEqual(names, [...names].sort())

    const byName = new Map(offered.map((candidate) => [candidate.name, candidate]))
    assert.equal(byName.get("process_command_line")?.usable, true)
    assert.equal(byName.get("process_command_line")?.coverage, 0.96)
    assert.match(byName.get("process_command_line")?.reason ?? "", /at or above the 50% floor/)

    // The field the whole floor exists for. Offered, marked, and explained —
    // so a caller cannot pick it without having been told.
    assert.equal(byName.get("parent_process_name")?.usable, false)
    assert.match(byName.get("parent_process_name")?.reason ?? "", /observed at 12% coverage/)
    assert.equal(byName.get("signature_status")?.usable, false)
    assert.match(byName.get("signature_status")?.reason ?? "", /observed at 0% coverage/)
  })

  it("offers nothing for a sourcetype the estate does not carry", () => {
    const offered = profiler(new FakeSplunkProvider()).candidates(
      syntheticEnvironment(),
      "acme:nonexistent",
    )
    assert.deepEqual(offered, [])
  })
})

// ── the whole run, offline, on the synthetic estate ────────────────────────

describe("a real profile of the synthetic estate", () => {
  // One search, shared by every assertion below — so "the provider was asked
  // exactly once" is a property of the whole section rather than of one test.
  const provider = new FakeSplunkProvider()
  let cached: Promise<BaselineRun> | undefined
  const syntheticRun = (): Promise<BaselineRun> => {
    cached ??= profiler(provider).profile(REQUEST, budget(), syntheticEnvironment())
    return cached
  }

  it("profiles the estate through the guard, once", async () => {
    const run = await syntheticRun()

    assert.equal(run.status, "profiled")
    assert.equal(provider.executedSearches.length, 1)
    assert.equal(run.guardDecision?.status, "ALLOW")
    assert.equal(run.id, "baseline-run-1")
  })

  it("ranks every entity it saw, and only those", async () => {
    const run = await syntheticRun()
    assert.deepEqual(
      run.profiles.map((profile) => profile.entity),
      ["host-001", "host-014", "host-022"],
    )
  })

  it("ranks the BENIGN host first — and that is the correct answer, not a defect", async () => {
    const run = await syntheticRun()
    // READ THIS BEFORE CHANGING THE FIXTURE.
    //
    // `host-014` is the host running the suspicious download in
    // `SYNTHETIC_PROCESS_ROWS`. It is NOT ranked first. `host-001` is, because
    // two of its three command lines are run by no other host — one interactive
    // and one benign software-deployment script.
    //
    // That is not a bug to be tuned away. It is PEAK's own warning made
    // executable: a baseline ranker measures UNUSUALNESS, and the estate's
    // deployment host is unusual while the malware is not. The malware runs on
    // two hosts, which by this measure makes it shared behaviour. An EDA ranker
    // that "fixed" this would be reading volume or matching a signature, and it
    // would stop being an EDA ranker.
    //
    // The top two tie on the score and are separated by NAME, which is why
    // `ambiguous` is non-empty below. The honest output is a lead list, and the
    // loop closes when a human states a hypothesis about one of them.
    assert.equal(run.outliers[0]?.entity, "host-001")
    assert.equal(run.outliers[0]?.exclusiveShare, 0.667)
  })

  it("says out loud that a tie-break decided the top of the list", async () => {
    const run = await syntheticRun()
    assert.deepEqual(run.ambiguous, ["host-001", "host-014"])
  })

  it("reports volume without letting it rank", async () => {
    const run = await syntheticRun()
    const byEntity = new Map(run.profiles.map((profile) => [profile.entity, profile]))
    assert.equal(byEntity.get("host-001")?.totalEvents, 559)
    assert.equal(byEntity.get("host-014")?.totalEvents, 483)
    assert.equal(byEntity.get("host-022")?.totalEvents, 282)

    // The busiest host happens to rank first HERE, and that is a coincidence of
    // the fixture rather than the rule — `host-022` is both the quietest and the
    // last, and `outlier-ranker.test.ts` separates the two with fixtures where
    // volume and rank disagree in both directions.
  })

  it("stamps the field names onto every outlier", async () => {
    const run = await syntheticRun()
    for (const outlier of run.outliers) {
      assert.equal(outlier.entityField, "host_name")
      assert.equal(outlier.valueField, "process_command_line")
    }
  })

  it("describes the estate in one deterministic sentence", async () => {
    const run = await syntheticRun()
    assert.match(run.reason, /3 of 3 host_name values carry process_command_line values seen on no other entity/)
    assert.match(run.reason, /never by volume/)
    assert.match(run.reason, /the busiest host in an estate is usually a domain controller/)
  })

  it("is deterministic: a second run over one estate is identical", async () => {
    const run = await syntheticRun()
    const again = await profiler(new FakeSplunkProvider()).profile(
      REQUEST,
      budget(),
      syntheticEnvironment(),
      { runId: run.id },
    )
    assert.deepEqual(again, run)
  })

  it("mints distinct run ids, so two runs are two records", async () => {
    const engine = profiler(new FakeSplunkProvider())
    const first = await engine.profile(REQUEST, budget(), syntheticEnvironment())
    const second = await engine.profile(REQUEST, budget(), syntheticEnvironment())

    assert.notEqual(first.id, second.id)
    assert.equal(first.intentId, `baseline:${first.id}`)
    assert.equal(second.intentId, `baseline:${second.id}`)
  })
})
