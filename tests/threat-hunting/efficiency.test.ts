/**
 * Efficiency guarantees — brief §26, cases A–H.
 *
 * §26 is the section that decides whether this harness is usable against a real
 * Splunk at all, and its framing is a threat model rather than a style guide:
 *
 *   "§16: The guard must exist OUTSIDE the LLM. Do not rely on the prompt saying
 *    'please write efficient SPL'."
 *
 * Every case below therefore drives the REAL pipeline — intent, optimizer, guard
 * — and asserts on the decision the guard returns, not on the SPL text. A test
 * that asserted on text would pass just as happily against a guard that returned
 * ALLOW for everything, since the text is produced before the guard sees it.
 *
 * The cases, and why each one is worth a test rather than a code comment:
 *
 *   A  `index=*`                        — the single most expensive mistake
 *   B  no time bound                    — an unbounded window over everything
 *   C  90-day raw evidence over budget  — expensive AND long, refused together
 *   D  `transaction`                    — memory-bound, must be rewritten
 *   E  accelerated model present         — `tstats` MAY be chosen
 *   F  no accelerated model              — `tstats` MUST NOT be invented
 *   G  large result set                  — the reducer bounds what the model sees
 *   H  knowledge field missing live      — the mapper marks it, not the query
 *
 * E and F are a matched pair and belong in one file: E alone would pass against
 * an optimizer that always emitted `tstats`, and F alone against one that never
 * did. Only both together pin the decision as a real branch (§14: "Do NOT blindly
 * rewrite every query to tstats").
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { QueryGuard } from "../../src/threat-hunting/planning/query-guard.ts"
import { SplOptimizer } from "../../src/threat-hunting/planning/spl-optimizer.ts"
import { ReconciliationEngine } from "../../src/threat-hunting/reconciliation/engine.ts"
import { ResultReducer } from "../../src/threat-hunting/analysis/result-reducer.ts"
import { TelemetryMapper } from "../../src/threat-hunting/planning/telemetry-mapper.ts"
import { FakeSplunkProvider } from "../support/fake-splunk-provider.ts"
import { FakeKnowledgeProvider } from "../support/fake-knowledge-provider.ts"
import { guardedSearch } from "../../src/threat-hunting/splunk/splunk-provider.ts"
import { searchWindow } from "../../src/threat-hunting/planning/search-window.ts"
import { derived, live } from "../../src/threat-hunting/types/provenance.ts"
import type { QueryBudget, QueryIntent, SPLCandidate } from "../../src/threat-hunting/types/query.ts"
import type {
  DataModelKnowledge,
  SplunkEnvironmentProfile,
  TelemetryMapping,
} from "../../src/threat-hunting/types/telemetry.ts"
import type { HuntingHypothesis } from "../../src/threat-hunting/types/hypothesis.ts"
import type { ThreatBehavior } from "../../src/threat-hunting/types/threat.ts"
import { allow } from "../helpers/guard-decisions.ts"

// ── fixtures ────────────────────────────────────────────────────────────────

/** The brief's §15 budget, as the orchestrator ships it. */
const BUDGET: QueryBudget = {
  maxLookbackSeconds: 30 * 24 * 60 * 60,
  maxResultRows: 100,
  maxRawEvents: 20,
  maxConcurrentSearches: 1,
  allowAllIndexes: false,
  allowRawEvidence: true,
  maxEvidenceSamples: 10,
}

const DAY = 24 * 60 * 60

/**
 * TW-01: a window for the hand-built fixtures in this file.
 *
 * `SPLCandidate.window` is REQUIRED now, and the FakeSplunkProvider reads it to
 * decide whether a search has any data at all — `#within` intersects it with the
 * synthetic estate (2026-08-02..2026-09-01). So this is not a placeholder: the
 * reducer cases (G) return rows only because the window lies inside that month.
 * It is seven days — the hard ceiling — and its `latest` is exactly the estate's
 * present, because both are facts the fixtures must state rather than inherit
 * from the machine's clock.
 */
const WINDOW = searchWindow("2026-08-25T00:00:00.000Z", "2026-09-01T00:00:00.000Z")

function intent(overrides: Partial<QueryIntent> = {}): QueryIntent {
  return {
    id: "intent-test",
    hypothesisId: "hypothesis-test",
    purpose: "test intent",
    concept: "process creation",
    stage: "AGGREGATION",
    indexes: ["endpoint"],
    sourcetypes: ["acme:process"],
    timeRangeSeconds: 7 * DAY,
    groupBy: ["host_name"],
    requiredFields: ["host_name"],
    provenance: derived("test", 0.5),
    ...overrides,
  }
}

function candidate(spl: string, overrides: Partial<SPLCandidate> = {}): SPLCandidate {
  return {
    id: "candidate-test",
    intentId: "intent-test",
    spl,
    // Required since TW-01. The guard reads `intent.window`, not this, on these
    // fixtures — but the type will not let a candidate be built without one.
    window: WINDOW,
    appliedGuidelines: [],
    usesDataModel: false,
    rationale: ["test fixture"],
    ...overrides,
  }
}

function mapping(overrides: Partial<TelemetryMapping> = {}): TelemetryMapping {
  return {
    id: "mapping-test",
    hypothesisId: "hypothesis-test",
    observable: "process execution",
    concept: "process creation",
    index: "endpoint",
    sourcetype: "acme:process",
    fieldMapping: { "process name": "process_name", host: "host_name" },
    confidence: 0.9,
    provenance: derived("test", 0.9),
    verification: "verified",
    reason: "test fixture",
    ...overrides,
  }
}

/** An environment with only `acme:process` accelerated — case E and F share it. */
function environment(overrides: Partial<SplunkEnvironmentProfile> = {}): SplunkEnvironmentProfile {
  return {
    indexes: [
      { name: "endpoint", eventCount: 1_000_000, overSeconds: 30 * DAY },
    ],
    sourcetypes: [
      {
        name: "acme:process",
        index: "endpoint",
        eventCount: 1_000_000,
        lastSeen: "2026-09-01T00:00:00.000Z",
      },
    ],
    fields: [],
    guidelines: [],
    dataModels: [
      acceleratedModel(true, ["process_name", "host_name"]),
    ],
    lastVerifiedAt: "2026-09-01T00:00:00.000Z",
    disagreements: [],
    ...overrides,
  }
}

/** A data-model knowledge record with live provenance, as the fake emits it. */
function acceleratedModel(accelerated: boolean, fields: readonly string[]): DataModelKnowledge {
  return {
    name: "Endpoint.Processes",
    model: "Endpoint.Processes",
    accelerated,
    fields,
    provenance: live("test-datamodel", 0.9, "2026-09-01T00:00:00.000Z"),
  }
}

const guard = new QueryGuard()
const optimizer = new SplOptimizer()

// ── A ───────────────────────────────────────────────────────────────────────

describe("§26 A — an all-index search is refused", () => {
  it("DENIES index=* when the budget does not allow all indexes", () => {
    // The failure this prevents is not a slow query, it is a query that reads
    // every index in the enterprise because the planner had no index to name.
    const decision = guard.evaluate(
      candidate("search index=* sourcetype=acme:process earliest=-7d | stats count by host_name"),
      intent({ indexes: ["*"] }),
      BUDGET,
      environment(),
    )
    assert.equal(decision.status, "DENY")
    assert.ok(
      decision.reasons.some((reason) => reason.code === "all-indexes-not-allowed" || reason.code === "index-wildcard"),
      `expected an all-indexes reason, got ${decision.reasons.map((r) => r.code).join(", ")}`,
    )
  })

  it("does NOT deny index=* when the budget explicitly allows all indexes", () => {
    // The refusal is a BUDGET decision, not a hard-coded dislike of the string.
    // Without this case, a guard that always denied `index=*` would pass A.
    const decision = guard.evaluate(
      candidate("search index=* earliest=-7d | stats count"),
      intent({ indexes: ["*"] }),
      { ...BUDGET, allowAllIndexes: true },
      environment(),
    )
    assert.notEqual(decision.status, "DENY")
  })
})

// ── B ───────────────────────────────────────────────────────────────────────

describe("§26 B — a query with no time bound is refused", () => {
  it("DENIES an intent whose time range is unbounded", () => {
    const decision = guard.evaluate(
      candidate("search index=endpoint sourcetype=acme:process | stats count by host_name"),
      intent({ timeRangeSeconds: undefined }),
      BUDGET,
      environment(),
    )
    assert.equal(decision.status, "DENY")
    assert.ok(decision.reasons.some((reason) => reason.code === "missing-time-bound"))
  })

  it("ALLOWS the same query once a bounded window is supplied", () => {
    const decision = guard.evaluate(
      candidate("search index=endpoint sourcetype=acme:process earliest=-7d | stats count by host_name"),
      intent({ timeRangeSeconds: 7 * DAY }),
      BUDGET,
      environment(),
    )
    assert.equal(decision.status, "ALLOW")
  })
})

// ── C ───────────────────────────────────────────────────────────────────────

describe("§26 C — a 90-day raw-evidence request is refused", () => {
  it("DENIES an EVIDENCE-stage query whose window exceeds the budget", () => {
    // Both faults are present at once — the window is too long AND the query
    // retrieves raw events — and the guard reports both rather than the first,
    // because they need different remedies.
    const decision = guard.evaluate(
      candidate(
        "search index=endpoint sourcetype=acme:process earliest=-90d | fields process_command_line | head 50",
      ),
      intent({ stage: "EVIDENCE", timeRangeSeconds: 90 * DAY }),
      BUDGET,
      environment(),
    )
    assert.equal(decision.status, "DENY")
    assert.ok(
      decision.reasons.some((reason) => reason.code === "time-range-exceeds-budget"),
      `expected a time-range reason, got ${decision.reasons.map((r) => r.code).join(", ")}`,
    )
  })

  it("ALLOWS the same raw retrieval inside the budget's window", () => {
    const decision = guard.evaluate(
      candidate(
        "search index=endpoint sourcetype=acme:process earliest=-7d | fields process_command_line | head 10",
      ),
      intent({ stage: "EVIDENCE", timeRangeSeconds: 7 * DAY }),
      BUDGET,
      environment(),
    )
    assert.equal(decision.status, "ALLOW")
  })
})

// ── D ───────────────────────────────────────────────────────────────────────

describe("§26 D — transaction is not executed as written", () => {
  it("requires a REWRITE for a transaction command", () => {
    // `transaction` is memory-bound and its grouping semantics are not what the
    // hypothesis needs; the guard replaces it with a bounded `stats`.
    const decision = guard.evaluate(
      candidate("search index=endpoint sourcetype=acme:process earliest=-7d | transaction host_name | stats count"),
      intent(),
      BUDGET,
      environment(),
    )
    assert.equal(decision.status, "REWRITE_REQUIRED")
    assert.ok(decision.reasons.some((reason) => reason.code === "expensive-command"))
    assert.ok(decision.rewrittenSpl !== undefined, "a REWRITE_REQUIRED decision must carry the rewritten SPL")
    assert.ok(
      !/transaction/i.test(decision.rewrittenSpl ?? ""),
      `the rewritten SPL still contains transaction: ${decision.rewrittenSpl}`,
    )
  })

  it("does not rewrite a query that never used transaction", () => {
    const decision = guard.evaluate(
      candidate("search index=endpoint sourcetype=acme:process earliest=-7d | stats count by host_name"),
      intent(),
      BUDGET,
      environment(),
    )
    assert.equal(decision.rewrittenSpl, undefined)
  })
})

// ── E and F: the matched pair ───────────────────────────────────────────────

describe("§26 E/F — tstats is chosen only when a model justifies it", () => {
  it("E: MAY choose tstats when the model is accelerated and exposes every needed field", () => {
    const result = optimizer.optimize(
      intent({ groupBy: ["host_name"], requiredFields: ["host_name"] }),
      mapping({ dataModel: "Endpoint.Processes" }),
      environment(),
    )
    assert.equal(result.usesDataModel, true)
    assert.match(result.spl, /\| tstats\b/)
    assert.equal(result.dataModel, "Endpoint.Processes")
  })

  it("E′: MUST NOT choose tstats for a search that follows a literal, which tstats cannot express", () => {
    const result = optimizer.optimize(
      intent({ groupBy: ["host_name"], requiredFields: ["host_name"], terms: [{ origin: "observable", value: "/cgi-bin/x" }] }),
      mapping({ dataModel: "Endpoint.Processes" }),
      environment(),
    )
    assert.equal(result.usesDataModel, false)
    assert.match(result.spl, /^search .*"\/cgi-bin\/x"/)
  })

  it("F: MUST NOT invent tstats when the mapping names no data model", () => {
    // The mapping here is sourced from a sourcetype with no data model at all.
    // This is the case that stops the optimizer from rewriting everything.
    const result = optimizer.optimize(
      intent(),
      mapping({ dataModel: undefined }),
      environment(),
    )
    assert.equal(result.usesDataModel, false)
    assert.ok(!/\| tstats\b/.test(result.spl), `tstats appeared without a model: ${result.spl}`)
    assert.match(result.spl, /^search /)
  })

  it("F′: MUST NOT use tstats when the model exists but is NOT accelerated", () => {
    // §14's subtlest case: `tstats` against an unaccelerated model silently
    // falls back to raw search while APPEARING optimized. The optimizer refuses,
    // and the reason says why rather than leaving it to the reader.
    const result = optimizer.optimize(
      intent(),
      mapping({ dataModel: "Endpoint.Processes" }),
      environment({
        dataModels: [acceleratedModel(false, ["process_name", "host_name"])],
      }),
    )
    assert.equal(result.usesDataModel, false)
    assert.ok(!/\| tstats\b/.test(result.spl))
    assert.ok(
      result.rationale.some((line) => /not accelerated/i.test(line)),
      `expected a not-accelerated rationale, got: ${result.rationale.join(" | ")}`,
    )
  })

  it("F″: MUST NOT use tstats when the model omits a required field", () => {
    // The model is accelerated but thinner than the query needs, so a rewrite
    // would CHANGE THE ANSWER rather than merely speed it up.
    const result = optimizer.optimize(
      intent({ requiredFields: ["process_command_line"], groupBy: [] }),
      mapping({ dataModel: "Endpoint.Processes" }),
      environment(),
    )
    assert.equal(result.usesDataModel, false)
    assert.ok(!/\| tstats\b/.test(result.spl))
    assert.ok(result.rationale.some((line) => /does not expose/.test(line)))
  })
})

// ── TH6C §10: the reconciled capability gate ────────────────────────────────

describe("TH6C §10 — only a VERIFIED live capability authorizes tstats", () => {
  /**
   * These cases are the §10 requirement stated as behaviour: "SPLOptimizer MUST
   * NOT choose tstats merely from Knowledge. Only verified suitable live
   * capability may authorize the optimized tstats path."
   *
   * The E/F cases above deliberately pass NO `reconciled` argument, so they
   * exercise the pre-TH6C path where `model.accelerated` is read directly. That
   * path still exists so the twelve existing call sites keep working, which
   * means passing E/F tells us nothing about the gate §10 actually adds. A
   * suite that stopped there would be green against an optimizer that ignored
   * the reconciled view entirely — the exact failure §10 names.
   *
   * The pair below is the same matched-pair discipline as E/F: the first case
   * alone passes against an optimizer that never uses tstats, the second alone
   * against one that always does.
   */
  /** The reconciled view, built through the REAL engine rather than a stub. */
  function reconciledWith(capability: {
    /** Omitted means NO probe ran — the field only a live probe populates. */
    liveAccelerated?: boolean
  }): ReturnType<ReconciliationEngine["reconcile"]>["environment"] {
    // Built by the engine so these cases exercise the capability vocabulary the
    // optimizer will actually be handed. A hand-rolled stub would let the two
    // drift while both looked right.
    const engine = new ReconciliationEngine()
    return engine.reconcile({
      knowledge: {
        indexes: [],
        sourcetypes: [],
        fields: [],
        guidelines: [],
        existingDetections: [],
        dataModels: [acceleratedModel(true, ["process_name", "host_name"])],
        sourceId: "SPLUNK-DOCS",
        retrievedAt: "2026-09-01T00:00:00.000Z",
        availability: "available",
      },
      profile: environment({
        // No probe ⇒ `dataModelCapabilities` is absent, which is precisely the
        // "documentation claims acceleration, nothing verified it" state §10 is
        // about. A capability entry exists only when a live check produced it.
        ...(capability.liveAccelerated === undefined
          ? {}
          : {
              dataModelCapabilities: [
                {
                  name: "Endpoint.Processes",
                  accelerated: capability.liveAccelerated,
                  verifiedAt: "2026-09-01T00:00:00.000Z",
                  provenance: live("test-probe", 0.9, "2026-09-01T00:00:00.000Z"),
                },
              ],
            }),
      }),
      knowledgeAvailability: "available",
      evidenceAvailability: "available",
      snapshotId: "snap-test",
    }).environment
  }

  it("REFUSES tstats when the documentation claims acceleration but no live probe verified it", () => {
    // The §10 case, and the one that matters most in practice: `accelerated:
    // true` reaches the profile through KNOWLEDGE, so acting on it is choosing
    // tstats from a document. The rewrite does not fail loudly — Splunk falls
    // back to raw search — so the query appears optimized and costs what it
    // always did.
    const result = optimizer.optimize(
      intent({ groupBy: ["host_name"], requiredFields: ["host_name"] }),
      mapping({ dataModel: "Endpoint.Processes" }),
      environment(),
      reconciledWith({}),
    )
    assert.equal(result.usesDataModel, false)
    assert.ok(!/\| tstats\b/.test(result.spl), `tstats was chosen on an unverified claim: ${result.spl}`)
    assert.ok(
      result.rationale.some((line) => /no live probe can verify/i.test(line)),
      `expected an unverified-capability rationale, got: ${result.rationale.join(" | ")}`,
    )
  })

  it("AUTHORIZES tstats when a live probe verified the capability and every field is exposed", () => {
    // The mirror. Without this the case above passes against an optimizer that
    // simply never takes the optimized path — and §10 forbids choosing tstats
    // from knowledge, not the optimized path itself.
    const result = optimizer.optimize(
      intent({ groupBy: ["host_name"], requiredFields: ["host_name"] }),
      mapping({ dataModel: "Endpoint.Processes" }),
      environment(),
      reconciledWith({ liveAccelerated: true }),
    )
    assert.equal(result.usesDataModel, true)
    assert.match(result.spl, /\| tstats\b/)
  })

  it("REFUSES tstats when a live probe positively found the model NOT accelerated", () => {
    // Distinct from unverified: here the running system was asked and said no.
    // The rationale must say WHICH of the two happened, because "we could not
    // check" and "we checked and it is off" call for different follow-up.
    const result = optimizer.optimize(
      intent({ groupBy: ["host_name"], requiredFields: ["host_name"] }),
      mapping({ dataModel: "Endpoint.Processes" }),
      environment(),
      reconciledWith({ liveAccelerated: false }),
    )
    assert.equal(result.usesDataModel, false)
    assert.ok(!/\| tstats\b/.test(result.spl))
    assert.ok(
      result.rationale.some((line) => /is NOT accelerated/i.test(line)),
      `expected a verified-not-accelerated rationale, got: ${result.rationale.join(" | ")}`,
    )
  })
})

// ── G ───────────────────────────────────────────────────────────────────────

describe("§26 G — the reducer bounds what reaches the model", () => {
  it("bounds a large aggregate result to the budget's row cap", async () => {
    // §19: "DO NOT SEND LARGE RAW RESULT SETS DIRECTLY TO THE MODEL." The cap
    // tested here is a TIGHT one, because the synthetic enterprise has only a
    // handful of distinct groups — a budget-sized cap would never bind on this
    // fixture and the test would pass against a reducer that ignored the cap.
    const tight: QueryBudget = { ...BUDGET, maxResultRows: 3, maxEvidenceSamples: 2 }
    const splunk = new FakeSplunkProvider()
    const raw = await splunk.runAggregateSearch(
      guardedSearch(
        "search index=endpoint sourcetype=acme:process earliest=-7d | stats count by host_name, user_name",
        tight,
        allow(),
        WINDOW,
      ),
    )
    const reduced = new ResultReducer().reduceAggregate(raw, tight, {
      queryId: "q",
      hypothesisId: "h",
      lookbackSeconds: 7 * DAY,
    })

    assert.ok(
      reduced.returnedRows <= tight.maxResultRows,
      `${reduced.returnedRows} rows exceeded the cap of ${tight.maxResultRows}`,
    )
    assert.ok(
      reduced.representativeSamples.length <= tight.maxEvidenceSamples,
      `${reduced.representativeSamples.length} samples exceeded the cap of ${tight.maxEvidenceSamples}`,
    )
  })

  it("states what was dropped rather than silently truncating", async () => {
    // §19's real requirement: the drop is REPORTED, so "nothing found" and
    // "everything cut" cannot be confused by the reader.
    const tight: QueryBudget = { ...BUDGET, maxResultRows: 3, maxEvidenceSamples: 2 }
    const splunk = new FakeSplunkProvider()
    const raw = await splunk.runAggregateSearch(
      guardedSearch(
        "search index=endpoint sourcetype=acme:process earliest=-7d | stats count by host_name, user_name",
        tight,
        allow(),
        WINDOW,
      ),
    )
    const reduced = new ResultReducer().reduceAggregate(raw, tight, {
      queryId: "q",
      hypothesisId: "h",
      lookbackSeconds: 7 * DAY,
    })

    assert.ok(
      reduced.reduction.samplesDropped > 0,
      "the reduction must state how much it dropped rather than truncating silently",
    )
    assert.ok(
      reduced.warnings.some((warning) => warning.code === "samples-truncated"),
      `expected a samples-truncated warning, got ${reduced.warnings.map((w) => w.code).join(", ") || "none"}`,
    )
    assert.equal(
      reduced.reduction.samplesKept + reduced.reduction.samplesDropped,
      reduced.reduction.inputRows,
      "every input row must be accounted for as kept or dropped",
    )
  })

  it("bounds a raw evidence retrieval to both caps", async () => {
    const splunk = new FakeSplunkProvider()
    const raw = await splunk.runEvidenceSearch(
      guardedSearch(
        "search index=endpoint sourcetype=acme:process earliest=-7d | fields process_command_line | head 10",
        BUDGET,
        allow(),
        WINDOW,
      ),
    )
    const reduced = new ResultReducer().reduceEvidence(raw, BUDGET, {
      queryId: "q",
      hypothesisId: "h",
      lookbackSeconds: 7 * DAY,
    })
    assert.ok(reduced.representativeSamples.length <= BUDGET.maxEvidenceSamples)
    // The reducer's samples are what the model sees; the raw events are not.
    assert.ok(
      reduced.representativeSamples.every(
        (sample) => typeof sample.fields === "object" && sample.selectedBecause.length > 0,
      ),
      "every sample must say why it was selected, so the model knows it is not seeing everything",
    )
  })
})

// ── H ───────────────────────────────────────────────────────────────────────

describe("§26 H — a knowledge field missing from live telemetry is marked, not queried", () => {
  it("marks a documented-but-absent field and keeps it out of the mapping", async () => {
    // §10's `absent` case. The knowledge plane lists `signature_status`; live
    // telemetry does not have it. A query naming it would return zero rows and
    // read as a negative finding, so the mapper records the disagreement and
    // refuses to map the field.
    const knowledge = new FakeKnowledgeProvider()
    const splunk = new FakeSplunkProvider()

    const { indexes, sourcetypes } = await knowledge.lookupTelemetry([])
    const fields = (
      await Promise.all(sourcetypes.map((entry) => knowledge.lookupFields(entry.name)))
    ).flat()
    const liveSourcetypes = await splunk.discoverSourcetypes()
    const liveFields = (
      await Promise.all(liveSourcetypes.map((entry) => splunk.profileFields(entry.name, entry.index)))
    ).flat()

    const mapper = new TelemetryMapper({
      extraRoles: { "process creation": ["signature status"] },
    })
    const result = mapper.map(
      hypothesisWithConcept("process creation"),
      { indexes, sourcetypes, fields, dataModels: [], guidelines: [], existingDetections: [], sourceId: knowledge.sourceId, retrievedAt: "" },
      {
        indexes: await splunk.discoverIndexes(),
        sourcetypes: liveSourcetypes,
        fields: liveFields,
        dataModels: [],
        guidelines: [],
        lastVerifiedAt: "2026-09-01T00:00:00.000Z",
        disagreements: [],
      },
    )

    const processMapping = result.mappings.find((entry) => entry.concept === "process creation")
    assert.ok(processMapping !== undefined)
    assert.ok(
      processMapping.fieldMapping["signature status"] === undefined,
      `an absent field reached the mapping: ${JSON.stringify(processMapping.fieldMapping)}`,
    )
    assert.ok(
      result.disagreements.some((entry) => entry.liveSays.includes("signature_status")),
      `expected a signature_status disagreement, got ${JSON.stringify(result.disagreements)}`,
    )
  })

  it("marks a documented field observed below the group-by floor as a mismatch", async () => {
    // §10's `mismatch`: `parent_process_name` EXISTS, so an existence check
    // passes, and only a coverage check catches that a group-by over it would
    // silently drop most of the data.
    const knowledge = new FakeKnowledgeProvider()
    const splunk = new FakeSplunkProvider()
    const { indexes, sourcetypes } = await knowledge.lookupTelemetry([])
    const fields = (
      await Promise.all(sourcetypes.map((entry) => knowledge.lookupFields(entry.name)))
    ).flat()
    const liveSourcetypes = await splunk.discoverSourcetypes()
    const liveFields = (
      await Promise.all(liveSourcetypes.map((entry) => splunk.profileFields(entry.name, entry.index)))
    ).flat()

    const result = new TelemetryMapper().map(
      hypothesisWithConcept("process creation"),
      { indexes, sourcetypes, fields, dataModels: [], guidelines: [], existingDetections: [], sourceId: knowledge.sourceId, retrievedAt: "" },
      {
        indexes: await splunk.discoverIndexes(),
        sourcetypes: liveSourcetypes,
        fields: liveFields,
        dataModels: [],
        guidelines: [],
        lastVerifiedAt: "2026-09-01T00:00:00.000Z",
        disagreements: [],
      },
    )

    const processMapping = result.mappings.find((entry) => entry.concept === "process creation")
    assert.ok(processMapping !== undefined)
    assert.equal(processMapping.verification, "mismatch")
    const disagreement = result.disagreements.find((entry) =>
      entry.liveSays.includes("parent_process_name"),
    )
    assert.ok(disagreement !== undefined, "the coverage mismatch must be recorded, not merely detected")
    assert.match(disagreement.liveSays, /12%/)
    // §10: "live evidence wins for query execution BUT record the disagreement.
    // Do not overwrite or delete the knowledge fact." The knowledge claim is
    // still present in the recorded disagreement, unaltered.
    assert.match(disagreement.knowledgeSays, /documented/)
  })
})

// ── helpers ─────────────────────────────────────────────────────────────────

function hypothesisWithConcept(concept: string): HuntingHypothesis {
  const behavior: ThreatBehavior = {
    id: "behavior-h",
    inputId: "input-h",
    summary: "test behaviour",
    actions: [],
    entities: [],
    process: {
      createsProcess: true,
      commandLineRelevant: true,
      parentChildRelevant: true,
      notes: [],
    },
    network: {
      makesNetworkConnection: false,
      contactsExternalEndpoint: false,
      downloadsPayload: false,
      notes: [],
    },
    authentication: {
      involvesLogon: false,
      touchesCredentials: false,
      modifiesAccounts: false,
      notes: [],
    },
    file: {
      createsFile: false,
      modifiesFile: false,
      writesThenExecutes: false,
      notes: [],
    },
    requiredTelemetryConcepts: [concept],
    uncertainty: [],
    provenance: derived("input-h", 0.5),
  }
  return {
    id: "hypothesis-h",
    behaviorId: behavior.id,
    statement: "test hypothesis",
    behavior,
    requiredTelemetry: [concept],
    expectedObservables: [],
    alternativeExplanations: [],
    status: "open",
    provenance: derived("input-h", 0.5),
  }
}
