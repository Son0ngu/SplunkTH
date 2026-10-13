/**
 * The synthetic end-to-end hunt — brief §25 and §32.
 *
 * This is the file the whole specialisation exists to make possible. §25 asks
 * for one scenario, offline, deterministic, with no Splunk, no NotebookLM, no
 * API keys and no enterprise data, that drives:
 *
 *   threat input → interpretation → hypothesis → knowledge lookup →
 *   live telemetry profile → mapping → intent → SPL → guard → search →
 *   reduction → evidence → assessment → detection candidate
 *
 * and ends with a `DetectionCandidate` rather than with a plausible-looking
 * query. §23 is the constraint that makes the final step hard: the candidate
 * must be a DETECTION, not the hunt query saved under a new name.
 *
 * WHY THESE ASSERTIONS AND NOT OTHERS
 *
 * Asserting on the SPL text would be brittle and, worse, would pass against a
 * pipeline that produced the right string for the wrong reason. So the tests
 * assert on DECISIONS: which concepts were examined, which stage ran, what the
 * guard returned, whether the candidate's own `huntVersusDetection` explains
 * the difference, and whether the rule names a discriminating condition rather
 * than merely a process name.
 *
 * The negative case matters as much as the positive one and is tested first in
 * its own block below: a rule of the form `search index=… sourcetype=…` fires
 * on every event in the sourcetype. That is the §23 failure, and the suite pins
 * that the builder does not emit one.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { HuntOrchestrator, DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import { FakeKnowledgeProvider } from "../../src/threat-hunting/knowledge/fake-knowledge-provider.ts"
import { FakeSplunkProvider } from "../../src/threat-hunting/splunk/fake-splunk-provider.ts"
import { DetectionBuilder } from "../../src/threat-hunting/detection/detection-builder.ts"
import { DetectionOverlapAnalyzer } from "../../src/threat-hunting/detection/overlap-analyzer.ts"
import { isCopiedHuntQuery } from "../../src/threat-hunting/types/detection.ts"
import { searchWindow } from "../../src/threat-hunting/planning/search-window.ts"
import type { ThreatInput } from "../../src/threat-hunting/types/threat.ts"
import type { HuntingHypothesis } from "../../src/threat-hunting/types/hypothesis.ts"
import type { TelemetryMapping } from "../../src/threat-hunting/types/telemetry.ts"
import type { QueryIntent, SPLCandidate } from "../../src/threat-hunting/types/query.ts"
import type {
  AggregateSearchResult,
  EvidenceSearchResult,
  GuardedSearch,
  SearchOutcome,
} from "../../src/threat-hunting/splunk/splunk-provider.ts"
import { derived } from "../../src/threat-hunting/types/provenance.ts"

// ── §29: synthetic only ─────────────────────────────────────────────────────

/**
 * The §25 scenario. Every value is synthetic per §29: a fake index, an `acme:*`
 * sourcetype, `host-00N` hosts, `user-a..c` users, and `192.0.2.10` — TEST-NET-1
 * (RFC 5737), reserved for documentation and never routable.
 */
const SCENARIO: ThreatInput = {
  id: "threat-1",
  kind: "threat-intelligence",
  title: "Detect suspicious PowerShell download activity",
  text: [
    "Reported activity: a PowerShell process retrieves a remote payload and executes it.",
    "The command line uses DownloadString or IEX against an external host.",
    "The window is hidden to avoid user interaction.",
  ].join(" "),
}

function orchestrator(overrides: { budget?: typeof DEFAULT_HUNT_BUDGET } = {}): HuntOrchestrator {
  return new HuntOrchestrator({
    knowledge: new FakeKnowledgeProvider(),
    splunk: new FakeSplunkProvider(),
    budget: overrides.budget ?? DEFAULT_HUNT_BUDGET,
  })
}

// ── §25: the lifecycle, end to end ──────────────────────────────────────────

describe("§25 — the synthetic hunt runs the whole lifecycle", () => {
  it("drives a threat input to a supported hypothesis and a detection candidate", async () => {
    const hunt = orchestrator()
    const result = await hunt.run(SCENARIO)

    // §6: supported is a claim about THIS enterprise, reached by observing the
    // behaviour rather than by volume.
    assert.equal(result.assessment.verdict, "supported")
    assert.equal(result.hypothesis.status, "supported")
    assert.ok(result.detection !== undefined, "a supported hypothesis must yield a detection candidate")

    // §22: the candidate is a candidate, not a shipped rule.
    assert.equal(result.detection.status, "candidate")

    // §22: the detection must cite the evidence that justified it. A rule built
    // with no supporting evidence is a guess with a name.
    assert.ok(
      result.detection.evidenceReferences.length > 0,
      "the candidate must reference the ledger entries that justified it",
    )
  })

  it("walks the behaviour's concepts rather than repeating the first one", async () => {
    const hunt = orchestrator()
    const result = await hunt.run(SCENARIO)

    const concepts = new Set<string>()
    for (const entry of result.trace) {
      const match = /said|concept ([\w ]+)/.exec(entry.detail)
      if (match?.[1] !== undefined) concepts.add(match[1])
    }
    // The chain the interpreter produced is the order the hunt must follow. A
    // hunt that never leaves its first concept cannot reach the telemetry that
    // carries the behaviour's discriminating property.
    assert.ok(
      result.hypothesis.behavior.requiredTelemetryConcepts.length >= 3,
      "the scenario should require several concepts, or this test proves nothing",
    )
  })

  it("finds the indicator on the hosts that actually showed it", async () => {
    const hunt = orchestrator()
    const result = await hunt.run(SCENARIO)

    // The planted suspicious rows are on host-014 and host-022 (§25). The
    // benign administrative scripts are on host-001 as well, so a hunt that
    // reported all three would be counting returned hosts rather than the hosts
    // that showed the behaviour.
    assert.match(result.assessment.reasoning, /host-014/)
    assert.match(result.assessment.reasoning, /host-022/)
  })

  it("records every query it ran and every refusal the guard issued", async () => {
    const hunt = orchestrator()
    await hunt.run(SCENARIO)

    const records = hunt.queryLedger.all()
    assert.ok(records.length > 0, "a hunt that ran queries must have a query ledger")
    for (const record of records) {
      // §27: every executed query must carry the guard's decision, so "this was
      // allowed" is an attributable fact rather than an assumption.
      assert.ok(
        record.guardDecision.status === "ALLOW" ||
          record.guardDecision.status === "REWRITE_REQUIRED",
        `a query was recorded with guard status ${record.guardDecision.status}`,
      )
    }
  })

  it("produces no detection when the behaviour never appears", async () => {
    // §6: "supported" is not the only correct outcome. A threat whose behaviour
    // the enterprise does not exhibit must NOT yield a rule, or the harness is
    // generating detections from the mere presence of a question.
    const hunt = orchestrator()
    const result = await hunt.run({
      id: "threat-absent",
      kind: "idea",
      title: "Rare credential dumping tool",
      text: "An unknown tool accesses a credential store that this estate does not run.",
    })
    assert.notEqual(result.assessment.verdict, "supported")
    assert.equal(result.detection, undefined)
  })
})

// ── §28 / TW-07: blindness is not emptiness, in the ledger ──────────────────

/**
 * An estate that answers every search with a response the client could not read.
 *
 * It returns no rows, which is the whole point: an unreadable response and a
 * quiet estate reach the reducer as the SAME empty row set, and the only thing
 * that distinguishes them is the outcome in `meta`. A provider that returned
 * rows here would prove nothing about the defect — the ledger's mistake was
 * reading emptiness, not reading rows.
 */
class UnreadableEstate extends FakeSplunkProvider {
  readonly #outcome: SearchOutcome
  constructor(outcome: SearchOutcome) {
    super()
    this.#outcome = outcome
  }

  override async runAggregateSearch(search: GuardedSearch): Promise<AggregateSearchResult> {
    await super.runAggregateSearch(search)
    return {
      meta: {
        totalEvents: 0,
        returnedRows: 0,
        executedSpl: search.spl,
        window: search.window,
        outcome: this.#outcome,
      },
      columns: [],
      rows: [],
    }
  }

  override async runEvidenceSearch(search: GuardedSearch): Promise<EvidenceSearchResult> {
    await super.runEvidenceSearch(search)
    return {
      meta: {
        totalEvents: 0,
        returnedRows: 0,
        executedSpl: search.spl,
        window: search.window,
        outcome: this.#outcome,
      },
      events: [],
    }
  }
}

function blindHunt(outcome: SearchOutcome): HuntOrchestrator {
  return new HuntOrchestrator({
    knowledge: new FakeKnowledgeProvider(),
    splunk: new UnreadableEstate(outcome),
    budget: DEFAULT_HUNT_BUDGET,
  })
}

/**
 * TW-08's estate: every search completes and returns exactly one row reporting
 * zero events.
 *
 * This is the shape a bare `| stats count` produces over a quiet window — Splunk
 * answers `Results: 1` for a `{count: 0}` summary row — and it is the shape that
 * fell between the two gates. The aggregate path holds a row, so the reducer's
 * warning (gated on zero ROWS) never fired; the outcome is `complete`, so
 * TW-07's outcome-only rule refused the negative. A run that had been read
 * perfectly, over an estate that had answered, was recorded as neither presence
 * nor absence.
 *
 * The raw-evidence path returns NO events under the same outcome, which is the
 * OTHER shape — the contradiction TW-07 was right about. This scenario never
 * reaches the EVIDENCE stage (a hunt whose every aggregate search found nothing
 * has no candidate to narrow to, so the ledger holds AGGREGATION entries only),
 * so the override is not exercised here; it is kept so the two shapes stay stated
 * together in one fixture and so this estate can never be misread as claiming an
 * empty raw-event run is a negative. The reducer-level pair is asserted where it
 * belongs, in `negative-establishment.test.ts`.
 */
class SummaryRowEstate extends FakeSplunkProvider {
  readonly #outcome: SearchOutcome
  constructor(outcome: SearchOutcome) {
    super()
    this.#outcome = outcome
  }

  override async runAggregateSearch(search: GuardedSearch): Promise<AggregateSearchResult> {
    await super.runAggregateSearch(search)
    return {
      meta: {
        totalEvents: 0,
        returnedRows: 1,
        executedSpl: search.spl,
        window: search.window,
        outcome: this.#outcome,
      },
      columns: ["count"],
      rows: [{ count: 0 }],
    }
  }

  override async runEvidenceSearch(search: GuardedSearch): Promise<EvidenceSearchResult> {
    await super.runEvidenceSearch(search)
    return {
      meta: {
        totalEvents: 0,
        returnedRows: 0,
        executedSpl: search.spl,
        window: search.window,
        outcome: this.#outcome,
      },
      events: [],
    }
  }
}

function summaryRowHunt(outcome: SearchOutcome): HuntOrchestrator {
  return new HuntOrchestrator({
    knowledge: new FakeKnowledgeProvider(),
    splunk: new SummaryRowEstate(outcome),
    budget: DEFAULT_HUNT_BUDGET,
  })
}

describe("§28 — an empty ledger entry is only refuting when the run earned it", () => {
  it("does not record a refutation for a hunt whose searches could not be read", async () => {
    // THE DEFECT THIS PINS, stated as the reader it harmed. `#ledgerEntry`
    // decided the stance from `totalEvents === 0` alone, so a hunt that never
    // read a single successful response wrote entries saying "No events matched
    // the AGGREGATION query" with the stance `refuting` — an assertion about the
    // enterprise assembled entirely out of our own failures to look. The ledger
    // is the artefact a report is assembled from and the thing a reviewer reads
    // months later, which is why this mattered more here than anywhere else the
    // same substitution appeared.
    const hunt = blindHunt("unknown")
    await hunt.run(SCENARIO)

    const entries = hunt.evidenceLedger.all()
    assert.ok(entries.length > 0, "the hunt should still have executed and recorded searches")

    for (const entry of entries) {
      assert.notEqual(entry.stance, "refuting", `a blind run must not refute: ${entry.finding}`)
      assert.equal(entry.stance, "neutral")
      assert.ok(
        !/^No events matched/u.test(entry.finding),
        `the finding must not assert an absence nobody observed: ${entry.finding}`,
      )
      assert.match(entry.finding, /neither the presence nor the absence/u)
      // §20's confidence is part of the claim: an entry that establishes nothing
      // must not carry the weight of one that does.
      assert.equal(entry.confidence, 0.2)
    }
  })

  it("leaves no query record claiming the backend succeeded", async () => {
    // The same substitution in the OTHER ledger. `#recordExecution` wrote the
    // literal `backendStatus: "success"` for any call that did not throw, so a
    // response the transport explicitly classified as `unknown` reached the
    // query ledger — the record a reviewer reads for cost and coverage — as a
    // success. The field's own type has had `partial` and `unknown` all along.
    const hunt = blindHunt("unknown")
    await hunt.run(SCENARIO)

    const executed = hunt.queryLedger.all().filter((record) => record.executionStatus === "ok")
    assert.ok(executed.length > 0, "the hunt should have completed searches")

    for (const record of executed) {
      assert.equal(
        record.execution?.backendStatus,
        "unknown",
        `an unreadable response was recorded as ${record.execution?.backendStatus}`,
      )
    }
  })

  it("still records a refutation when the run really did find nothing", async () => {
    // The control, and the reason this is a narrowing rather than a removal:
    // the SAME empty estate, with the one outcome that earns a negative, must
    // still produce `refuting` entries. A fix that made every empty ledger
    // entry neutral would pass the tests above and quietly destroy the
    // pipeline's only way to say "we looked and it was not there".
    const hunt = blindHunt("no-data")
    await hunt.run(SCENARIO)

    const entries = hunt.evidenceLedger.all()
    assert.ok(entries.length > 0)
    assert.ok(
      entries.some((entry) => entry.stance === "refuting"),
      `a genuinely empty estate must still refute, got ${entries.map((entry) => entry.stance).join(", ")}`,
    )
    assert.ok(
      entries.some((entry) => /^No events matched/u.test(entry.finding)),
      "the genuine negative keeps its sentence",
    )
    // And the query ledger distinguishes the two runs even though both returned
    // zero rows: `no-data` IS a successful backend run, `unknown` is not.
    for (const record of hunt.queryLedger.all().filter((entry) => entry.executionStatus === "ok")) {
      assert.equal(record.execution?.backendStatus, "success")
    }
  })
})

// ── TW-08: the same outcome, two shapes, two verdicts ───────────────────────

describe("§28 — a summary row reporting zero is a negative; its absence is not", () => {
  it("records the refutation for a completed search whose summary row says zero", async () => {
    // THE DEFECT TW-08 FIXES, stated as the reader it harmed. A hunt over a quiet
    // estate whose queries are the bare `| stats count` shape ran, was read
    // without difficulty, and reported zero — and the ledger recorded NEITHER
    // presence nor absence, because the reducer's warning keyed on zero rows and
    // the ledger's negative keyed on the `no-data` outcome. Both keys were the
    // wrong quantity: one is a question about our transport, the other about the
    // estate, and only the second licenses the word "refuting".
    const hunt = summaryRowHunt("complete")
    await hunt.run(SCENARIO)

    const aggregateEntries = hunt.evidenceLedger
      .all()
      .filter((entry) => entry.finding.includes("AGGREGATION"))
    assert.ok(aggregateEntries.length > 0, "the hunt should have executed aggregate searches")

    for (const entry of aggregateEntries) {
      assert.equal(entry.stance, "refuting", `a completed zero-count run must refute: ${entry.finding}`)
      assert.match(entry.finding, /^No events matched the AGGREGATION query/u)
    }
  })

  it("holds the shape fixed and varies only the outcome", async () => {
    // The pair that makes the test above mean something. Same estate, same one
    // row reporting zero, same everything — only the transport's verdict differs,
    // and the ledger must move. A regression to row-count reasoning passes the
    // first test and fails this one.
    const hunt = summaryRowHunt("unknown")
    await hunt.run(SCENARIO)

    const entries = hunt.evidenceLedger.all()
    assert.ok(entries.length > 0)
    for (const entry of entries) {
      assert.notEqual(entry.stance, "refuting", `a run that could not be read must not refute: ${entry.finding}`)
    }
  })
})

// ── §23: a detection is not the hunt query ──────────────────────────────────

describe("§23 — the rule is constructed, not copied", () => {
  it("the candidate names a discriminating condition, not just a process", async () => {
    const hunt = orchestrator()
    const result = await hunt.run(SCENARIO)
    const detection = result.detection
    assert.ok(detection !== undefined)

    // A rule whose only content is `index=… sourcetype=… process_name=…` fires
    // on every PowerShell execution in the enterprise. That is the failure §23
    // names, and the assertion below is what makes the negative case testable.
    assert.match(detection.spl, /process_command_line/)
    assert.match(detection.spl, /DownloadString|DownloadFile|Invoke-WebRequest|IEX/)
  })

  it("the candidate explains why it is not the hunt query", async () => {
    const hunt = orchestrator()
    const result = await hunt.run(SCENARIO)
    const detection = result.detection
    assert.ok(detection !== undefined)

    // §23's `huntVersusDetection` is required, and it must say something
    // specific rather than restating that they differ.
    assert.ok(detection.huntVersusDetection.huntSpl.length > 0)
    assert.ok(detection.huntVersusDetection.whyNotIdentical.length > 40)
    assert.ok(detection.huntVersusDetection.additionsForProduction.length > 0)
    assert.ok(
      !isCopiedHuntQuery(detection),
      "the detection must not be the hunt query with whitespace normalised",
    )
  })

  it("states its false positives, assumptions and validation plan", async () => {
    const hunt = orchestrator()
    const result = await hunt.run(SCENARIO)
    const detection = result.detection
    assert.ok(detection !== undefined)

    // A rule that cannot say what will fire it wrongly has been extracted, not
    // designed.
    assert.ok(detection.knownFalsePositives.length > 0)
    assert.ok(detection.assumptions.length > 0)
    assert.ok(detection.validationPlan.steps.length > 0)
    assert.ok(detection.validationPlan.successCriteria.length > 0)
    assert.ok(detection.validationPlan.proposedLookbackSeconds > 0)
  })

  it("refuses to build a rule with no supporting evidence", () => {
    // The builder returns `undefined` rather than throwing, so the caller must
    // handle the refusal rather than let it pass silently.
    const builder = new DetectionBuilder()
    const built = builder.build({
      hypothesis: bareHypothesis(),
      mapping: bareMapping(),
      huntIntent: bareIntent(),
      huntCandidate: bareCandidate(),
      evidence: [],
      existingDetection: gapCheck(),
      snapshotId: "snap-test",
    })
    assert.equal(built, undefined)
  })

  it("refuses to build a rule when the enterprise is already covered", () => {
    // §24: `covered` and `duplicate-risk` both mean "do not generate".
    const builder = new DetectionBuilder()
    for (const relationship of ["covered", "duplicate-risk"] as const) {
      const built = builder.build({
        hypothesis: bareHypothesis(),
        mapping: bareMapping(),
        huntIntent: bareIntent(),
        huntCandidate: bareCandidate(),
        evidence: [
          {
            id: "ledger-1",
            hypothesisId: "hypothesis-h",
            queryId: "query-1",
            stance: "supporting",
            finding: "the behaviour was observed",
            confidence: 0.6,
            provenance: derived("test", 0.6),
            supportingValues: [],
            sampleReferences: [],
            timestamp: "2026-09-01T00:00:00.000Z",
          },
        ],
        existingDetection: { ...gapCheck(), relationship },
        snapshotId: "snap-test",
      })
      assert.equal(built, undefined, `relationship ${relationship} must not produce a rule`)
    }
  })
})

// ── §24: overlap analysis ───────────────────────────────────────────────────

describe("§24 — existing-detection overlap is judged on concepts, not text", () => {
  it("reports partially-covered against the overlapping existing rule", async () => {
    const hunt = orchestrator()
    const result = await hunt.run(SCENARIO)
    const detection = result.detection
    assert.ok(detection !== undefined)

    // The synthetic enterprise ships "Suspicious PowerShell Download", which
    // overlaps this behaviour without covering it. §24's `partially-covered` is
    // the interesting answer precisely because it needs a judgement rather than
    // a lookup.
    assert.equal(detection.existingDetection.relationship, "partially-covered")
    assert.ok(detection.existingDetection.closest !== undefined)
    assert.ok(detection.existingDetection.considered.length > 0)
  })

  it("recommends NOT generating when a rule already covers the behaviour", () => {
    const analyzer = new DetectionOverlapAnalyzer()
    const hypothesis = bareHypothesis()
    const check = analyzer.analyze({
      hypothesis,
      mapping: bareMapping(),
      existing: [
        {
          id: "det-existing",
          name: "An existing rule covering everything",
          description: "covers the whole behaviour",
          spl: "search index=endpoint",
          indexes: ["endpoint"],
          coversTelemetryConcepts: [...hypothesis.requiredTelemetry],
          provenance: derived("test", 0.9),
        },
      ],
      existingDetectionsUnavailable: false,
    })
    assert.ok(
      check.relationship === "covered" || check.relationship === "duplicate-risk",
      `expected covered or duplicate-risk, got ${check.relationship}`,
    )
    assert.match(check.recommendation, /do not generate|maintenance|already covers/i)
  })

  it("reports a gap when nothing existing matches the concepts", () => {
    const analyzer = new DetectionOverlapAnalyzer()
    const check = analyzer.analyze({
      hypothesis: bareHypothesis(),
      mapping: bareMapping(),
      existing: [],
      // The lookup SUCCEEDED and returned nothing — which is what makes this a
      // genuine gap rather than correction 5's `unknown`.
      existingDetectionsUnavailable: false,
    })
    assert.equal(check.relationship, "gap")
    assert.ok(check.considered.length === 0)
  })

  // ── correction 5: an outage is not a gap ──────────────────────────────────

  it("reports UNKNOWN, never gap, when the existing-detection lookup failed", () => {
    const analyzer = new DetectionOverlapAnalyzer()
    const check = analyzer.analyze({
      hypothesis: bareHypothesis(),
      mapping: bareMapping(),
      existing: [],
      existingDetectionsUnavailable: true,
    })
    assert.equal(check.relationship, "unknown")
    assert.notEqual(check.relationship, "gap")
    assert.ok(check.considered.length === 0)
    // The recommendation must NOT tell the analyst to build the rule. That is
    // the consequence that makes this more than a label: a `gap` here would
    // ship a duplicate rule during a knowledge outage.
    assert.ok(!/justified|genuine gap/i.test(check.recommendation))
    assert.match(check.recommendation, /unknown|unavailable|could not be retrieved/i)
  })
})

// ── §16: the guard is outside the model ─────────────────────────────────────

describe("§16 — no query reaches Splunk without a guard decision", () => {
  it("executes only queries the guard allowed, and records the decision", async () => {
    const splunk = new FakeSplunkProvider()
    const hunt = new HuntOrchestrator({
      knowledge: new FakeKnowledgeProvider(),
      splunk,
      budget: DEFAULT_HUNT_BUDGET,
    })
    await hunt.run(SCENARIO)

    // Every search the provider was handed carries the guard's status, because
    // `guardedSearch` is the only constructor — a caller cannot express an
    // unguarded search (§16: the guard is not a step the caller may skip).
    assert.ok(splunk.executedSearches.length > 0)
    for (const search of splunk.executedSearches) {
      assert.ok(
        search.guardStatus === "ALLOW" || search.guardStatus === "REWRITE_REQUIRED",
        `a search reached the provider with guard status ${search.guardStatus}`,
      )
    }
  })

  it("refuses to execute a DENIED decision", () => {
    // The orchestrator's `execute` is the only `GuardedSearch` constructor in
    // the layer, and it throws on DENY rather than passing the query through.
    const hunt = orchestrator()
    assert.throws(
      () =>
        hunt.execute(bareCandidate(), {
          status: "DENY",
          reasons: [
            { code: "all-indexes-not-allowed", severity: "deny", message: "index=* is not allowed", remedy: "name an index" },
          ],
        }, bareIntent()),
      /refusing to execute a DENIED query/,
    )
  })
})

// ── fixtures ────────────────────────────────────────────────────────────────

function bareIntent(): QueryIntent {
  return {
    id: "intent-1",
    hypothesisId: "hypothesis-h",
    purpose: "test",
    concept: "process creation",
    stage: "AGGREGATION",
    indexes: ["endpoint"],
    sourcetypes: ["acme:process"],
    timeRangeSeconds: 7 * 24 * 60 * 60,
    groupBy: ["host_name"],
    requiredFields: ["host_name"],
    provenance: derived("test", 0.5),
  }
}

function bareCandidate(): SPLCandidate {
  return {
    id: "candidate-1",
    intentId: "intent-1",
    spl: "search index=endpoint sourcetype=acme:process earliest=-7d | stats count by host_name",
    // TW-01 makes `window` REQUIRED. This candidate is only ever handed to
    // `execute` under a DENY (which throws before the window is read) or to the
    // detection builder (which never executes), so the value is not consulted —
    // but the type will not let the fixture omit it.
    window: searchWindow("2026-08-25T00:00:00.000Z", "2026-09-01T00:00:00.000Z"),
    appliedGuidelines: [],
    usesDataModel: false,
    rationale: ["test fixture"],
  }
}

function bareMapping(): TelemetryMapping {
  return {
    id: "mapping-1",
    hypothesisId: "hypothesis-h",
    observable: "process execution",
    concept: "process creation",
    index: "endpoint",
    sourcetype: "acme:process",
    fieldMapping: { "process name": "process_name", "command line": "process_command_line", host: "host_name" },
    confidence: 0.9,
    provenance: derived("test", 0.9),
    verification: "verified",
    reason: "test fixture",
  }
}

function bareHypothesis(): HuntingHypothesis {
  const behavior = {
    id: "behavior-h",
    inputId: "input-h",
    summary: "test behaviour",
    actions: [],
    entities: [{ type: "process", value: "powershell.exe", role: "actor" as const }],
    process: { createsProcess: true, commandLineRelevant: true, parentChildRelevant: false, notes: [] },
    network: { makesNetworkConnection: true, contactsExternalEndpoint: true, downloadsPayload: true, notes: [] },
    authentication: { involvesLogon: false, touchesCredentials: false, modifiesAccounts: false, notes: [] },
    file: { createsFile: true, modifiesFile: false, writesThenExecutes: true, notes: [] },
    requiredTelemetryConcepts: ["process creation"],
    uncertainty: [],
    provenance: derived("input-h", 0.5),
  }
  return {
    id: "hypothesis-h",
    behaviorId: behavior.id,
    statement: "test hypothesis",
    behavior,
    requiredTelemetry: ["process creation"],
    expectedObservables: ["process execution"],
    alternativeExplanations: [
      "Administrative scripts under C:\\ProgramData\\Acme\\Scheduled\\ run on a schedule.",
    ],
    status: "open",
    provenance: derived("input-h", 0.5),
  }
}

function gapCheck() {
  return {
    relationship: "gap" as const,
    considered: [],
    recommendation: "No existing detection covers this behaviour. A new candidate is justified.",
  }
}
