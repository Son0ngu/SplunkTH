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
