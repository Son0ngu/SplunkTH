/**
 * The domain primitives — brief §3, §5, §6, §11, §13, §20, §21.
 *
 * The end-to-end suite proves the loop closes. This one proves the pieces the
 * loop is made of behave correctly in the cases the happy path never reaches,
 * which is where a hunt actually goes wrong:
 *
 *   §3   provenance is mandatory and the two planes are distinguishable
 *   §5   the interpreter refuses to emit SPL
 *   §6   a hypothesis status can only move once, and only from `open`
 *   §11  a mapping is only as trustworthy as its weakest column
 *   §13  stages escalate one at a time and never jump to a raw dump
 *   §20  the evidence ledger is append-only and keeps both stances
 *   §21  a null result on unusable telemetry is NOT a refutation
 *
 * The last one is the most important assertion in the file. §21's failure mode
 * is a hunt that reports "not present" when the honest answer is "could not be
 * asked", and that mistake is invisible from the outside — both produce an
 * unsupported verdict and no detection.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { ThreatInterpreter } from "../../src/threat-hunting/planning/threat-interpreter.ts"
import { HypothesisBuilder } from "../../src/threat-hunting/planning/hypothesis-builder.ts"
import { QueryPlanner, escalate } from "../../src/threat-hunting/planning/query-planner.ts"
import { EvidenceAnalyzer } from "../../src/threat-hunting/analysis/evidence-analyzer.ts"
import { InMemoryEvidenceLedger } from "../../src/threat-hunting/analysis/evidence-ledger.ts"
import { canTransition, transition } from "../../src/threat-hunting/types/hypothesis.ts"
import { FakeKnowledgeProvider } from "../../src/threat-hunting/knowledge/fake-knowledge-provider.ts"
import { FakeSplunkProvider } from "../../src/threat-hunting/splunk/fake-splunk-provider.ts"
import { TelemetryMapper } from "../../src/threat-hunting/planning/telemetry-mapper.ts"
import { derived, knowledge, live, resolvePreference, userFact } from "../../src/threat-hunting/types/provenance.ts"
import type { ThreatInput } from "../../src/threat-hunting/types/threat.ts"
import type { ReducedEvidence } from "../../src/threat-hunting/types/evidence.ts"
import type { QueryIntent } from "../../src/threat-hunting/types/query.ts"
import type { SearchOutcome } from "../../src/threat-hunting/splunk/splunk-provider.ts"

// ── §3: provenance ──────────────────────────────────────────────────────────

describe("§3 — provenance is mandatory and names its source", () => {
  it("builds each provenance kind with the right source", () => {
    assert.equal(knowledge("kb#1", 0.9, "2026-03-15T00:00:00.000Z").source, "knowledge")
    assert.equal(live("splunk", 1, "2026-09-01T00:00:00.000Z").source, "live-splunk")
    assert.equal(derived("hypothesis:1", 0.7).source, "derived")
    assert.equal(userFact("analyst said so").source, "user")
  })

  it("keeps a knowledge fact and a live fact distinguishable, never merged", () => {
    // §2: "Never merge the two concepts into one untyped RAG blob." The source
    // field is what keeps them apart, so it must survive construction.
    const claim = knowledge("kb#field.process_name", 0.9, "2026-03-15T00:00:00.000Z")
    const observation = live("fake-splunk", 1, "2026-09-01T00:00:00.000Z")
    assert.notEqual(claim.source, observation.source)
    assert.ok(claim.observedAt !== undefined && observation.observedAt !== undefined)
    // §10: the knowledge fact keeps its own (older) date rather than being
    // overwritten by the live one.
    assert.notEqual(claim.observedAt, observation.observedAt)
  })

  it("resolves a conflict in favour of live evidence", () => {
    // §10: "live evidence wins for query execution" — but the knowledge fact is
    // recorded, not deleted, which is what `resolvePreference` reports.
    const resolution = resolvePreference(
      "process_name",
      { value: "coverage 0.9 (documented)", provenance: knowledge("kb#f", 0.9, "2026-03-15T00:00:00.000Z") },
      { value: "coverage 0.12 (observed)", provenance: live("splunk", 1, "2026-09-01T00:00:00.000Z") },
    )
    // Live won.
    assert.equal(resolution.value, "coverage 0.12 (observed)")
    assert.equal(resolution.provenance.source, "live-splunk")
    // §10: and the losing fact is still on the record rather than discarded.
    assert.equal(resolution.disagreement.resolvedBy, "live-splunk")
    assert.equal(resolution.disagreement.knowledgeSays, "coverage 0.9 (documented)")
    assert.equal(resolution.disagreement.liveSays, "coverage 0.12 (observed)")
    assert.ok(resolution.disagreement.reason.length > 0)
  })
})

// ── §5: the interpreter ─────────────────────────────────────────────────────

describe("§5 — the interpreter describes behaviour and refuses to write SPL", () => {
  it("extracts the behaviour surfaces from a threat description", () => {
    const behavior = new ThreatInterpreter().interpret(POWERSHELL_DOWNLOAD)
    assert.equal(behavior.process.createsProcess, true)
    assert.equal(behavior.network.downloadsPayload, true)
    assert.equal(behavior.process.commandLineRelevant, true)
    assert.ok(behavior.requiredTelemetryConcepts.length >= 3)
  })

  it("emits NO SPL — no index, no sourcetype, no pipe command", () => {
    // §5: "Must NOT design PoC text → SPL directly." The interpreter knows
    // nothing about this enterprise's telemetry, so any field name in its
    // output would be a guess presented as a fact.
    const behavior = new ThreatInterpreter().interpret(POWERSHELL_DOWNLOAD)
    const serialized = JSON.stringify(behavior)
    assert.ok(!/\bindex=/.test(serialized), "the interpreter named an index")
    assert.ok(!/\bsourcetype=/.test(serialized), "the interpreter named a sourcetype")
    assert.ok(!/\|\s*(stats|tstats|fields|head)\b/.test(serialized), "the interpreter emitted a command")
  })

  it("records uncertainty rather than silently matching nothing", () => {
    // §5's honest consequence: a rule-based interpreter knows what it was
    // written to recognise and is blind to the rest. That must be reported.
    const behavior = new ThreatInterpreter().interpret({
      id: "obscure",
      kind: "idea",
      title: "Something unusual",
      text: "A bespoke in-house utility does a thing that no pattern here describes.",
    })
    assert.ok(
      behavior.uncertainty.length > 0,
      "an unrecognised description must produce an uncertainty note, not a silent empty behaviour",
    )
  })

  it("marks an `idea` kind as a weaker basis than a PoC", () => {
    const asIdea = new ThreatInterpreter().interpret({ ...POWERSHELL_DOWNLOAD, kind: "idea" })
    const asPoc = new ThreatInterpreter().interpret({ ...POWERSHELL_DOWNLOAD, kind: "poc" })
    assert.ok(
      asIdea.uncertainty.length > asPoc.uncertainty.length,
      "an idea is a weaker basis for a hunt than a PoC and must say so",
    )
  })
})

// ── §6: the hypothesis lifecycle ────────────────────────────────────────────

describe("§6 — a hypothesis status moves once, and only from open", () => {
  it("allows every terminal move from open", () => {
    for (const target of ["supported", "refuted", "inconclusive"] as const) {
      assert.equal(canTransition("open", target), true)
    }
  })

  it("refuses any move out of a terminal status", () => {
    // The failure this prevents: a hunt that supports a hypothesis, then
    // refutes it on a later round because a refinement found nothing. The
    // status would oscillate and the detection candidate's justification would
    // depend on which round happened to run last.
    for (const from of ["supported", "refuted", "inconclusive"] as const) {
      assert.equal(canTransition(from, "open"), false)
      assert.equal(canTransition(from, "supported"), false)
      assert.equal(canTransition(from, "refuted"), false)
    }
  })

  it("throws rather than silently ignoring an illegal move", () => {
    const hypothesis = new HypothesisBuilder().build(
      POWERSHELL_DOWNLOAD,
      new ThreatInterpreter().interpret(POWERSHELL_DOWNLOAD),
    )
    const moved = transition(hypothesis, "supported", "assessment-1", "observed", "derived")
    assert.equal(moved.hypothesis.status, "supported")

    assert.throws(
      () => transition(moved.hypothesis, "refuted", "assessment-2", "later round", "derived"),
      /cannot transition|illegal/i,
    )
  })

  it("carries alternative explanations, because a hypothesis without them is a conclusion", () => {
    const behavior = new ThreatInterpreter().interpret(POWERSHELL_DOWNLOAD)
    const hypothesis = new HypothesisBuilder().build(POWERSHELL_DOWNLOAD, behavior)
    assert.ok(
      hypothesis.alternativeExplanations.length > 0,
      "§6 requires the benign producers to be named before the hunt begins",
    )
  })
})

// ── §11: telemetry mapping ──────────────────────────────────────────────────

describe("§11 — mapping is only as trustworthy as its weakest column", () => {
  it("maps the synthetic enterprise's concepts onto real fields", async () => {
    const result = await mapScenario()
    assert.ok(result.mappings.length > 0)
    for (const mapping of result.mappings) {
      assert.ok(mapping.index.length > 0, "every mapping must name an index")
      assert.ok(Object.keys(mapping.fieldMapping).length > 0)
      assert.ok(mapping.reason.length > 0, "every mapping must state why it was chosen")
    }
  })

  it("does not map a field the live plane does not have", async () => {
    const result = await mapScenario()
    for (const mapping of result.mappings) {
      assert.ok(
        !Object.values(mapping.fieldMapping).includes("signature_status"),
        "a documented-but-absent field reached a mapping",
      )
    }
  })

  it("records the knowledge/live disagreement it found", async () => {
    const result = await mapScenario()
    // The synthetic environment plants `parent_process_name` at 12% coverage
    // against a 0.9-confidence knowledge claim. §10 requires the disagreement
    // be recorded rather than overwritten.
    assert.ok(
      result.disagreements.length > 0,
      "the synthetic environment plants a disagreement; the mapper must find it",
    )
  })

  it("refuses to plan when nothing mapped", () => {
    const planner = new QueryPlanner()
    const hypothesis = new HypothesisBuilder().build(
      POWERSHELL_DOWNLOAD,
      new ThreatInterpreter().interpret(POWERSHELL_DOWNLOAD),
    )
    const planned = planner.plan(hypothesis, {
      hypothesisId: hypothesis.id,
      mappings: [],
      unmappedConcepts: [
        { concept: "process creation", reason: "no telemetry", knowledgeClaimsCoverage: false },
      ],
      disagreements: [],
      sufficientForQueryPlanning: false,
    }, emptyEnvironment())
    assert.equal(planned.intents.length, 0)
    // §11: "Do not generate SPL until enough telemetry mapping exists."
    assert.match(planned.rationale, /no sufficient telemetry mapping|inconclusive/i)
  })
})

// ── §13: progressive stages ─────────────────────────────────────────────────

describe("§13 — stages escalate one at a time from cheapest to most expensive", () => {
  it("escalates through the documented order", () => {
    assert.equal(escalate("DISCOVERY"), "AGGREGATION")
    assert.equal(escalate("AGGREGATION"), "CANDIDATE")
    assert.equal(escalate("CANDIDATE"), "EVIDENCE")
    assert.equal(escalate("EVIDENCE"), "VALIDATION")
    assert.equal(escalate("VALIDATION"), "VALIDATION", "the most expensive stage is terminal")
  })

  it("never skips a stage — a count never jumps straight to a raw dump", () => {
    // One escalation at a time is what stops a hunt responding to an
    // inconclusive count by retrieving every raw event.
    let stage: ReturnType<typeof escalate> = "DISCOVERY"
    const seen: string[] = [stage]
    for (let step = 0; step < 10; step += 1) {
      stage = escalate(stage)
      seen.push(stage)
    }
    assert.deepEqual(seen.slice(0, 5), ["DISCOVERY", "AGGREGATION", "CANDIDATE", "EVIDENCE", "VALIDATION"])
  })

  it("plans the cheapest sufficient stage for a verified mapping", async () => {
    const result = await mapScenario()
    const hypothesis = new HypothesisBuilder().build(
      POWERSHELL_DOWNLOAD,
      new ThreatInterpreter().interpret(POWERSHELL_DOWNLOAD),
    )
    const planned = new QueryPlanner().plan(hypothesis, result, emptyEnvironment())
    assert.ok(planned.intents.length > 0)
    for (const intent of planned.intents) {
      assert.ok(
        intent.stage === "DISCOVERY" || intent.stage === "AGGREGATION",
        `a certified mapping should not need ${intent.stage}`,
      )
    }
  })
})

// ── §20: the evidence ledger ────────────────────────────────────────────────

describe("§20 — the ledger records what was learned and is append-only", () => {
  it("keeps supporting and refuting findings distinguishable", () => {
    const ledger = new InMemoryEvidenceLedger()
    ledger.append(entry("e1", "supporting"))
    ledger.append(entry("e2", "refuting"))
    ledger.append(entry("e3", "neutral"))

    assert.equal(ledger.all().length, 3)
    assert.equal(ledger.byStance("hypothesis-h").supporting.length, 1)
    assert.equal(ledger.byStance("hypothesis-h").refuting.length, 1)
    assert.equal(ledger.byStance("hypothesis-h").neutral.length, 1)
  })

  it("never loses an entry as later findings arrive", () => {
    // §20's purpose is that a hypothesis's justification survives the rounds
    // that followed it. An entry replaced by a later one cannot do that.
    const ledger = new InMemoryEvidenceLedger()
    for (let index = 0; index < 5; index += 1) ledger.append(entry(`e${index}`, "supporting"))
    assert.deepEqual(
      ledger.all().map((record) => record.id),
      ["e0", "e1", "e2", "e3", "e4"],
    )
  })

  it("scopes findings to their hypothesis", () => {
    const ledger = new InMemoryEvidenceLedger()
    ledger.append({ ...entry("e1", "supporting"), hypothesisId: "h1" })
    ledger.append({ ...entry("e2", "supporting"), hypothesisId: "h2" })
    assert.equal(ledger.forHypothesis("h1").length, 1)
    assert.equal(ledger.forHypothesis("h2").length, 1)
  })
})

// ── §21: the analyzer's most important branch ───────────────────────────────

describe("§21 — a null result on unusable telemetry is not a refutation", () => {
  it("reports `inconclusive`, not `refuted`, when coverage was insufficient", () => {
    // This is the assertion the file exists for. "We looked and it was not
    // there" and "we could not look" are both empty result sets, and a hunt
    // that conflates them reports a negative finding it has not earned.
    const analyzer = new EvidenceAnalyzer()
    const hypothesis = new HypothesisBuilder().build(
      POWERSHELL_DOWNLOAD,
      new ThreatInterpreter().interpret(POWERSHELL_DOWNLOAD),
    )
    const unusable = {
      hypothesisId: hypothesis.id,
      mappings: [],
      unmappedConcepts: [
        {
          concept: "process creation",
          reason: "no live telemetry for this concept",
          knowledgeClaimsCoverage: true,
        },
      ],
      disagreements: [],
      // §11: nothing mapped, so the mapper certified nothing. This flag is what
      // the analyzer reads to decide whether a null result can mean anything.
      sufficientForQueryPlanning: false,
    }
    const assessment = analyzer.analyze(
      {
        hypothesis,
        intent: bareIntent(),
        evidence: emptyEvidenceWithNoRows(),
        mapping: unusable,
      },
      [],
    )
    assert.equal(assessment.verdict, "inconclusive")
    assert.match(
      assessment.reasoning,
      /not usable|describes the data/i,
      `the inconclusive verdict must say the telemetry could not answer, got: ${assessment.reasoning}`,
    )
  })

  it("does refute when the telemetry was usable and genuinely returned nothing", () => {
    const analyzer = new EvidenceAnalyzer()
    const hypothesis = new HypothesisBuilder().build(
      POWERSHELL_DOWNLOAD,
      new ThreatInterpreter().interpret(POWERSHELL_DOWNLOAD),
    )
    // The `refuted` verdict requires BOTH halves, and this fixture supplies
    // both deliberately. `sufficientForQueryPlanning` alone is not enough:
    // `#coverageInsufficient` reads a per-concept reason off the mappings too,
    // so a test that set only the boolean would be asking the analyzer to
    // refute on the strength of a flag while its own per-concept evidence said
    // the opposite. A verified mapping is what makes the null result mean
    // something — and note the fixture is otherwise identical to the
    // `inconclusive` case above, which is the point: the two verdicts turn on
    // whether the telemetry could have answered, not on whether rows came back.
    const assessment = analyzer.analyze(
      {
        hypothesis,
        intent: bareIntent(),
        evidence: emptyEvidenceWithNoRows(),
        mapping: {
          hypothesisId: hypothesis.id,
          mappings: [verifiedProcessMapping(hypothesis.id)],
          unmappedConcepts: [],
          disagreements: [],
          sufficientForQueryPlanning: true,
        },
      },
      [],
    )
    assert.equal(assessment.verdict, "refuted")
  })

  it("does NOT refute when the same emptiness came from a run that established nothing", () => {
    // TW-07 (§28). The fixture pair is the assertion: this test and the one
    // above pass the SAME verified mapping, the SAME hypothesis and the SAME
    // zero rows, and differ in exactly one field — what the transport said the
    // run did. If the verdict tracked the row count, these two would be
    // identical, and the whole class of "we could not read the answer" would
    // keep arriving downstream as a refuted hypothesis.
    const analyzer = new EvidenceAnalyzer()
    const hypothesis = new HypothesisBuilder().build(
      POWERSHELL_DOWNLOAD,
      new ThreatInterpreter().interpret(POWERSHELL_DOWNLOAD),
    )
    const usableTelemetry = {
      hypothesisId: hypothesis.id,
      mappings: [verifiedProcessMapping(hypothesis.id)],
      unmappedConcepts: [],
      disagreements: [],
      sufficientForQueryPlanning: true,
    }

    for (const outcome of ["unknown", "partial", "insufficient-environment", "complete"] as const) {
      const assessment = analyzer.analyze(
        {
          hypothesis,
          intent: bareIntent(),
          evidence: emptyEvidenceWithNoRows(outcome),
          mapping: usableTelemetry,
        },
        [],
      )

      assert.equal(assessment.verdict, "inconclusive", `\`${outcome}\` must not refute`)
      // And it must not SAY the negative either. The verdict is the machine's
      // reading; the reasoning is the one a human quotes into a report, and a
      // sentence beginning "No events matched" beside a run nobody could read
      // is how the old verdict survives its own fix.
      assert.ok(
        !/^No events matched/u.test(assessment.reasoning),
        `the reasoning for \`${outcome}\` must not assert the absence: ${assessment.reasoning}`,
      )
      assert.match(assessment.reasoning, /did not establish a negative/u)
    }
  })

  it("keeps the refuting verdict for the one outcome that earns it", () => {
    // The control for the loop above: `no-data` still refutes through the same
    // code path, so the fix narrowed the branch rather than disabling it.
    const analyzer = new EvidenceAnalyzer()
    const hypothesis = new HypothesisBuilder().build(
      POWERSHELL_DOWNLOAD,
      new ThreatInterpreter().interpret(POWERSHELL_DOWNLOAD),
    )
    const assessment = analyzer.analyze(
      {
        hypothesis,
        intent: bareIntent(),
        evidence: emptyEvidenceWithNoRows("no-data"),
        mapping: {
          hypothesisId: hypothesis.id,
          mappings: [verifiedProcessMapping(hypothesis.id)],
          unmappedConcepts: [],
          disagreements: [],
          sufficientForQueryPlanning: true,
        },
      },
      [],
    )

    assert.equal(assessment.verdict, "refuted")
  })

  it("requests the next intent through the planner, never raw SPL", () => {
    // §21: "Do not directly produce arbitrary SPL here. Next intent returns
    // through QueryPlanner → Optimizer → Guard." So `nextIntent` must be a
    // QueryIntent, which structurally cannot carry SPL.
    const analyzer = new EvidenceAnalyzer()
    const hypothesis = new HypothesisBuilder().build(
      POWERSHELL_DOWNLOAD,
      new ThreatInterpreter().interpret(POWERSHELL_DOWNLOAD),
    )
    const assessment = analyzer.analyze(
      {
        hypothesis,
        intent: bareIntent(),
        evidence: evidenceWithBroadShapeOnly(),
        mapping: {
          hypothesisId: hypothesis.id,
          mappings: [],
          unmappedConcepts: [],
          disagreements: [],
          sufficientForQueryPlanning: true,
        },
      },
      [],
    )
    if (assessment.nextIntent !== undefined) {
      const serialized = JSON.stringify(assessment.nextIntent)
      assert.ok(!/\bspl\b/i.test(serialized), `the next intent carried SPL: ${serialized}`)
      assert.ok(!/\|\s*stats\b/.test(serialized), "the next intent carried a pipe command")
    }
  })
})

// ── fixtures ────────────────────────────────────────────────────────────────

const POWERSHELL_DOWNLOAD: ThreatInput = {
  id: "threat-1",
  kind: "threat-intelligence",
  title: "Detect suspicious PowerShell download activity",
  text: [
    "Reported activity: a PowerShell process retrieves a remote payload and executes it.",
    "The command line uses DownloadString or IEX against an external host.",
    "The window is hidden to avoid user interaction.",
  ].join(" "),
}

async function mapScenario() {
  const knowledge = new FakeKnowledgeProvider()
  const splunk = new FakeSplunkProvider()
  const hypothesis = new HypothesisBuilder().build(
    POWERSHELL_DOWNLOAD,
    new ThreatInterpreter().interpret(POWERSHELL_DOWNLOAD),
  )
  const { indexes, sourcetypes } = await knowledge.lookupTelemetry(hypothesis.requiredTelemetry)
  const fields = (
    await Promise.all(sourcetypes.map((entry) => knowledge.lookupFields(entry.name)))
  ).flat()
  const liveSourcetypes = await splunk.discoverSourcetypes()
  const liveFields = (
    await Promise.all(liveSourcetypes.map((entry) => splunk.profileFields(entry.name, entry.index)))
  ).flat()
  return new TelemetryMapper().map(
    hypothesis,
    {
      indexes,
      sourcetypes,
      fields,
      dataModels: [],
      guidelines: [],
      existingDetections: [],
      sourceId: knowledge.sourceId,
      retrievedAt: "",
    },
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
}

function emptyEnvironment() {
  return {
    indexes: [],
    sourcetypes: [],
    fields: [],
    dataModels: [],
    guidelines: [],
    lastVerifiedAt: "",
    disagreements: [],
  }
}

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

function emptyEvidenceWithNoRows(outcome: SearchOutcome = "no-data"): ReducedEvidence {
  return {
    queryId: "q",
    hypothesisId: "hypothesis-h",
    totalEvents: 0,
    returnedRows: 0,
    timeRangeSeconds: 7 * 24 * 60 * 60,
    // `no-data` by default — the transport's own word for "the search ran over
    // this window and matched nothing". It is the ONLY outcome that earns the
    // `no-rows` warning below (§28), so the fixture states it rather than
    // leaving it to be assumed, and takes an override so a test can hold the
    // emptiness fixed and vary only what the RUN reported.
    outcome,
    topValues: [],
    distributions: [],
    entities: [],
    representativeSamples: [],
    warnings:
      outcome === "no-data"
        ? [{ code: "no-rows", message: "the bounded search returned no matching events" }]
        : [
            {
              code: "negative-unestablished",
              message: `the search returned no rows, but the run reported \`${outcome}\` rather than an empty completion`,
            },
          ],
    reduction: { inputRows: 0, outputTopValues: 0, samplesKept: 0, samplesDropped: 0 },
  }
}

/** Events matched the broad shape but showed no distinguishing property. */
function evidenceWithBroadShapeOnly(): ReducedEvidence {
  return {
    queryId: "q",
    hypothesisId: "hypothesis-h",
    totalEvents: 412,
    returnedRows: 3,
    timeRangeSeconds: 7 * 24 * 60 * 60,
    outcome: "complete",
    topValues: [],
    distributions: [
      {
        field: "process_name",
        total: 412,
        topValues: [{ value: "powershell.exe", count: 412 }],
        truncated: false,
      },
    ],
    entities: [
      { field: "host_name", value: "host-001", count: 412 },
      { field: "user_name", value: "user-a", count: 412 },
      { field: "process_name", value: "powershell.exe", count: 412 },
    ],
    representativeSamples: [
      {
        queryId: "q",
        fields: { host_name: "host-001", process_name: "powershell.exe", count: "412" },
        selectedBecause: "test fixture",
      },
    ],
    warnings: [],
    reduction: { inputRows: 412, outputTopValues: 1, samplesKept: 1, samplesDropped: 411 },
  }
}

function entry(id: string, stance: "supporting" | "refuting" | "neutral") {
  return {
    id,
    hypothesisId: "hypothesis-h",
    queryId: "q",
    finding: `finding ${id}`,
    stance,
    confidence: 0.6,
    provenance: derived("test", 0.6),
    supportingValues: [],
    sampleReferences: [],
    timestamp: "2026-09-01T00:00:00.000Z",
  }
}

/** A mapping the live plane certified, so a null result can mean something. */
function verifiedProcessMapping(hypothesisId: string) {
  return {
    id: "mapping-process",
    hypothesisId,
    observable: "process execution",
    concept: "process creation",
    index: "endpoint",
    sourcetype: "acme:process",
    fieldMapping: { host: "host_name", "process name": "process_name" },
    confidence: 0.9,
    provenance: derived("test", 0.9),
    verification: "verified" as const,
    reason: "observed with full coverage on acme:process",
  }
}
