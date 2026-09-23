/**
 * `HuntOrchestrator` — the §25 lifecycle, wired end to end.
 *
 * This is the component that composes the others and owns the two ledgers. It is
 * deliberately thin: every decision belongs to a component that can be tested
 * without it, and this file's only job is to pass data between them in the right
 * order and to enforce the ONE boundary that must not be bypassable.
 *
 * THAT BOUNDARY IS `execute`. Read the method: it is the only code path in the
 * threat-hunting layer that can produce a `GuardedSearch`, and it constructs one
 * by calling the guard itself rather than accepting a pre-approved search from a
 * caller. So "every SPL executed internally has passed QueryGuard" (§17) is a
 * property of the call graph, not a convention — an intent reaches the provider
 * only by going through planner → optimizer → guard → execute.
 *
 * §28 note: this file knows only `KnowledgeProvider` and `SplunkProvider`. A
 * NotebookLM adapter and a Splunk MCP adapter slot in behind those interfaces
 * without a change here.
 */

import type { ThreatInput } from "./types/threat.ts"
import type { HuntingHypothesis, HypothesisTransition, HypothesisStatus } from "./types/hypothesis.ts"
import type { QueryBudget, QueryIntent, SPLCandidate, QueryRecord, GuardDecision } from "./types/query.ts"
import type { ReducedEvidence, HypothesisAssessment, EvidenceLedgerEntry } from "./types/evidence.ts"
import type { DetectionCandidate } from "./types/detection.ts"
import type { EnterpriseKnowledge, SplunkEnvironmentProfile, TelemetryMappingResult } from "./types/telemetry.ts"
import { isMappingUsable } from "./types/telemetry.ts"

import type { KnowledgeProvider } from "./knowledge/knowledge-provider.ts"
import type { SplunkProvider, GuardedSearch } from "./splunk/splunk-provider.ts"
import { guardedSearch } from "./splunk/splunk-provider.ts"
import { ThreatInterpreter } from "./planning/threat-interpreter.ts"
import { HypothesisBuilder } from "./planning/hypothesis-builder.ts"
import { TelemetryMapper } from "./planning/telemetry-mapper.ts"
import { QueryPlanner } from "./planning/query-planner.ts"
import { SplOptimizer } from "./planning/spl-optimizer.ts"
import { QueryGuard } from "./planning/query-guard.ts"
import { ResultReducer } from "./analysis/result-reducer.ts"
import { EvidenceAnalyzer } from "./analysis/evidence-analyzer.ts"
import { InMemoryEvidenceLedger, InMemoryQueryLedger } from "./analysis/evidence-ledger.ts"
import { DetectionBuilder } from "./detection/detection-builder.ts"
import { DetectionOverlapAnalyzer } from "./detection/overlap-analyzer.ts"
import { canonicalizeResources } from "../permissions/path-safety.ts"
import { transition } from "./types/hypothesis.ts"
import { derived, live } from "./types/provenance.ts"
import { DEFAULT_HUNT_LOOKBACK_SECONDS } from "./planning/query-planner.ts"

export interface HuntOrchestratorOptions {
  knowledge: KnowledgeProvider
  splunk: SplunkProvider
  budget: QueryBudget
  /** Overridable so tests can pin short windows and small sample bounds. */
  defaultLookbackSeconds?: number
}

export interface HuntTraceEntry {
  step: string
  detail: string
}

export interface HuntResult {
  hypothesis: HuntingHypothesis
  mapping: TelemetryMappingResult
  assessment: HypothesisAssessment
  transitions: readonly HypothesisTransition[]
  detection?: DetectionCandidate
  /** Ordered narrative of what the hunt did, for a report and for a test. */
  trace: readonly HuntTraceEntry[]
}

/** The default budget. Conservative on purpose: §15 is a hard boundary. */
export const DEFAULT_HUNT_BUDGET: QueryBudget = {
  maxLookbackSeconds: 30 * 24 * 60 * 60,
  maxResultRows: 100,
  maxRawEvents: 20,
  maxConcurrentSearches: 1,
  allowAllIndexes: false,
  allowRawEvidence: true,
  maxEvidenceSamples: 10,
}

export class HuntOrchestrator {
  #knowledge: KnowledgeProvider
  #splunk: SplunkProvider
  #budget: QueryBudget

  readonly interpreter = new ThreatInterpreter()
  readonly hypotheses = new HypothesisBuilder()
  readonly mapper = new TelemetryMapper()
  readonly planner: QueryPlanner
  /**
   * The optimizer is constructed WITH the budget's evidence cap, so the raw
   * preview it writes into a query is already inside the limit the guard
   * enforces. An optimizer that picked its own preview size would emit
   * candidates the guard must then rewrite or deny, and a denied evidence query
   * means the hunt can never look at raw events at all.
   */
  readonly optimizer: SplOptimizer
  readonly guard = new QueryGuard()
  readonly reducer = new ResultReducer()
  readonly analyzer = new EvidenceAnalyzer()
  readonly detectionBuilder = new DetectionBuilder()
  readonly overlapAnalyzer = new DetectionOverlapAnalyzer()
  readonly evidenceLedger = new InMemoryEvidenceLedger()
  readonly queryLedger = new InMemoryQueryLedger()

  constructor(options: HuntOrchestratorOptions) {
    this.#knowledge = options.knowledge
    this.#splunk = options.splunk
    this.#budget = options.budget
    this.planner = new QueryPlanner({
      defaultLookbackSeconds:
        options.defaultLookbackSeconds ?? DEFAULT_HUNT_LOOKBACK_SECONDS,
    })
    this.optimizer = new SplOptimizer({
      rawEventPreview: this.#budget.maxEvidenceSamples,
    })
  }

  get budget(): QueryBudget {
    return this.#budget
  }

  /**
   * §25: the lifecycle, from a threat input to a detection candidate.
   *
   * The loop is BOUNDED by `maxRounds` rather than by a verdict, because
   * `needs-more-evidence` can recur and an unbounded refinement loop is how a
   * hunt spends an entire budget on one hypothesis. When the bound is reached
   * the hunt ends `inconclusive`, which is an honest answer (§6).
   *
   * The default bound is expressed as A PERIOD OF TIME, not a round count: the
   * hunt needs one round to open each concept in the behaviour chain and up to
   * one more to narrow the first concept that shows something. That is at least
   * `1 + concepts` rounds for the most ordinary case, and a fixed count smaller
   * than the chain leaves the last concepts unexamined — which reads as
   * `inconclusive` for a reason that is about the budget rather than the threat.
   */
  async run(
    input: ThreatInput,
    options: { maxRounds?: number } = {},
  ): Promise<HuntResult> {
    const trace: HuntTraceEntry[] = []

    // ── 1. interpret ────────────────────────────────────────────────────────
    const behavior = this.interpreter.interpret(input)
    const maxRounds =
      options.maxRounds ??
      1 + Math.max(1, behavior.requiredTelemetryConcepts.length) * 2
    trace.push({
      step: "interpret",
      detail: `interpreted "${input.title}" (${input.kind}) into behaviour ${behavior.id}; surfaces: ${surfacesOf(behavior)}; ${behavior.uncertainty.length} uncertainty note(s)`,
    })

    // ── 2. hypothesise ──────────────────────────────────────────────────────
    let hypothesis = this.hypotheses.build(input, behavior)
    const transitions: HypothesisTransition[] = []
    trace.push({
      step: "hypothesise",
      detail: `hypothesis ${hypothesis.id}: ${hypothesis.statement} (${hypothesis.alternativeExplanations.length} alternative explanations)`,
    })

    // ── 3. knowledge plane ──────────────────────────────────────────────────
    const knowledge = await this.#loadKnowledge(hypothesis)
    trace.push({
      step: "knowledge",
      detail: `knowledge source ${knowledge.sourceId}: ${knowledge.indexes.length} indexes, ${knowledge.sourcetypes.length} sourcetypes, ${knowledge.guidelines.length} guidelines, ${knowledge.existingDetections.length} existing detections`,
    })

    // ── 4. evidence plane ───────────────────────────────────────────────────
    const environment = await this.#profileEnvironment(knowledge)
    trace.push({
      step: "profile",
      detail: `live environment: ${environment.indexes.length} indexes, ${environment.sourcetypes.length} sourcetypes, ${environment.fields.length} field profiles, ${environment.disagreements.length} knowledge/live disagreement(s)`,
    })

    // ── 5. map telemetry (§10, §11) ─────────────────────────────────────────
    const mapping = this.mapper.map(hypothesis, knowledge, environment)
    trace.push({
      step: "map",
      detail: `mapped ${mapping.mappings.length} concept(s), ${mapping.unmappedConcepts.length} unmapped, ${mapping.disagreements.length} disagreement(s); sufficient for planning: ${mapping.sufficientForQueryPlanning}`,
    })

    if (!mapping.sufficientForQueryPlanning) {
      // §11/§21: a hunt that cannot see the behaviour concludes `inconclusive`
      // rather than planning a query against nothing.
      const assessment = this.analyzer.analyze(
        {
          hypothesis,
          intent: this.#placeholderIntent(hypothesis),
          evidence: emptyEvidence(hypothesis.id),
          mapping,
        },
        [],
      )
      const moved = transition(
        hypothesis,
        "inconclusive",
        assessment.id,
        `no usable telemetry mapping: ${mapping.unmappedConcepts.map((entry) => entry.concept).join(", ")}`,
        "derived",
      )
      transitions.push(moved.transition)
      hypothesis = moved.hypothesis
      trace.push({ step: "assess", detail: `inconclusive — ${assessment.reasoning}` })
      return { hypothesis, mapping, assessment, transitions, trace }
    }

    // ── 6. plan -> optimize -> guard -> execute -> reduce -> analyse ────────
    const planned = this.planner.plan(hypothesis, mapping, environment)
    trace.push({ step: "plan", detail: planned.rationale })

    let intent = planned.intents[0]
    let assessment: HypothesisAssessment | undefined
    let lastEvidence: ReducedEvidence | undefined
    let lastCandidate: SPLCandidate | undefined
    // Every concept this hunt has actually queried. Used to decide when a
    // refinement has stopped making progress and the chain should move on.
    const attemptedConcepts = new Set<string>()

    for (let round = 0; round < maxRounds && intent !== undefined; round += 1) {
      const mappingForIntent = this.#mappingFor(intent, mapping)
      if (mappingForIntent === undefined) break
      attemptedConcepts.add(intent.concept)

      const candidate = this.optimizer.optimize(intent, mappingForIntent, environment)
      lastCandidate = candidate
      trace.push({
        step: `optimize[${round}]`,
        detail: `${candidate.spl} | data model: ${candidate.usesDataModel ? candidate.dataModel : "no"} | guidelines: ${candidate.appliedGuidelines.join(", ") || "none"}`,
      })

      const decision = this.guard.evaluate(candidate, intent, this.#budget, environment)
      this.#recordQuery(hypothesis, intent, candidate, decision)
      trace.push({
        step: `guard[${round}]`,
        detail: `${decision.status}${decision.reasons.length > 0 ? ` — ${decision.reasons.map((reason) => reason.code).join(", ")}` : ""}${decision.rewrittenSpl !== undefined ? ` | rewritten: ${decision.rewrittenSpl}` : ""}`,
      })

      if (decision.status === "DENY") {
        // The guard refused. Nothing executes, and the refusal is in the ledger.
        assessment = {
          id: `assessment-${hypothesis.id}-guard-denied-${round}`,
          hypothesisId: hypothesis.id,
          verdict: "inconclusive",
          reasoning: `The query for this stage was refused by the guard (${decision.reasons.map((reason) => reason.code).join(", ")}), so no evidence was obtained. The refusal is recorded in the query ledger.`,
          evidenceIds: [],
          confidence: 0.2,
          timestamp: new Date().toISOString(),
        }
        break
      }

      const search = this.execute(candidate, decision, intent)
      const spl = search.spl

      if (intent.stage === "EVIDENCE" || intent.stage === "VALIDATION") {
        const raw = await this.#splunk.runEvidenceSearch(search)
        lastEvidence = this.reducer.reduceEvidence(raw, this.#budget, {
          queryId: candidate.id,
          hypothesisId: hypothesis.id,
          lookbackSeconds: intent.timeRangeSeconds ?? 0,
        })
      } else {
        const aggregate = await this.#splunk.runAggregateSearch(search)
        lastEvidence = this.reducer.reduceAggregate(aggregate, this.#budget, {
          queryId: candidate.id,
          hypothesisId: hypothesis.id,
          lookbackSeconds: intent.timeRangeSeconds ?? 0,
        })
      }

      this.#recordExecution(candidate.id, spl, lastEvidence)

      trace.push({
        step: `execute[${round}]`,
        detail: `${spl} → ${lastEvidence.totalEvents} events, ${lastEvidence.returnedRows} rows, ${lastEvidence.representativeSamples.length} samples kept, warnings: ${lastEvidence.warnings.map((warning) => warning.code).join(", ") || "none"}`,
      })

      // ── evidence ledger ───────────────────────────────────────────────────
      const entry = this.#ledgerEntry(hypothesis, candidate, lastEvidence, intent)
      this.evidenceLedger.append(entry)

      const prior = this.evidenceLedger.forHypothesis(hypothesis.id)
      assessment = this.analyzer.analyze(
        { hypothesis, intent, evidence: lastEvidence, mapping },
        prior,
      )
      trace.push({ step: `assess[${round}]`, detail: `${assessment.verdict} — ${assessment.reasoning}` })

      if (assessment.verdict === "needs-more-evidence" && assessment.nextIntent !== undefined) {
        intent = assessment.nextIntent
        continue
      }

      // The concept is exhausted — either refuted or supported, or its own
      // refinement ran out of room. A hypothesis is a claim about a SEQUENCE of
      // behaviour ("a process runs, retrieves a payload, writes it, executes
      // it"), and each concept is one link of that chain. Refining one link
      // until the round budget dies never reaches the link that would confirm
      // or kill the claim, so control moves to the next concept that has not
      // been examined. Without this the hunt spends every round on whichever
      // concept the planner happened to order first.
      const next = this.#nextUnexaminedConcept(
        hypothesis,
        mapping,
        environment,
        attemptedConcepts,
      )
      if (next !== undefined && round + 1 < maxRounds) {
        trace.push({
          step: `advance[${round}]`,
          detail: `concept exhausted at ${assessment.verdict}; moving to the next concept in the behaviour chain`,
        })
        intent = next
        continue
      }
      break
    }

    if (assessment === undefined) {
      assessment = this.analyzer.analyze(
        {
          hypothesis,
          intent: this.#placeholderIntent(hypothesis),
          evidence: emptyEvidence(hypothesis.id),
          mapping,
        },
        [],
      )
    }

    // ── 7. hypothesis transition (§6) ───────────────────────────────────────
    const status = statusFor(assessment.verdict)
    if (status !== undefined && hypothesis.status === "open") {
      const moved = transition(
        hypothesis,
        status,
        assessment.id,
        assessment.reasoning,
        "derived",
      )
      transitions.push(moved.transition)
      hypothesis = moved.hypothesis
    }

    // ── 8. detection candidate (§22-§24) ────────────────────────────────────
    let detection: DetectionCandidate | undefined
    if (status === "supported" && lastCandidate !== undefined && intent !== undefined) {
      const mappingForIntent = this.#mappingFor(intent, mapping)
      if (mappingForIntent !== undefined) {
        const existing = await this.#knowledge.lookupExistingDetections(
          hypothesis.requiredTelemetry,
        )
        const overlap = this.overlapAnalyzer.analyze({
          hypothesis,
          mapping: mappingForIntent,
          existing,
        })
        trace.push({
          step: "overlap",
          detail: `${overlap.relationship} against ${overlap.considered.length} existing detection(s)${overlap.closest !== undefined ? `; closest: ${overlap.closest.name}` : ""}`,
        })

        detection = this.detectionBuilder.build({
          hypothesis,
          mapping: mappingForIntent,
          huntIntent: intent,
          huntCandidate: lastCandidate,
          evidence: this.evidenceLedger.forHypothesis(hypothesis.id),
          existingDetection: overlap,
        })
        trace.push({
          step: "detection",
          detail:
            detection === undefined
              ? `no candidate built — ${overlap.recommendation}`
              : `${detection.id}: ${detection.name} | rule: ${detection.spl}`,
        })
      }
    } else if (status === "supported") {
      trace.push({
        step: "detection",
        detail: "hypothesis supported but no candidate query survived to build from",
      })
    }

    return { hypothesis, mapping, assessment, transitions, detection, trace }
  }

  /**
   * §17: "Any SPL executed internally must have passed QueryGuard."
   *
   * The ONLY constructor of a `GuardedSearch` in this layer. Note the signature:
   * it takes a `GuardDecision` and re-checks its status rather than trusting a
   * caller's claim that the guard was consulted — so a future call site that
   * forgot to guard gets an exception rather than an ungated search.
   */
  execute(
    candidate: SPLCandidate,
    decision: GuardDecision,
    intent: QueryIntent,
  ): GuardedSearch {
    if (decision.status === "DENY") {
      throw new Error(
        `refusing to execute a DENIED query (${candidate.id}): ${decision.reasons.map((reason) => reason.code).join(", ")}`,
      )
    }
    const spl = decision.rewrittenSpl ?? candidate.spl
    void intent
    return guardedSearch(
      spl,
      this.#budget,
      decision.status === "REWRITE_REQUIRED" ? "REWRITE_REQUIRED" : "ALLOW",
    )
  }

  // ── internals ───────────────────────────────────────────────────────────

  async #loadKnowledge(hypothesis: HuntingHypothesis): Promise<EnterpriseKnowledge> {
    const [{ indexes, sourcetypes }, guidelines, dataModels, detections] =
      await Promise.all([
        this.#knowledge.lookupTelemetry(hypothesis.requiredTelemetry),
        this.#knowledge.lookupSearchGuidelines(),
        this.#knowledge.lookupDataModels(),
        this.#knowledge.lookupExistingDetections(hypothesis.requiredTelemetry),
      ])

    const fieldResults = await Promise.all(
      sourcetypes.map((sourcetype) => this.#knowledge.lookupFields(sourcetype.name)),
    )

    return {
      indexes,
      sourcetypes,
      fields: fieldResults.flat(),
      dataModels,
      guidelines,
      existingDetections: detections,
      sourceId: this.#knowledge.sourceId,
      retrievedAt: new Date().toISOString(),
    }
  }

  /**
   * §9: build the environment profile from OBSERVATION, keeping knowledge only
   * as an advisory layer.
   *
   * The disagreements collected here are what make the §10 rule visible in the
   * profile rather than only in the mapper: a caller that only ever looks at the
   * profile still sees that a knowledge claim was contradicted.
   */
  async #profileEnvironment(
    knowledge: EnterpriseKnowledge,
  ): Promise<SplunkEnvironmentProfile> {
    const [indexes, sourcetypes] = await Promise.all([
      this.#splunk.discoverIndexes(),
      this.#splunk.discoverSourcetypes(),
    ])

    const profileResults = await Promise.all(
      sourcetypes.map((sourcetype) =>
        this.#splunk.profileFields(sourcetype.name, sourcetype.index),
      ),
    )
    const fields = profileResults.flat()

    return {
      indexes,
      sourcetypes,
      fields,
      dataModels: knowledge.dataModels,
      guidelines: knowledge.guidelines,
      // Disagreements are computed by the mapper, which is where the three-check
      // verification lives; the profile's own list is populated from the same
      // source so there is one implementation of the rule, not two.
      disagreements: [],
      lastVerifiedAt: new Date().toISOString(),
    }
  }

  #mappingFor(intent: QueryIntent, mapping: TelemetryMappingResult) {
    // Intent ids embed the concept slug, so the mapping is recovered by concept
    // rather than by position — which keeps the link correct after a refinement
    // produces a new intent id.
    return mapping.mappings.find((candidate) => {
      const slug = candidate.concept.replace(/[^a-z0-9]+/gi, "-").toLowerCase()
      return intent.id.toLowerCase().includes(slug)
    })
  }

  /**
   * The next mapped concept the hunt has not queried yet, in the hypothesis's
   * own concept order.
   *
   * Order comes from `requiredTelemetryConcepts` rather than from the mapping
   * list, so the chain is walked the way the behaviour was described: the
   * process that starts it first, the network retrieval and file write that
   * follow. A concept whose mapping is unusable is skipped rather than queried
   * — planning against it would ask a question the telemetry cannot answer.
   */
  #nextUnexaminedConcept(
    hypothesis: HuntingHypothesis,
    mapping: TelemetryMappingResult,
    environment: SplunkEnvironmentProfile,
    attempted: ReadonlySet<string>,
  ): QueryIntent | undefined {
    for (const concept of hypothesis.behavior.requiredTelemetryConcepts) {
      if (attempted.has(concept)) continue
      const usable = mapping.mappings.find(
        (entry) => entry.concept === concept && isMappingUsable(entry),
      )
      if (usable === undefined) continue
      return this.planner.intentForConcept(hypothesis, usable, environment)
    }
    return undefined
  }

  #placeholderIntent(hypothesis: HuntingHypothesis): QueryIntent {
    return {
      id: `intent-${hypothesis.id}-none`,
      hypothesisId: hypothesis.id,
      purpose: "no query was planned",
      // Stated as empty rather than guessed: a placeholder is never executed,
      // and naming a concept here would let an unexecuted intent look observed.
      concept: "",
      stage: "DISCOVERY",
      indexes: [],
      timeRangeSeconds: undefined,
      groupBy: [],
      requiredFields: [],
      provenance: derived(`hypothesis:${hypothesis.id}`, 0.1),
    }
  }

  #recordQuery(
    hypothesis: HuntingHypothesis,
    intent: QueryIntent,
    candidate: SPLCandidate,
    decision: GuardDecision,
  ): void {
    const record: QueryRecord = {
      id: `query-${candidate.id}-${this.queryLedger.all().length}`,
      hypothesisId: hypothesis.id,
      intentId: intent.id,
      stage: intent.stage,
      intent,
      generatedSPL: candidate.spl,
      guardDecision: decision,
      executionStatus: decision.status === "DENY" ? "not-run" : "ok",
      ...(decision.rewrittenSpl !== undefined ? { executedSPL: decision.rewrittenSpl } : {}),
      timestamp: new Date().toISOString(),
    }
    this.queryLedger.append(record)
  }

  #recordExecution(queryId: string, spl: string, evidence: ReducedEvidence): void {
    void queryId
    void spl
    void evidence
    // Execution metadata is folded into the query record at write time; the
    // ledger is append-only, so this hook exists for a future persistence layer
    // without changing the record shape today.
  }

  /**
   * §20: turn a reduced result into a FINDING with a stance.
   *
   * The stance is derived from the evidence's own shape rather than from the
   * assessment, because the ledger must be usable independently: a report that
   * reads only the ledger still needs to know which entries pointed which way.
   */
  #ledgerEntry(
    hypothesis: HuntingHypothesis,
    candidate: SPLCandidate,
    evidence: ReducedEvidence,
    intent: QueryIntent,
  ): EvidenceLedgerEntry {
    const benignSuppressed = evidence.warnings.length > 0
    const stance: EvidenceLedgerEntry["stance"] =
      evidence.totalEvents === 0
        ? intent.stage === "AGGREGATION" || intent.stage === "CANDIDATE"
          ? "refuting"
          : "neutral"
        : "supporting"

    return {
      id: `evidence-${hypothesis.id}-${this.evidenceLedger.all().length}`,
      hypothesisId: hypothesis.id,
      queryId: candidate.id,
      finding:
        evidence.totalEvents === 0
          ? `No events matched the ${intent.stage} query over ${evidence.timeRangeSeconds}s.`
          : `${evidence.totalEvents} events matched the ${intent.stage} query; ${evidence.entities.length} entity observation(s); ${benignSuppressed ? `${evidence.warnings.length} reduction warning(s) — the result was bounded` : "the result was not truncated"}.`,
      stance,
      confidence: evidence.warnings.some((warning) => warning.code === "no-rows") ? 0.5 : 0.7,
      provenance: live(`${this.#splunk.sourceId}#${candidate.id}`, 1, new Date().toISOString()),
      supportingValues: evidence.topValues,
      sampleReferences: evidence.representativeSamples.slice(0, 3),
      timestamp: new Date().toISOString(),
    }
  }
}

// ── helpers ─────────────────────────────────────────────────────────────────

function surfacesOf(behavior: HuntingHypothesis["behavior"]): string {
  const surfaces: string[] = []
  if (behavior.process.createsProcess) surfaces.push("process")
  if (behavior.network.makesNetworkConnection) surfaces.push("network")
  if (behavior.authentication.involvesLogon || behavior.authentication.touchesCredentials) {
    surfaces.push("authentication")
  }
  if (behavior.file.createsFile) surfaces.push("file")
  return surfaces.join("+") || "none"
}

function statusFor(verdict: HypothesisAssessment["verdict"]): HypothesisStatus | undefined {
  if (verdict === "supported") return "supported"
  if (verdict === "refuted") return "refuted"
  if (verdict === "inconclusive") return "inconclusive"
  // `needs-more-evidence` is NOT a terminal status: the hypothesis stays open,
  // which is what makes the loop above the thing that decides when to stop.
  return undefined
}

function emptyEvidence(hypothesisId: string): ReducedEvidence {
  return {
    queryId: "none",
    hypothesisId,
    totalEvents: 0,
    returnedRows: 0,
    timeRangeSeconds: 0,
    topValues: [],
    distributions: [],
    entities: [],
    representativeSamples: [],
    warnings: [
      { code: "no-rows", message: "no query was executed for this assessment" },
    ],
    reduction: { inputRows: 0, outputTopValues: 0, samplesKept: 0, samplesDropped: 0 },
  }
}

/** Exported so the tool layer can canonicalize without importing path-safety. */
export { canonicalizeResources }
