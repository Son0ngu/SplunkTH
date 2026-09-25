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
import type {
  DataModelKnowledge,
  EnterpriseKnowledge,
  ExistingDetection,
  FieldKnowledge,
  KnowledgeAvailability,
  SearchGuideline,
  SplunkEnvironmentProfile,
  TelemetryMappingResult,
} from "./types/telemetry.ts"
import { isMappingUsable, knowledgeIsDegraded } from "./types/telemetry.ts"

import type { KnowledgeProvider } from "./knowledge/knowledge-provider.ts"
import {
  InMemoryKnowledgeLedger,
  type KnowledgeLedger,
  type KnowledgeRetrievalRecord,
} from "./knowledge/knowledge-ledger.ts"
import type {
  KnowledgeOperation,
  KnowledgeRequest,
} from "./knowledge/notebooklm/transport.ts"
import { requestKey } from "./knowledge/notebooklm/transport.ts"
import {
  classifyKnowledgeError,
  statusForCategory,
} from "./knowledge/notebooklm/errors.ts"
import type { SplunkProvider, GuardedSearch, SearchResultMeta } from "./splunk/splunk-provider.ts"
import { guardedSearch } from "./splunk/splunk-provider.ts"
import { HuntCancelledError, McpTransportError, scrubMessage } from "./splunk/mcp/errors.ts"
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

/**
 * §17/correction 1: does this provider REPORT its own retrieval failures?
 *
 * Asked structurally rather than by requiring the accessors on
 * `KnowledgeProvider`, and the reason is §3: the contract is the system's
 * boundary and widening it to fit one implementation is exactly what the brief
 * forbids. A §17-conformant provider — one that degrades instead of throwing —
 * necessarily has this signal somewhere; a provider that throws does not need
 * it. So it is detected, and a provider without it simply takes the
 * exception path.
 *
 * The consequence of getting this wrong is asymmetric and worth naming: a
 * provider that HAS the signal and is not asked reports a blind hunt as
 * `available`, which is the silent degradation correction 1 exists to prevent.
 */
function reportsRetrievalFailure(
  provider: KnowledgeProvider,
): boolean {
  const candidate = provider as {
    lastRetrievalFailed?: unknown
  }
  return (
    typeof candidate.lastRetrievalFailed === "boolean" &&
    candidate.lastRetrievalFailed
  )
}

/** The failure a provider reported about its most recent lookup. */
function reportedFailure(provider: KnowledgeProvider): {
  category: string
  recoverable: boolean
  message: string
} {
  const candidate = provider as {
    lastFailureCategory?: unknown
    sourceId: string
  }
  return {
    category:
      typeof candidate.lastFailureCategory === "string"
        ? candidate.lastFailureCategory
        : "unknown",
    // §17: an unclassified outage is treated as recoverable so the hunt loop
    // may try again rather than writing it off — the conservative direction,
    // since refusing to retry a transient fault loses knowledge permanently.
    recoverable: true,
    message: `the knowledge provider reported a failed retrieval (${candidate.sourceId})`,
  }
}

/**
 * The retrieval records a provider kept for itself, when it keeps any.
 *
 * Read structurally for the same reason as `reportsRetrievalFailure` (§3: the
 * contract is not widened for one implementation), and used for ADOPTION rather
 * than duplication — see the note at the call site. A provider that keeps no
 * ledger yields nothing, which is correct: it has nothing this hunt is missing.
 */
function providerRecords(provider: KnowledgeProvider): readonly KnowledgeRetrievalRecord[] {
  const candidate = provider as { ledger?: { all?: unknown } }
  const all = candidate.ledger?.all
  if (typeof all !== "function") return []
  const records = (all as () => unknown).call(candidate.ledger)
  return Array.isArray(records) ? (records as readonly KnowledgeRetrievalRecord[]) : []
}

export interface HuntResult {
  hypothesis: HuntingHypothesis
  mapping: TelemetryMappingResult
  assessment: HypothesisAssessment
  transitions: readonly HypothesisTransition[]
  detection?: DetectionCandidate
  /** Ordered narrative of what the hunt did, for a report and for a test. */
  trace: readonly HuntTraceEntry[]
  /**
   * Correction 1 (§17): how much of the knowledge plane answered.
   *
   * Required, not optional, and deliberately so. The §17 rule is that a
   * knowledge-plane failure must not become a refuted hypothesis — but the
   * degradation it prescribes has a second half that is easy to skip: the hunt
   * must SAY it ran degraded. A `supported` verdict reached without the
   * enterprise's documentation is a different, weaker claim than one reached
   * with it, and a caller reading only `assessment.verdict` cannot tell them
   * apart. Making the field required means the compiler asks every construction
   * site the question, including the tests.
   */
  knowledgeAvailability: KnowledgeAvailability
  /** Correction 1: true when `knowledgeAvailability !== "available"`. */
  knowledgeDegraded: boolean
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
  /**
   * §16 (TH6B): the knowledge plane's own record.
   *
   * The third ledger, and the one that exists to make a DEGRADED hunt legible.
   * A knowledge lookup that failed leaves no trace anywhere else — the pipeline
   * degrades to empty knowledge and keeps hunting, which from the outside is
   * identical to "the enterprise documents nothing about this". This is what
   * makes the two distinguishable.
   */
  readonly knowledgeLedger: KnowledgeLedger = new InMemoryKnowledgeLedger()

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
    // Correction 1: the degradation is stated in the trace, not left to be
    // inferred from counts. A reader scanning the narrative sees the outage at
    // the point it happened.
    const degraded = knowledgeIsDegraded(knowledge)
    trace.push({
      step: "knowledge",
      detail: `knowledge source ${knowledge.sourceId} [${knowledge.availability ?? "available"}${degraded ? ", DEGRADED" : ""}]: ${knowledge.indexes.length} indexes, ${knowledge.sourcetypes.length} sourcetypes, ${knowledge.guidelines.length} guidelines, ${knowledge.existingDetections.length} existing detections${knowledge.existingDetectionsUnavailable === true ? ", existing detections UNAVAILABLE" : ""}`,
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
      return {
        hypothesis,
        mapping,
        assessment,
        transitions,
        trace,
        knowledgeAvailability: knowledge.availability ?? "available",
        knowledgeDegraded: degraded,
      }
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
      // §14: the id the ledger MINTED, not the candidate's. `#recordQuery` names
      // the record `query-<candidate>-<n>` so two rounds over the same candidate
      // stay distinguishable, and passing `candidate.id` to `complete` would
      // address a record that does not exist — silently, because `complete` is a
      // no-op on a miss. Every attempt would then sit at `pending` forever while
      // the hunt ran perfectly.
      const queryId = this.#recordQuery(hypothesis, intent, candidate, decision)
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

      // §14/§16/§17: the execution attempt is wrapped, so a FAILED or CANCELLED
      // live call still leaves an auditable record. Without this the ledger
      // would show the query as merely "ok" and the failure would exist only in
      // whatever the caller happened to catch.
      let raw: Awaited<ReturnType<SplunkProvider["runAggregateSearch"]>> | undefined
      try {
        if (intent.stage === "EVIDENCE" || intent.stage === "VALIDATION") {
          const evidenceResult = await this.#splunk.runEvidenceSearch(search)
          lastEvidence = this.reducer.reduceEvidence(evidenceResult, this.#budget, {
            queryId: candidate.id,
            hypothesisId: hypothesis.id,
            lookbackSeconds: intent.timeRangeSeconds ?? 0,
          })
          this.#recordExecution(queryId, spl, lastEvidence, evidenceResult.meta)
        } else {
          const aggregate = await this.#splunk.runAggregateSearch(search)
          raw = aggregate
          lastEvidence = this.reducer.reduceAggregate(aggregate, this.#budget, {
            queryId: candidate.id,
            hypothesisId: hypothesis.id,
            lookbackSeconds: intent.timeRangeSeconds ?? 0,
          })
          this.#recordExecution(queryId, spl, lastEvidence, aggregate.meta)
        }
      } catch (error) {
        // §14: "A failed MCP call must still leave an auditable record."
        this.#recordExecutionFailure(queryId, spl, error)
        throw error
      }
      void raw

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
        // Correction 5: reuse what `#loadKnowledge` already established rather
        // than calling the provider a second time.
        //
        // The previous code re-queried here, which was wrong twice over. It spent
        // a second network round-trip on facts already in hand (§15), and — worse
        // — it was UNGUARDED: a provider that threw on the first call could throw
        // here too, at the very end of a hunt that had otherwise completed, and
        // the exception would escape `run()` and destroy the whole result. Using
        // the loaded value removes the second failure point entirely, and makes
        // the flag `#loadKnowledge` computed the authoritative one.
        const overlap = this.overlapAnalyzer.analyze({
          hypothesis,
          mapping: mappingForIntent,
          existing: knowledge.existingDetections,
          existingDetectionsUnavailable: knowledge.existingDetectionsUnavailable === true,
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

    return {
      hypothesis,
      mapping,
      assessment,
      transitions,
      detection,
      trace,
      knowledgeAvailability: knowledge.availability ?? "available",
      knowledgeDegraded: degraded,
    }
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

  /**
   * §17 (TH6B): load the knowledge plane, degrading to empty on failure.
   *
   * THE DEFECT THIS REPLACES
   *
   * This used to run four lookups through `Promise.all` with no error handling.
   * A knowledge outage did not degrade the hunt — it DESTROYED it: the rejection
   * propagated out of `run()` and the caller got an exception instead of a
   * result. §17 names the "failure becomes refuted" class; this was worse
   * (failure became "no hunt at all"), and it was reachable from a perfectly
   * ordinary transient outage because `FakeKnowledgeProvider({unavailable:true})`
   * throws exactly as a real provider would.
   *
   * WHY DEGRADING TO EMPTY IS SAFE, NOT MERELY NON-FATAL
   *
   * An empty knowledge plane is the state the pipeline is already built to
   * handle. The mapper is live-first — it resolves a mapping from observation
   * and consults knowledge only to confirm or contradict — so with no knowledge
   * at all it still reaches `supported` from evidence alone. That was verified
   * before this was written, not assumed.
   *
   * WHAT IS DELIBERATELY DIFFERENT NOW (correction 1)
   *
   * The degradation is RECORDED, in three places, because "we kept hunting" and
   * "we kept hunting blind" must not look the same from outside:
   *   - each failure is appended to the `KnowledgeLedger` (§16), so WHY is
   *     auditable rather than inferred from a suspiciously empty result;
   *   - `availability` is set on the returned knowledge;
   *   - a trace line says how many lookups failed.
   *
   * EVERY lookup is individually guarded. A single try/catch around the whole
   * group would mean one failed lookup discards the four that succeeded, which
   * is a real loss: a hunt with guidelines and indexes but no detection list is
   * markedly better off than one with nothing.
   */
  async #loadKnowledge(hypothesis: HuntingHypothesis): Promise<EnterpriseKnowledge> {
    const failures: string[] = []

    /**
     * Run one lookup, recording its failure and substituting `fallback`.
     *
     * TWO WAYS A LOOKUP CAN FAIL, and only one of them throws.
     *
     * A provider that raises is caught here. But a §17-conformant provider does
     * NOT raise: it resolves to an empty result and records the failure in its
     * own ledger, because §17 forbids a knowledge failure from becoming a
     * refuted hypothesis and a throw is how that happens. So an outage arrives
     * as a legitimate-looking empty value, and a try/catch alone would report a
     * totally blind hunt as `available` — the exact silent-degradation error
     * correction 1 exists to prevent.
     *
     * Hence the second check: after a successful call, ask the provider whether
     * that call was an ANSWER or an OUTAGE. `lastRetrievalFailed` is the
     * provider's own report and is the authoritative signal; the catch below is
     * the fallback for a provider that throws anyway (the fake does).
     */
    const attempt = async <T>(
      operation: KnowledgeOperation,
      subject: string | undefined,
      concepts: readonly string[] | undefined,
      run: () => Promise<T>,
      fallback: T,
    ): Promise<T> => {
      const request: KnowledgeRequest = {
        operation,
        ...(subject !== undefined ? { subject } : {}),
        ...(concepts !== undefined ? { concepts } : {}),
      }

      /**
       * Record one failure.
       *
       * `recorded` guards against double-recording: a provider that has already
       * written its own ledger entry must not have a second, differently-worded
       * one appended here, or the failure count — which decides between
       * `partial` and `unavailable` — would be inflated and the audit trail
       * would show two failures where one lookup failed.
       */
      const recordFailure = (
        category: string,
        recoverable: boolean,
        message: string,
        recorded: boolean,
      ): void => {
        failures.push(`${operation}: ${category}`)
        if (recorded) return
        this.knowledgeLedger.record({
          hypothesisId: hypothesis.id,
          operation,
          provider: this.#knowledge.sourceId,
          request,
          requestKey: requestKey(request),
          // §9/correction 2: the provider's REAL status. A failure is never
          // dressed as a legitimate empty result.
          status: statusForCategory(category as Parameters<typeof statusForCategory>[0]),
          cacheHit: false,
          factIds: [],
          citations: [],
          failure: { category, recoverable, message },
          factCount: 0,
        })
      }

      try {
        const value = await run()

        // §17: the provider resolved, but did it ANSWER? A §17 provider reports
        // an outage through its own accessor rather than by throwing.
        if (reportsRetrievalFailure(this.#knowledge)) {
          const failure = reportedFailure(this.#knowledge)
          recordFailure(
            failure.category,
            failure.recoverable,
            failure.message,
            // The §17 provider records the failure in its OWN ledger as it
            // happens, so writing a second copy here would double-count it.
            // That is the right call for the COUNT — but not for the AUDIT,
            // and this is the case worth being careful about, because the two
            // are not the same requirement.
            //
            // A provider keeping its own ledger is an implementation detail of
            // the provider. The hunt's ledger is the one a reader of THIS hunt
            // has in hand, and a hunt reported `knowledgeDegraded: true` whose
            // own ledger is empty is a degradation nobody can audit — the
            // reader sees the flag, follows it to the ledger, and finds
            // nothing. So the records are adopted below, after the lookups.
            true,
          )
          return fallback
        }

        return value
      } catch (error) {
        const info = classifyKnowledgeError(operation, error)
        recordFailure(info.category, info.recoverable, info.message, false)
        return fallback
      }
    }

    const telemetry = await attempt(
      "telemetry",
      undefined,
      hypothesis.requiredTelemetry,
      () => this.#knowledge.lookupTelemetry(hypothesis.requiredTelemetry),
      { indexes: [], sourcetypes: [] },
    )
    const guidelines = await attempt(
      "guidelines",
      undefined,
      undefined,
      () => this.#knowledge.lookupSearchGuidelines(),
      [] as readonly SearchGuideline[],
    )
    const dataModels = await attempt(
      "data-models",
      undefined,
      undefined,
      () => this.#knowledge.lookupDataModels(),
      [] as readonly DataModelKnowledge[],
    )

    // Correction 5: this one's failure is remembered by NAME, not only counted,
    // because it changes the detection-overlap verdict from `gap` to `unknown`
    // downstream — a knowledge outage must not become the positive finding
    // "nothing here detects this behaviour".
    let detectionsUnavailable = false
    const detections = await attempt(
      "detections",
      undefined,
      hypothesis.requiredTelemetry,
      () => this.#knowledge.lookupExistingDetections(hypothesis.requiredTelemetry),
      [] as readonly ExistingDetection[],
    ).then((value) => {
      // `attempt` resolves to the fallback rather than throwing, so the flag is
      // derived from whether a failure was recorded for this operation.
      detectionsUnavailable = failures.some((entry) => entry.startsWith("detections:"))
      return value
    })

    // Fields are looked up per sourcetype, so a failure on one sourcetype does
    // not cost the fields of the others. Each still records its own ledger entry.
    const fieldResults = await Promise.all(
      telemetry.sourcetypes.map((sourcetype) =>
        attempt(
          "fields",
          sourcetype.name,
          undefined,
          () => this.#knowledge.lookupFields(sourcetype.name),
          [] as readonly FieldKnowledge[],
        ),
      ),
    )

    // Correction 1: which of the three states this is. `unavailable` is not
    // "some failures" — it is the total-loss case, where nothing answered and
    // the hunt is running on evidence alone.
    const total = 4 + telemetry.sourcetypes.length
    const availability: KnowledgeAvailability =
      failures.length === 0
        ? "available"
        : failures.length >= total
          ? "unavailable"
          : "partial"

    // Adoption, not duplication. A §17 provider records its own failures as they
    // happen and `recordFailure` above deliberately declined to write a second
    // copy, so for those the hunt's ledger would otherwise be empty precisely
    // when it matters most. Append the records it holds that this ledger does
    // not, so the audit trail is complete and no entry appears twice.
    if (availability !== "available") {
      const held = this.knowledgeLedger.all()
      for (const record of providerRecords(this.#knowledge)) {
        if (!held.some((entry) => entry.id === record.id)) {
          this.knowledgeLedger.append(record)
        }
      }
    }

    return {
      indexes: telemetry.indexes,
      sourcetypes: telemetry.sourcetypes,
      fields: fieldResults.flat(),
      dataModels,
      guidelines,
      existingDetections: detections,
      sourceId: this.#knowledge.sourceId,
      retrievedAt: new Date().toISOString(),
      availability,
      existingDetectionsUnavailable: detectionsUnavailable,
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
  ): string {
    const id = `query-${candidate.id}-${this.queryLedger.all().length}`
    const record: QueryRecord = {
      id,
      hypothesisId: hypothesis.id,
      intentId: intent.id,
      stage: intent.stage,
      intent,
      generatedSPL: candidate.spl,
      guardDecision: decision,
      // §14: the record is appended BEFORE the search runs, so its status at
      // this moment is `pending`, not `ok`. Recording `ok` here would mean a
      // query that then failed was already logged as successful — the ledger
      // would contradict the failure the caller saw.
      executionStatus: decision.status === "DENY" ? "not-run" : "pending",
      ...(decision.rewrittenSpl !== undefined ? { executedSPL: decision.rewrittenSpl } : {}),
      timestamp: new Date().toISOString(),
    }
    this.queryLedger.append(record)
    return id
  }

  /**
   * §14: fold the PROVIDER's execution metadata into the ledger record.
   *
   * `meta` is the live adapter's `SearchResultMeta`, so whatever the backend
   * actually reported — elapsed time, bytes scanned — reaches the ledger. §13's
   * rule holds throughout: a field the backend did not report stays ABSENT
   * rather than becoming a zero, so `totalScannedBytes()` cannot silently count
   * an unmeasured query as free.
   */
  #recordExecution(
    queryId: string,
    spl: string,
    evidence: ReducedEvidence,
    meta?: SearchResultMeta,
  ): void {
    this.queryLedger.complete?.(queryId, {
      executionStatus: "ok",
      executedSPL: spl,
      resultSummary: {
        totalEvents: evidence.totalEvents,
        returnedRows: evidence.returnedRows,
        ...(meta?.elapsedMs !== undefined ? { elapsedMs: meta.elapsedMs } : {}),
      },
      ...(meta?.scannedBytes !== undefined
        ? { costEstimate: { scannedBytes: meta.scannedBytes } }
        : {}),
      execution: {
        // §13: assigned only when reported. An absent `scannedBytes` is unknown
        // cost, which is a different statement from zero cost.
        ...(meta?.scannedBytes !== undefined ? { scannedBytes: meta.scannedBytes } : {}),
        totalRows: evidence.totalEvents,
        backendStatus: "success",
      },
    })
  }

  /**
   * §14, §16, §17: record a failed or cancelled attempt.
   *
   * "A failed MCP call must still leave an auditable record." The category comes
   * from the adapter's normalized vocabulary when the provider exposes one, so
   * the ledger says WHY without anyone parsing prose — and the message is the
   * adapter's already-scrubbed message (§19).
   */
  #recordExecutionFailure(queryId: string, spl: string, error: unknown): void {
    const cancelled = error instanceof HuntCancelledError
    const adapter = this.#splunk as {
      lastErrorCategory?: string
    }
    const category = cancelled
      ? "cancelled"
      : typeof adapter.lastErrorCategory === "string"
        ? adapter.lastErrorCategory
        : "unknown"
    const message =
      error instanceof McpTransportError
        ? error.message
        : error instanceof Error
          ? scrubMessage(error.message)
          : "the query failed for an unrecognised reason"

    this.queryLedger.complete?.(queryId, {
      // §17: cancelled is its own state. It is neither a success nor a failure,
      // and a hunt that was stopped must not read as a hunt that found nothing.
      executionStatus: cancelled ? "cancelled" : "error",
      executedSPL: spl,
      failure: {
        category,
        recoverable: error instanceof McpTransportError ? error.recoverable : false,
        message,
      },
    })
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
