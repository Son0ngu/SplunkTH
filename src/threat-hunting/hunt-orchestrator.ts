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
  EvidenceAvailability,
  FieldKnowledge,
  FieldProfile,
  LiveIndex,
  LiveSourcetype,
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
import { deriveKnowledgeAvailability } from "./knowledge/availability.ts"
import {
  InMemoryReconciliationLedger,
  type ReconciliationLedger,
} from "./reconciliation/ledger.ts"
import type { ReconciliationOutcome } from "./reconciliation/engine.ts"
import { ReconciliationEngine } from "./reconciliation/engine.ts"
import { InMemorySnapshotStore } from "./reconciliation/snapshot.ts"
import type { ReconciledEnvironment } from "./reconciliation/types.ts"
import type {
  KnowledgeOperation,
  KnowledgeRequest,
} from "./knowledge/notebooklm/transport.ts"
import { requestKey } from "./knowledge/notebooklm/transport.ts"
import {
  classifyKnowledgeError,
  statusForCategory,
} from "./knowledge/notebooklm/errors.ts"
import type { SplunkProvider, GuardedSearch, SearchResultMeta, SearchOutcome } from "./splunk/splunk-provider.ts"
import { accountsForEmptyResult } from "./splunk/splunk-provider.ts"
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
import { estateWindowField } from "./planning/search-window.ts"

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
 * §1 TH6C: which knowledge operations this hypothesis actually REQUIRES.
 *
 * The distinction availability turns on. A `fields` lookup on a sourcetype the
 * hypothesis never needs can fail without the hunt being knowledge-degraded —
 * the enterprise did not lose knowledge the hunt was relying on, and reporting
 * `partial` for it would make the flag noisy enough to be ignored.
 *
 * `fields` is required only when telemetry returned sourcetypes to look fields
 * up on, since the lookup is driven by what the telemetry operation found.
 */
function requiredOperationsFor(hypothesis: HuntingHypothesis): readonly KnowledgeOperation[] {
  return [
    "telemetry",
    "guidelines",
    "data-models",
    "detections",
    ...(hypothesis.requiredTelemetry.length > 0 ? (["fields"] as const) : []),
  ]
}

/**
 * The retrieval records a provider kept for itself, when it keeps any.
 *
 * Read structurally because §3 forbids widening `KnowledgeProvider` for one
 * implementation, and used for ADOPTION rather than duplication — see the note
 * at the call site. A provider that keeps no ledger yields nothing, which is
 * correct: it has nothing this hunt is missing.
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
  /**
   * TH6C §14: the environment snapshot this hunt ran against.
   *
   * The link that makes Monday's candidate checkable on Tuesday. Together with
   * `detection.snapshotId` it lets a reader resolve the exact reconciled view —
   * and through it the knowledge and evidence records — that produced a result,
   * without parsing a transcript or trusting that nothing has changed since.
   */
  snapshotId: string
}

/**
 * §1 (TH6C): what `#loadKnowledge` returns.
 *
 * The knowledge itself, plus the two things TH6C needs to reconcile it: the
 * availability verdict and the ids of the ledger records that verdict came
 * from. Returned as one object rather than three parallel values so a caller
 * cannot take the knowledge and forget the verdict — a hunt that reconciled
 * against a degraded plane without knowing it would state the wrong thing.
 */
export interface LoadedKnowledge {
  knowledge: EnterpriseKnowledge
  availability: KnowledgeAvailability
  knowledgeRecordIds: readonly string[]
  /**
   * §11: retention the documentation claims, keyed by index name.
   *
   * `IndexKnowledge` carries no retention field — the synthetic corpus states
   * none, and a real knowledge source may not either — so this is `undefined`
   * today and the engine's retention decisions fall back to the live window.
   * It exists as a named place for the claim to arrive rather than leaving the
   * engine to infer a window from an absence.
   */
  retentionSeconds?: Readonly<Record<string, number>>
}

/**
 * §26: the coordinates that map a reconciliation record back to its facts.
 *
 * The reconciliation record is the JOIN between the two planes, and a join with
 * no keys on either side is just a row. These maps are what let a reader start
 * at a `DetectionCandidate`, resolve its snapshot, read a record, and arrive at
 * the knowledge fact and the evidence entry that produced it — without parsing
 * the trace.
 *
 * Keyed by the SAME coordinate strings the engine reads (`field:<of>.<name>`,
 * `index:<name>`, …). The two are written in separate files and must agree; a
 * test asserts the walk resolves end to end, which is what catches a drift
 * between them rather than a comment claiming they match.
 */
function factIdsFor(
  loaded: LoadedKnowledge,
  evidence: readonly EvidenceLedgerEntry[],
  queriesByCandidateId: ReadonlyMap<string, QueryRecord>,
): {
  knowledgeFactIds: Record<string, readonly string[]>
  evidenceFactIds: Record<string, readonly string[]>
} {
  const knowledgeFactIds: Record<string, readonly string[]> = {}
  const evidenceFactIds: Record<string, readonly string[]> = {}

  // Knowledge side. A fact's id is its provenance `sourceId`, which the
  // providers build deterministically from the fact's own coordinates
  // (`<sourceId>#field.<of>.<name>`), so the coordinate is recoverable from the
  // knowledge object itself rather than from the order facts happened to arrive
  // in.
  //
  // It must be `sourceId` and NOT `source`: `source` is the PLANE
  // (`"knowledge"` / `"live-splunk"`), identical on every fact in the request,
  // so reading it would file all forty subjects under a single shared id — a
  // chain that appears to resolve and leads every record to the same fact. That
  // is the §26 failure mode stated precisely: a walk that terminates somewhere
  // wrong rather than nowhere.
  //
  // A fact with no `sourceId` gets an EMPTY list rather than a stand-in. §28's
  // rule generalises here: "we hold this fact but cannot address it" is a real
  // state, and giving it a placeholder would make an unaddressable fact look
  // like a resolvable one.
  //
  // `knowledgeRecordIds` is deliberately NOT consulted here: a ledger record
  // groups the facts of one RETRIEVAL, and a second retrieval of the same field
  // would add a duplicate id under the same coordinate.
  const idsOf = (provenance: { sourceId?: string }): readonly string[] =>
    provenance.sourceId === undefined ? [] : [provenance.sourceId]

  for (const field of loaded.knowledge.fields) {
    knowledgeFactIds[`field:${field.of}.${field.name}`] = idsOf(field.provenance)
  }
  for (const index of loaded.knowledge.indexes) {
    knowledgeFactIds[`index:${index.name}`] = idsOf(index.provenance)
  }
  for (const sourcetype of loaded.knowledge.sourcetypes) {
    knowledgeFactIds[`sourcetype:${sourcetype.name}`] = idsOf(sourcetype.provenance)
  }
  for (const model of loaded.knowledge.dataModels) {
    knowledgeFactIds[`data-model:${model.name}`] = idsOf(model.provenance)
  }
  for (const detection of loaded.knowledge.existingDetections) {
    knowledgeFactIds[`detection:${detection.id}`] = idsOf(detection.provenance)
  }

  // Evidence side. The engine asks for evidence by SUBJECT coordinate
  // (`field:<of>.<name>`, `sourcetype:<name>`, `index:<name>`), and the evidence
  // ledger keys entries by the QUERY they came from — different vocabularies.
  //
  // The join between them is the query's own `intent`, which names the fields
  // and the concept the query asked about. Reading it is what makes §26's walk
  // resolve: without it the evidence ids would be addressable only under a key
  // nothing looks up, and a reconciliation record's `evidenceFactIds` would be
  // empty for every subject — a complete-looking chain that terminates at the
  // record exactly where §26 says it must continue.
  //
  // THE LOOKUP IS BY THE CANDIDATE'S `id`, NOT BY THE QUERY RECORD'S OWN ID.
  // The two are different id spaces: `#recordQuery` mints `query-<candidate>-<n>`
  // onto the record, while the evidence reducer is handed `candidate.id` as its
  // `queryId` and stores that on every entry and sample. Matching the record's
  // `id` against an entry's `queryId` therefore never hits — and it fails
  // SILENTLY, because a lookup miss and an unattributable entry both produce an
  // empty list.
  //
  // The map is keyed by `candidateId`, and each query record's candidate id is
  // recovered from `record.intent.id` (`SPLOptimizer` mints `spl-<intent.id>`
  // and the optimizer is the only minter of candidates). Going through the
  // optimizer's own rule rather than string-matching a `spl-` prefix keeps the
  // relation declared: if that derivation ever changes, the plan and this join
  // change together, instead of this quietly joining nothing again.
  //
  // An entry supports EVERY subject its query named, because the query was the
  // observation of that subject. Filing it under one and not the others would
  // make the walk succeed or fail depending on which field a record happened to
  // be about.
  for (const entry of evidence) {
    const query = queriesByCandidateId.get(entry.queryId)
    // No query means the entry has nothing to attribute it to. It stays
    // addressable under its own id so it is not lost, but it joins to no
    // subject — which is honest: an entry we cannot attribute is not evidence
    // for anything in particular (§28: do not invent a relation).
    if (query === undefined) {
      evidenceFactIds[`evidence:${entry.id}`] = [entry.id]
      continue
    }

    const subjects = new Set<string>()
    const { intent } = query
    // `indexes`/`sourcetypes` are LISTS on the intent (a query may span
    // several), and every one of them is a subject the observation is evidence
    // for.
    for (const index of intent.indexes) {
      if (index !== "*") subjects.add(`index:${index}`)
    }
    for (const sourcetype of intent.sourcetypes ?? []) {
      subjects.add(`sourcetype:${sourcetype}`)
      for (const field of [...intent.requiredFields, ...intent.groupBy]) {
        subjects.add(`field:${sourcetype}.${field}`)
      }
    }

    for (const subject of subjects) {
      const held = evidenceFactIds[subject] ?? []
      evidenceFactIds[subject] = [...held, entry.id]
    }
    // Also addressable under its own id, so a consumer holding an entry id can
    // resolve it without knowing which subject it was filed against.
    evidenceFactIds[`evidence:${entry.id}`] = [entry.id]
  }

  return { knowledgeFactIds, evidenceFactIds }
}

/**
 * §21 (TH6C): what `#profileEnvironment` returns.
 *
 * The profile plus how much of it is real. `evidenceAvailability` is a required
 * part of the return rather than a separate call so a caller cannot take the
 * profile and forget that it is empty because we were blind.
 */
export interface ProfiledEnvironment {
  profile: SplunkEnvironmentProfile
  evidenceAvailability: EvidenceAvailability
}

/**
 * The default budget. Conservative on purpose: §15 is a hard boundary.
 *
 * `maxConcurrentSearches: 2` is a ceiling that is now ENFORCED. It used to be `1`,
 * and neither value did anything: no code read the field, so a fan-out issuing
 * fifteen searches at once (the profiling pass over BOTSv1's fifteen sourcetypes)
 * was admitted exactly as readily as a sequential one. `SearchSlots` in the
 * transport reads it, so the statement and the behaviour finally agree — and this
 * is the operator's statement about the cost they will pay, which is why the
 * number is stated here rather than derived.
 */
export const DEFAULT_HUNT_BUDGET: QueryBudget = {
  maxLookbackSeconds: 30 * 24 * 60 * 60,
  // 250, not 100: field discovery for one Windows sourcetype returns 150+
  // rows from `fieldsummary`, and a 100-row cap silently cut the lowercase
  // `new_process_name` (the basename a rule's actor matches) while keeping the
  // full-path `New_Process_Name`. Still a bound; QueryGuard enforces it.
  maxResultRows: 250,
  maxRawEvents: 20,
  maxConcurrentSearches: 2,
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
  /**
   * §15 (TH6C): where the two planes' disagreements are adjudicated.
   *
   * The fourth ledger. The other three each record what ONE plane did; none can
   * record "these two disagreed, and here is what we decided" — a statement
   * belonging to neither plane, which is the whole subject of TH6C.
   */
  readonly reconciliationLedger: ReconciliationLedger = new InMemoryReconciliationLedger()
  /**
   * §13/§14 (TH6C): the immutable environment states this hunt has run against.
   *
   * Append-only. One `run()` appends exactly one snapshot; a second run appends
   * a second rather than updating the first, so a candidate built against the
   * earlier state stays traceable to it (§14).
   */
  readonly snapshots = new InMemorySnapshotStore()
  readonly reconciliation = new ReconciliationEngine()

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
    const loaded = await this.#loadKnowledge(hypothesis)
    const knowledge = loaded.knowledge
    // Correction 1: the degradation is stated in the trace, not left to be
    // inferred from counts. A reader scanning the narrative sees the outage at
    // the point it happened.
    const degraded = knowledgeIsDegraded(knowledge)
    trace.push({
      step: "knowledge",
      detail: `knowledge source ${knowledge.sourceId} [${knowledge.availability ?? "available"}${degraded ? ", DEGRADED" : ""}]: ${knowledge.indexes.length} indexes, ${knowledge.sourcetypes.length} sourcetypes, ${knowledge.guidelines.length} guidelines, ${knowledge.existingDetections.length} existing detections${knowledge.existingDetectionsUnavailable === true ? ", existing detections UNAVAILABLE" : ""}`,
    })

    // ── 4. evidence plane ───────────────────────────────────────────────────
    const profiled = await this.#profileEnvironment(knowledge)
    const environment = profiled.profile
    trace.push({
      step: "profile",
      detail: `live environment [${profiled.evidenceAvailability}]: ${environment.indexes.length} indexes, ${environment.sourcetypes.length} sourcetypes, ${environment.fields.length} field profiles, ${environment.disagreements.length} knowledge/live disagreement(s)`,
    })

    // ── 4b. reconciliation (§2, §17) ────────────────────────────────────────
    //
    // Between the two planes loading and anything consuming them. §17 forbids
    // the mapper from re-implementing conflict logic, so this has to run first
    // and hand its result down; a consumer that reconciled for itself would be
    // the second implementation the section names.
    const snapshotId = `snap-${this.snapshots.length}`
    const outcome = this.reconciliation.reconcile({
      knowledge,
      profile: environment,
      knowledgeAvailability: loaded.availability,
      evidenceAvailability: profiled.evidenceAvailability,
      snapshotId,
      // §11: what the documentation claims about retention, when the knowledge
      // plane stated it. `IndexKnowledge` has no retention field — the synthetic
      // corpus carries none and a real one may not — so this is empty today and
      // the engine's retention decisions fall back to the live window. Passed
      // explicitly rather than omitted so the wiring is visible: the day a
      // knowledge source states retention, this is where it arrives.
      ...(loaded.retentionSeconds !== undefined
        ? { knowledgeRetentionSeconds: loaded.retentionSeconds }
        : {}),
    })
    const reconciled = outcome.environment
    // §26: the reconciliation records are FILED at the end of the run, not
    // here, and the fact-id maps are built at the same moment. Both need the
    // evidence ledger, which is only populated once the search loop has run —
    // so filing here (as an earlier revision did) resolved every
    // `evidenceFactIds` against an empty ledger and produced records whose
    // evidence side was silently blank. See `#fileReconciliations`.
    const driftCount =
      outcome.drift.schemaDrift.length +
      outcome.drift.coverageDrift.length +
      outcome.drift.knowledgeOnlyTelemetry.length +
      outcome.drift.liveOnlyTelemetry.length +
      outcome.drift.dataModelDrift.length +
      outcome.drift.retentionDrift.length +
      outcome.drift.unresolvedConflicts.length
    trace.push({
      step: "reconcile",
      detail: `reconciled ${reconciled.records.length} subject(s): ${outcome.drift.schemaDrift.length} schema drift, ${outcome.drift.coverageDrift.length} coverage drift, ${outcome.drift.knowledgeOnlyTelemetry.length} knowledge-only, ${outcome.drift.liveOnlyTelemetry.length} live-only, ${outcome.drift.dataModelDrift.length} data-model, ${outcome.drift.retentionDrift.length} retention, ${outcome.drift.unresolvedConflicts.length} unresolved${reconciled.planningBoundSeconds !== undefined ? `; planning bounded to ${reconciled.planningBoundSeconds}s` : ""}`,
    })
    if (driftCount === 0) {
      // Not an error and not a finding — but worth a line, because "the two
      // planes agree everywhere" and "reconciliation did not run" look
      // identical in a report otherwise.
      trace.push({ step: "reconcile", detail: "no drift found between knowledge and live observation" })
    }

    // ── 5. map telemetry (§10, §11) ─────────────────────────────────────────
    const mapping = this.mapper.map(hypothesis, knowledge, environment, reconciled)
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
      // §13/§22: the snapshot is appended HERE TOO. This is the
      // insufficient-environment exit, which is precisely the outcome a reader
      // most needs an audit trail for: "we concluded inconclusive" without a
      // record says nothing about WHICH planes failed to answer. An earlier
      // revision returned straight out of this branch, so the one result §22
      // exists to produce was the one result with no snapshot.
      this.#recordSnapshot({
        hypothesis,
        loaded,
        profiled,
        reconciled,
        // No query ever ran on this path, so the evidence ledger is empty and
        // the join has nothing to find. Filing here still records the knowledge
        // side and gives the snapshot records to name — which is the point of
        // §22's audit trail — rather than leaving both blank.
        reconciliationRecordIds: this.#fileReconciliations({
          outcome,
          hypothesis,
          loaded,
          snapshotId,
        }),
      })
      return {
        hypothesis,
        mapping,
        assessment,
        transitions,
        trace,
        knowledgeAvailability: knowledge.availability ?? "available",
        knowledgeDegraded: degraded,
        snapshotId,
      }
    }

    // ── 6. plan -> optimize -> guard -> execute -> reduce -> analyse ────────
    const planned = this.planner.plan(hypothesis, mapping, environment, reconciled)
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
          snapshotId,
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

    // §26: filed here, with the fact ids, because this is the first point at
    // which the evidence ledger holds the entries those ids name.
    const reconciliationRecordIds = this.#fileReconciliations({
      outcome,
      hypothesis,
      loaded,
      snapshotId,
    })

    // §13/§14: the snapshot is appended ONCE per run and never updated. See
    // `#recordSnapshot` for why it happens here rather than at reconciliation
    // time.
    this.#recordSnapshot({
      hypothesis,
      loaded,
      profiled,
      reconciled,
      reconciliationRecordIds,
    })

    return {
      hypothesis,
      mapping,
      assessment,
      transitions,
      detection,
      trace,
      knowledgeAvailability: knowledge.availability ?? "available",
      knowledgeDegraded: degraded,
      snapshotId,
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
    // TW-01: THE WINDOW COMES FROM THE CANDIDATE. `void intent` used to sit
    // here — the intent was passed in and discarded, and no value said WHEN the
    // query looks. The optimizer resolved that interval before it wrote the SPL
    // and carried it on the candidate, so this reads the same value the SPL's
    // own time terms were rendered from. Nothing re-resolves it: two resolutions
    // of one intent are two chances to disagree.
    return guardedSearch(spl, this.#budget, decision, candidate.window)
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
  async #loadKnowledge(hypothesis: HuntingHypothesis): Promise<LoadedKnowledge> {
    /**
     * §1 TH6C: the ids of the ledger records written by THIS batch.
     *
     * Availability is derived from the ledger rather than from a health flag on
     * the provider, and this list is what identifies "this batch". It has to be
     * captured rather than filtered afterwards, because a §17 provider keeps its
     * own ledger and does not know a hypothesis id — its records carry
     * `hypothesisId: undefined`, so `forHypothesis(id)` would drop exactly the
     * failures that matter and report a dead knowledge plane as `available`.
     */
    const batchRecordIds: string[] = []

    /**
     * Run one lookup, recording its failure and substituting `fallback`.
     *
     * TWO WAYS A LOOKUP CAN FAIL, and only one of them throws.
     *
     * A provider that raises is caught here. A §17-conformant provider does NOT
     * raise: it resolves to an empty result and records the failure in its own
     * ledger, because §17 forbids a knowledge failure from becoming a refuted
     * hypothesis and a throw is how that happens.
     *
     * TH6C §1 changed how the second case is recognised. TH6B asked the provider
     * structurally for `lastRetrievalFailed`, which made the verdict depend on
     * which class the provider happened to be. Now the failure is read from the
     * ledger record the call produced — the same record a human auditor reads —
     * so there is one source of truth and no duck-typing.
     *
     * `recorded` still guards against double-counting: a provider that has
     * already written its own ledger entry must not have a second, differently
     * worded one appended here.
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
       * Record one failure, and return the ledger id it wrote (or the id of the
       * record the provider wrote for itself).
       *
       * §1: the returned id is what puts this batch's records into
       * `batchRecordIds`. A lookup that failed is exactly the one the
       * availability derivation must see, so it cannot be the case that a
       * failure path forgets to register its record.
       */
      const recordFailure = (
        category: string,
        recoverable: boolean,
        message: string,
        recorded: boolean,
      ): void => {
        if (recorded) return
        batchRecordIds.push(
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
          }),
        )
      }

      try {
        return await run()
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
    )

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

    // Adoption, not duplication. A §17 provider records its own outcomes as they
    // happen and `recordFailure` above deliberately declined to write a second
    // copy for those, so the hunt's ledger would otherwise be empty precisely
    // when it matters most. Append the records it holds that this ledger does
    // not, and register their ids in the batch — an adopted record is every bit
    // as much a part of this retrieval as one written here.
    const adopted: KnowledgeRetrievalRecord[] = []
    {
      const held = this.knowledgeLedger.all()
      for (const record of providerRecords(this.#knowledge)) {
        if (!held.some((entry) => entry.id === record.id)) {
          this.knowledgeLedger.append(record)
        }
        adopted.push(record)
      }
    }

    // §1: availability is DERIVED from the ledger records of this batch, not
    // from a health flag on the provider and not from a denominator that moves
    // with the enterprise's sourcetype count.
    //
    // TH6B used `4 + telemetry.sourcetypes.length` as the total, which made the
    // verdict depend on how many sourcetypes a hunt happened to touch: an
    // enterprise with one sourcetype reached `unavailable` after four failures
    // while one with twenty needed twenty. The requirement is about which
    // REQUIRED operations answered, so that is what is measured.
    const batchRecords = [
      ...this.knowledgeLedger
        .all()
        .filter((entry) => batchRecordIds.includes(entry.id)),
      ...adopted.filter((entry) => !batchRecordIds.includes(entry.id)),
    ]
    const availabilityResult = deriveKnowledgeAvailability({
      records: batchRecords,
      requiredOperations: requiredOperationsFor(hypothesis),
    })
    const availability = availabilityResult.availability
    detectionsUnavailable = availabilityResult.perOperation["detections"] === "failed"

    return {
      knowledge: {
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
      },
      availability,
      knowledgeRecordIds: batchRecords.map((record) => record.id),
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
  ): Promise<ProfiledEnvironment> {
    /**
     * TH6C §21: EVERY profiling call is individually guarded.
     *
     * Before this, the three calls went through `Promise.all` with no error
     * handling at all, so a Splunk outage threw straight out of `run()`. §21
     * requires the opposite: a hunt that cannot see the environment must
     * conclude explicitly that it could not, rather than crash — and §22's
     * both-planes-unavailable case is unreachable if the first failure aborts.
     */
    const attempts: ("ok" | "failed")[] = []
    const guarded = async <T>(run: () => Promise<T>, fallback: T): Promise<T> => {
      try {
        const value = await run()
        attempts.push("ok")
        return value
      } catch {
        attempts.push("failed")
        return fallback
      }
    }

    const indexes = await guarded(() => this.#splunk.discoverIndexes(), [] as readonly LiveIndex[])
    const sourcetypes = await guarded(
      () => this.#splunk.discoverSourcetypes(),
      [] as readonly LiveSourcetype[],
    )

    const profileResults = await Promise.all(
      sourcetypes.map((sourcetype) =>
        guarded(
          () => this.#splunk.profileFields(sourcetype.name, sourcetype.index),
          [] as readonly FieldProfile[],
        ),
      ),
    )
    const fields = profileResults.flat()

    // §21: three states, and `unavailable` means BLIND — not "the environment
    // is empty". §28 forbids collapsing the two, and the distinction is the
    // whole reason the reconciler can refuse to promote documentation into a
    // current-environment fact.
    const succeeded = attempts.filter((attempt) => attempt === "ok").length
    const evidenceAvailability: EvidenceAvailability =
      attempts.length > 0 && succeeded === attempts.length
        ? "available"
        : succeeded === 0
          ? "unavailable"
          : "partial"

    return {
      profile: {
        indexes,
        sourcetypes,
        fields,
        dataModels: knowledge.dataModels,
        // TW-01: the provider's declared domain travels onto the profile, so the
        // optimizer anchors this estate's windows to ITS present rather than to
        // the wall clock. Dropping the field here is what made a 2016 estate be
        // searched at 2026 and report the emptiness as a quiet estate.
        ...estateWindowField(this.#splunk),
        guidelines: knowledge.guidelines,
        // Disagreements are computed by the mapper, which is where the three-check
        // verification lives; the profile's own list is populated from the same
        // source so there is one implementation of the rule, not two.
        disagreements: [],
        lastVerifiedAt: new Date().toISOString(),
      },
      evidenceAvailability,
    }
  }

  /**
   * §26: file this run's reconciliation records, with the fact ids that make
   * the walk resolve. Returns the ids the ledger minted, for the snapshot.
   *
   * ── WHY THIS IS NOT DONE AT RECONCILIATION TIME ───────────────────────────
   *
   * It was, and the result was a chain that resolved on the knowledge side and
   * was blank on the evidence side. The engine reconciles at step 4b, before
   * the search loop has run — necessarily so, because the mapper and planner
   * consume its verdict — and at that moment `EvidenceLedger` is empty. Every
   * `evidenceFactIds` was therefore looked up against nothing, and an empty
   * list is indistinguishable from "this subject genuinely has no evidence"
   * (§28: a lookup miss must not read as a finding). §26's walk stopped at the
   * record.
   *
   * The engine stays where it is; only the FILING moves. The drafts are pure
   * values it already produced, and holding them until the evidence exists is
   * what lets the join see real entries. Nothing about §14 is loosened by the
   * delay: a record is still written once, into an append-only ledger, and
   * still describes the environment state captured before any query ran.
   */
  #fileReconciliations(input: {
    outcome: ReconciliationOutcome
    hypothesis: HuntingHypothesis
    loaded: LoadedKnowledge
    snapshotId: string
  }): readonly string[] {
    const { outcome, hypothesis, loaded, snapshotId } = input

    // §26: the fact ids that let a candidate walk back to what it was built
    // from. Without these the reconciliation records name no knowledge or
    // evidence facts and §26's chain stops at the record — "no transcript
    // parsing should be needed" becomes "no chain exists".
    const { knowledgeFactIds, evidenceFactIds } = factIdsFor(
      loaded,
      this.evidenceLedger.forHypothesis(hypothesis.id),
      // The join from an evidence entry to the subjects its query named, keyed
      // by the SPL candidate id — which is what an evidence entry's `queryId`
      // holds. See `factIdsFor` for why the record's own id will not do.
      new Map(
        this.queryLedger
          .all()
          .map((record) => [`spl-${record.intentId}`, record] as const),
      ),
    )

    const ids: string[] = []
    for (const draft of outcome.drafts) {
      // The draft carries the coordinate the engine LOOKED UP, so this reads the
      // fact-id maps under the same key the engine did rather than rebuilding it
      // from `subjectKind` + `subject`. A rebuilt key would be a second
      // implementation of one convention, and a mismatch is invisible: the
      // lookup would miss and the empty list would read as "no facts" (§28).
      //
      // A draft that already names its facts keeps them. The engine resolves
      // some coordinates itself (a rename accumulates both the superseded and
      // the superseding knowledge fact under one record), and overwriting that
      // with a single-key lookup would drop half of what §8 requires be kept.
      const knowledge = draft.knowledgeFactIds.length > 0
        ? draft.knowledgeFactIds
        : (knowledgeFactIds[draft.coordinate] ?? [])
      const evidence = draft.evidenceFactIds.length > 0
        ? draft.evidenceFactIds
        : (evidenceFactIds[draft.coordinate] ?? [])
      ids.push(
        this.reconciliationLedger.record(snapshotId, {
          ...draft,
          knowledgeFactIds: knowledge,
          evidenceFactIds: evidence,
        }),
      )
    }
    return ids
  }

  /**
   * §13/§14: append this run's environment snapshot. Called on EVERY exit path.
   *
   * ── WHY IT IS NOT CALLED AT RECONCILIATION TIME ──────────────────────────
   *
   * §13 asks a snapshot to name the query and evidence records as well as the
   * knowledge and reconciliation ones, and those only exist once the hunt has
   * run. Appending at reconciliation time would freeze `queryRecordIds: []`
   * forever — the store deliberately has no update method (§14) — and §26's
   * walk from a candidate down to its queries would terminate in an empty array.
   *
   * §14 is not weakened by delaying it. What must be frozen is the ENVIRONMENT
   * STATE the hunt reconciled against, and `reconciled` here is the same
   * immutable object the reconciliation produced, captured before any query ran.
   * A later verification cannot reach back and change it.
   *
   * ── WHY IT IS A METHOD RATHER THAN A COPY AT EACH RETURN ─────────────────
   *
   * `run()` has two exits: the §22 insufficient-environment path and the normal
   * one. An earlier revision appended the snapshot only on the second, so the
   * one result §22 exists to produce — "we could not read the environment" — was
   * the one result carrying no record of which planes failed. Extracting the
   * call makes that omission impossible to reintroduce at one exit and not the
   * other.
   */
  #recordSnapshot(input: {
    hypothesis: HuntingHypothesis
    loaded: LoadedKnowledge
    profiled: ProfiledEnvironment
    reconciled: ReconciledEnvironment
    reconciliationRecordIds: readonly string[]
  }): void {
    const { hypothesis, loaded, profiled, reconciled, reconciliationRecordIds } = input
    this.snapshots.record({
      hypothesisId: hypothesis.id,
      knowledgeAvailability: loaded.availability,
      evidenceAvailability: profiled.evidenceAvailability,
      knowledgeRecordIds: loaded.knowledgeRecordIds,
      reconciliationRecordIds,
      queryRecordIds: this.queryLedger.forHypothesis(hypothesis.id).map((record) => record.id),
      evidenceRecordIds: this.evidenceLedger.forHypothesis(hypothesis.id).map((record) => record.id),
      scope: {
        indexes: profiled.profile.indexes.map((index) => index.name),
        lookbackSeconds: reconciled.planningBoundSeconds ?? this.#budget.maxLookbackSeconds,
      },
      ...(reconciled.planningBoundSeconds !== undefined
        ? { planningBoundSeconds: reconciled.planningBoundSeconds }
        : {}),
      environment: reconciled,
    })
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
      window: candidate.window,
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
   *
   * TW-07 (§28): `backendStatus` is read off the outcome rather than written as
   * the literal `"success"`. Reaching this method means the call did not throw,
   * so the record's `executionStatus` is honestly `ok` — but "the call
   * completed" and "the backend says the search succeeded" are different claims,
   * and only the outcome can support the second. A clipped set is `partial` and
   * an unreadable response is `unknown`, both of which the field's own type
   * already admits; writing `success` over either is the same substitution the
   * evidence ledger had, in the record a reviewer reads for cost and coverage.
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
        // TW-08/D13: this was `evidence.totalEvents` — an EVENT count recorded
        // under a field whose own type documents it as "rows the backend said the
        // search produced, before any cap" (`types/query.ts:324`). Both quantities
        // were in hand two lines up and the wrong one was chosen, which is the
        // same unit confusion this milestone is otherwise about; the difference
        // here is that the number is only RECORDED, and no branch reads it, so it
        // misled a reader rather than a decision.
        //
        // `returnedRows` is the right quantity but is still not what the type
        // describes: it is what reached the reduction, after the provider's cap.
        // The transport's genuine pre-cap count (`ExecutionMeta.totalRows`) is
        // parsed and then DISCARDED by the provider, and carrying it here needs a
        // field on `SearchResultMeta` — a named seam, not done quietly. Recording
        // the right quantity imprecisely beats recording the wrong one exactly.
        totalRows: evidence.returnedRows,
        backendStatus: backendStatusFor(evidence.outcome),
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
   *
   * TW-07 (§28): `evidence.totalEvents === 0` alone does not license the word
   * "refuting". It says the reduction is empty; it does not say the ENTERPRISE
   * is. Until this was fixed an `unknown` response — one the transport could not
   * read as a search result at all — or a `partial` one, or a run over an estate
   * that lacks the data, was written into the ledger as a finding that the
   * hypothesis was refuted, with a one-sentence justification ("No events
   * matched…") that the run had not earned. That is the same substitution the
   * transport's six-value vocabulary exists to prevent, one layer up; here it
   * reached the artefact a reader treats as the record.
   *
   * TW-08 then found the first fix over-broad, and the reason is a UNIT. TW-07
   * read `complete` as evidence that a row had come back reporting events, so it
   * required the outcome to be `no-data` and moved the stance away from refuting
   * otherwise. But `SearchOutcome` is derived from the transport's `Results: N`
   * line, and `N` counts ROWS. A bare `| stats count` over a quiet window returns
   * exactly one row — `{count: 0}` — which Splunk reports as `Results: 1`, so the
   * run is `complete` while `totalEvents` is zero. That is not a contradiction;
   * it is the ordinary shape of a completed search that found nothing, and the
   * old rule stanced it `neutral` with a sentence claiming the query "returned
   * nothing readable" about a response that had been read perfectly.
   *
   * So the question now takes the SHAPE as well as the run
   * (`accountsForEmptyResult`): a `complete` run accounts for its emptiness when
   * a row actually arrived. The outcome therefore does not move the stance only
   * away from refuting — it decides which empty results earn it, and an empty
   * result the run did not establish is `neutral` with a finding that says what
   * actually happened.
   */
  #ledgerEntry(
    hypothesis: HuntingHypothesis,
    candidate: SPLCandidate,
    evidence: ReducedEvidence,
    intent: QueryIntent,
  ): EvidenceLedgerEntry {
    const benignSuppressed = evidence.warnings.length > 0
    const empty = evidence.totalEvents === 0
    // The SHAPE is `reduction.inputRows` — the rows that actually reached the
    // reduction — not `returnedRows`, which the provider reports before the cap.
    const negativeEstablished =
      empty && accountsForEmptyResult(evidence.outcome, evidence.reduction.inputRows)
    const stance: EvidenceLedgerEntry["stance"] = !empty
      ? "supporting"
      : negativeEstablished
        ? intent.stage === "AGGREGATION" || intent.stage === "CANDIDATE"
          ? "refuting"
          : "neutral"
        : "neutral"

    return {
      id: `evidence-${hypothesis.id}-${this.evidenceLedger.all().length}`,
      hypothesisId: hypothesis.id,
      queryId: candidate.id,
      finding: !empty
        ? `${evidence.totalEvents} events matched the ${intent.stage} query; ${evidence.entities.length} entity observation(s); ${benignSuppressed ? `${evidence.warnings.length} reduction warning(s) — the result was bounded` : "the result was not truncated"}.`
        : negativeEstablished
          ? `No events matched the ${intent.stage} query over ${evidence.timeRangeSeconds}s.`
          : `The ${intent.stage} query over ${evidence.timeRangeSeconds}s returned nothing readable, and the run reported \`${evidence.outcome}\` rather than a completed empty search, so the ledger records neither the presence nor the absence of matching events.`,
      stance,
      // An entry that establishes nothing is worth less than one that does —
      // and less, deliberately, than the pessimistic 0.5 a genuine negative
      // carries, because a negative is at least a reading of the enterprise.
      confidence: empty
        ? negativeEstablished
          ? 0.5
          : 0.2
        : 0.7,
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

/**
 * TW-07 (§28): the query ledger's `backendStatus`, from the transport's outcome.
 *
 * `no-data` maps to `success` deliberately: a search that ran and matched
 * nothing SUCCEEDED. The distinction this field carries is whether the backend
 * could account for the run, not whether the run found anything — the finding is
 * what `resultSummary` and the evidence ledger are for.
 *
 * `insufficient-environment` and `search-failed` collapse to `unknown` because
 * this enum has no word for them: in both the backend told us the search did not
 * produce a usable answer, which is what `unknown` means here. The outcome
 * itself is not lost — it is on `ReducedEvidence.outcome`, which is where a
 * reader who needs the finer answer looks.
 */
function backendStatusFor(outcome: SearchOutcome): "success" | "partial" | "unknown" {
  if (outcome === "complete" || outcome === "no-data") return "success"
  if (outcome === "partial") return "partial"
  return "unknown"
}

function emptyEvidence(hypothesisId: string): ReducedEvidence {
  return {
    queryId: "none",
    hypothesisId,
    totalEvents: 0,
    returnedRows: 0,
    timeRangeSeconds: 0,
    // §28 honest carrier: no query ran here, so nothing was refused and nothing
    // was found. `search-failed` is the closest of the six — the run never
    // completed — and the warning code below is what callers read, so an empty
    // search stands in for "nothing was attempted" only in this unavoidable
    // sense, and never as a negative.
    outcome: "search-failed",
    topValues: [],
    distributions: [],
    entities: [],
    representativeSamples: [],
    warnings: [
      // NOT `no-rows`. That code asserts the search ran and the estate was
      // quiet; this evidence exists precisely because no search was executed,
      // and `no-rows` here would hand the analyzer's `refuted` branch a
      // fabricated negative.
      { code: "negative-unestablished", message: "no query was executed for this assessment" },
    ],
    reduction: { inputRows: 0, outputTopValues: 0, samplesKept: 0, samplesDropped: 0 },
  }
}

/** Exported so the tool layer can canonicalize without importing path-safety. */
export { canonicalizeResources }
