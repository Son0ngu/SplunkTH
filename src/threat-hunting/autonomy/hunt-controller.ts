/**
 * TH7 §6: the hunt controller.
 *
 * §6: "It must NOT duplicate ReconciliationEngine, QueryPlanner, SPLOptimizer,
 * QueryGuard, TelemetryMapper, EvidenceAnalyzer. It orchestrates them."
 *
 * WHAT THIS IS
 *
 * A deterministic state machine that owns the autonomous hunt loop. Each turn:
 *
 *   1. build `PlannerHuntState` from ledgers it owns        (§8)
 *   2. compute `allowedNextActions` deterministically       (§9)
 *   3. call the planner ONCE                                (§7)
 *   4. validate the returned action                         (§10)
 *   5. apply the transition policy and delegate             (§16–§21)
 *   6. update ledgers and decide whether to continue        (§13)
 *
 * WHAT THIS IS NOT
 *
 * It is not a tool-call dispatcher. §2 forbids the shape
 * `model → arbitrary tool_use → ToolRuntime` for TH7, and the way that is
 * prevented here is that the controller never consults a tool registry: it
 * switches on a closed union it owns, and each branch calls a specific
 * deterministic subsystem with arguments the controller constructed.
 *
 * The model's output influences WHICH branch runs and the SEMANTIC arguments to
 * it. It cannot influence how the branch works, because that code is not
 * reachable from anything the planner can emit.
 *
 * AUTHORITY, RESTATED AS CODE
 *
 *   planner              → chooses the next investigation action (the switch)
 *   HuntController       → validates the transition and orchestrates (this file)
 *   ReconciliationEngine → environment truth                (called, never reimplemented)
 *   QueryGuard           → whether generated SPL may execute (called, never bypassed)
 *   QueryBudget          → Splunk execution limits          (passed through, never widened)
 *   EvidenceAnalyzer     → the verdict                      (called, never overridden)
 *   ledgers              → audit history                    (appended, never rewritten)
 *
 * §21 IN PARTICULAR: the planner may CLAIM a conclusion. It cannot produce one.
 * `CONCLUDE_HUNT` is validated against the analyzer's verdict, and on every exit
 * path — including the ones where the planner never concluded at all — the final
 * status is settled from evidence and availability by `#settleStatus`.
 */

import { isIP } from "node:net"

import { recallLabel, type EntityHistory } from "./entity-history.ts"
import {
  actionFingerprint,
  namedFindings,
  type HuntAction,
  type HuntActionType,
  type HuntConclusion,
} from "./actions.ts"
import {
  BudgetLedger,
  DEFAULT_HUNT_BUDGET,
  type BudgetRemaining,
  type HuntBudget,
} from "./budget.ts"
import {
  allowedActions,
  explainAllowList,
  type AllowedActionInput,
} from "./allowed-actions.ts"
import {
  validateAction,
  validateAgainstState,
  type StateValidationContext,
  type Violation,
} from "./action-validator.ts"
import {
  InMemoryPlannerLedger,
  LoopDetector,
  type PlannerLedger,
  type PlannerLedgerEntry,
  type TerminationReason,
} from "./planner-ledger.ts"
import type { HuntPlanner, PlannerOutcome } from "./planner.ts"
import { plannerStateBytes, type PlannerConceptMapping, type PlannerHuntState } from "./planner-state.ts"
import { selectConcept } from "./concept-selection.ts"
import {
  buildHuntSummary,
  measurementsOf,
  searchIds,
  strongestOfEachKind,
  searchSummary,
  type HuntFinding,
  type HuntSummary,
} from "./hunt-summary.ts"
import { isAbortError } from "./model/errors.ts"

/**
 * §24: cancellation, raised from inside an awaited step.
 *
 * A distinct class rather than a sentinel value because the search path's
 * `catch` cannot otherwise tell "the operator aborted us" from "the provider
 * broke" — and those two must not share a ledger record. `isAbortError` also
 * recognises a provider's own `AbortError`, so a signal passed through to a
 * provider that honours it lands in the same branch.
 */
export class HuntCancelledError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "HuntCancelledError"
  }
}

import type { KnowledgeProvider } from "../knowledge/knowledge-provider.ts"
import {
  InMemoryKnowledgeLedger,
  type KnowledgeLedger,
  type KnowledgeRetrievalDraft,
} from "../knowledge/knowledge-ledger.ts"
import {
  requestKey,
  type KnowledgeOperation,
  type KnowledgeRequest,
} from "../knowledge/notebooklm/transport.ts"
import type {
  AggregateSearchResult,
  EvidenceSearchResult,
  GuardedSearch,
  SplunkProvider,
} from "../splunk/splunk-provider.ts"
import { accountsForEmptyResult, guardedSearch } from "../splunk/splunk-provider.ts"
import type {
  DataModelKnowledge,
  EnterpriseKnowledge,
  EvidenceAvailability,
  FieldKnowledge,
  FieldProfile,
  KnowledgeAvailability,
  LiveIndex,
  LiveSourcetype,
  SearchGuideline,
  SplunkEnvironmentProfile,
  TelemetryMapping,
  TelemetryMappingResult,
} from "../types/telemetry.ts"
import type { HuntingHypothesis, HypothesisTransition } from "../types/hypothesis.ts"
import { transition } from "../types/hypothesis.ts"
import type { ThreatInput } from "../types/threat.ts"
import { MAX_SEARCH_WINDOW_SECONDS } from "../types/query.ts"
import {
  MIN_POPULATION,
  activityPeaks,
  addressScope,
  describedFields,
  type DescribedField,
  observationsFrom,
  populationFilter,
  profileMeasures,
  profileObservations,
  type ActivityBucket,
} from "../analysis/observations.ts"
import type {
  AggregateShape,
  GuardDecision,
  QueryBudget,
  QueryIntent,
  QueryRecord,
  SPLCandidate,
  SearchStage,
} from "../types/query.ts"
import type {
  EvidenceLedger,
  EvidenceLedgerEntry,
  HypothesisAssessment,
  MeasuredDimension,
  MeasuredObservation,
  ObservedEntity,
  ReducedEvidence,
} from "../types/evidence.ts"
import type { DetectionCandidate } from "../types/detection.ts"
import { derived } from "../types/provenance.ts"

import { ThreatInterpreter } from "../planning/threat-interpreter.ts"
import type { BriefReading } from "../planning/brief-reading.ts"
import { SEED_FIELD, type HuntSeed } from "../planning/exploit-observables.ts"
import { WhitelistMatcher, whitelistLabel, type WhitelistRegistry } from "../analysis/whitelist.ts"
import { buildHuntLedger, type HuntLedger } from "./hunt-ledger.ts"
import { lessonLine, MAX_LESSONS, type HuntLesson } from "../analysis/hunt-lessons.ts"
import { addressPair, IsolationChecker, type IsolationHooks, type IsolationResult, type IsolationSearch } from "./isolation-check.ts"
import { HypothesisBuilder } from "../planning/hypothesis-builder.ts"
import { PLATFORM_FIELDS, TelemetryMapper } from "../planning/telemetry-mapper.ts"
import { fieldKind, sourceRelevance, words } from "../planning/field-kinds.ts"
import {
  routineReason,
  type KnownBenignEntry,
  type KnownBenignRegistry,
  type RoutineCheck,
} from "../analysis/recurrence.ts"
import { QueryPlanner } from "../planning/query-planner.ts"
import { INDEXED_SOURCETYPE_FIELD, SplOptimizer } from "../planning/spl-optimizer.ts"
import { QueryGuard } from "../planning/query-guard.ts"
import {
  estateWindowField,
  isRefusal,
  trySearchWindow,
  type SearchWindow,
} from "../planning/search-window.ts"
import { ResultReducer } from "../analysis/result-reducer.ts"
import { EvidenceAnalyzer } from "../analysis/evidence-analyzer.ts"
import { InMemoryEvidenceLedger, InMemoryQueryLedger } from "../analysis/evidence-ledger.ts"
import { ReconciliationEngine } from "../reconciliation/engine.ts"
import type { ReconciledEnvironment, ReconciliationRecord } from "../reconciliation/types.ts"
import { InMemoryReconciliationLedger } from "../reconciliation/ledger.ts"
import { InMemorySnapshotStore } from "../reconciliation/snapshot.ts"
import { DetectionBuilder } from "../detection/detection-builder.ts"
import { DetectionOverlapAnalyzer } from "../detection/overlap-analyzer.ts"
import type {
  ThreatHuntActionBoundary,
  ThreatHuntSearchAuthorization,
  ThreatHuntSearchRequest,
} from "../runtime/action-executor.ts"

// ── options and result ──────────────────────────────────────────────────────

export interface HuntControllerOptions {
  knowledge: KnowledgeProvider
  splunk: SplunkProvider
  planner: HuntPlanner
  /** §12: Splunk execution limits. SEPARATE from `huntBudget`, never merged. */
  queryBudget: QueryBudget
  /** §11: reasoning/action limits. The model cannot expand it. */
  huntBudget?: HuntBudget
  /**
   * Let the planner use every live sourcetype and every field it was seen to
   * carry, beside the named concepts (`TelemetryMapperOptions.estateSources`).
   */
  estateSources?: boolean
  /**
   * Run with a hunt plan: the planner first restates the brief as questions
   * (`REFINE_HYPOTHESIS.revisedObservables`), every search names the question
   * it answers, and a conclusion waits for questions no search has answered.
   */
  questionPlan?: boolean
  /**
   * Before a planner aggregate runs, read the 100 latest events its filters
   * match: none, or none carrying a field it groups by or measures, refuses it
   * with what the events do carry, before a long search is paid for.
   */
  fieldPreflight?: boolean
  /** Where known benign is kept between hunts. A hunt labels what an analyst approved. Optional. */
  knownBenign?: KnownBenignRegistry
  /** The whitelist rules analysts wrote. A hunt labels the values that belong to one in force. Optional. */
  whitelist?: WhitelistRegistry
  /** What earlier hunts know about an entity (analyst answers, other hunts that met it), shown as a label. */
  entityHistory?: EntityHistory
  /** The brief as read and approved before the plan: its concepts, dimensions and side replace the table's. */
  briefReading?: BriefReading
  /** Values the hunt starts from (an approved observable set): candidate entities from the first turn. */
  seeds?: readonly HuntSeed[]
  /** What earlier hunts of the same kind of brief did to reach a confirmed finding: hints, shown to the planner. */
  lessons?: readonly HuntLesson[]
  /** Overridable so tests pin short windows. */
  defaultLookbackSeconds?: number
  /** §29: how long a planner call may take before it is a timeout. */
  plannerTimeoutMs?: number
  /** Injectable clock, so ledger timestamps are deterministic in tests. */
  now?: () => Date
  /** Shared generic permission boundary below accepted domain actions. */
  actionExecutor?: ThreatHuntActionBoundary
}

/**
 * §26: one hop of the explainability walk, materialised.
 *
 * The walk itself is `DetectionCandidate → Hypothesis → PlannerAction →
 * QueryIntent → QueryRecord → Evidence → Reconciliation → Snapshot`; this
 * records what each hop resolved to for THIS hunt, so a reader does not have to
 * re-derive it by replaying the ledgers.
 *
 * It carries ids, never prose. §26 forbids storing chain-of-thought, and this
 * structure is why the prohibition costs nothing: every claim the planner made
 * is reachable through a typed record.
 */
export interface HuntTraceHop {
  from: string
  to: string
  ids: readonly string[]
}

export interface HuntOutcome {
  huntId: string
  objective: string
  /** §13: why the loop stopped. Always set — there is no "still running" state. */
  termination: TerminationReason
  /** One line, report-ready. */
  terminationDetail: string
  hypotheses: readonly HuntingHypothesis[]
  transitions: readonly HypothesisTransition[]
  /**
   * §21: the status the CONTROLLER settled on, never merely the planner's claim.
   *
   * `insufficient-environment` is its own value, not folded into
   * `inconclusive`. §32 lists it separately for a reason: "we could not verify
   * this here" is a finding about the ENVIRONMENT, and it is the only one of the
   * two a reader can act on — the remedy is to widen collection or reach another
   * index, whereas `inconclusive` says the evidence itself was ambiguous and no
   * infrastructure change would help. Collapsing them loses exactly the part
   * that tells an operator what to do next. The action union has carried the
   * distinction since §32; it was only the exit status that dropped it.
   */
  finalStatus: "open" | "supported" | "refuted" | "inconclusive" | "insufficient-environment"
  plannerTurns: number
  allowedActionsByTurn: readonly (readonly HuntActionType[])[]
  /** §25: the ids of this hunt's planner-ledger records. */
  plannerRecordIds: readonly string[]
  /** §21: conclusions the planner proposed and the controller refused. */
  rejectedConclusions: readonly { conclusion: HuntConclusion; reason: string }[]
  knowledgeAvailability: KnowledgeAvailability
  evidenceAvailability: EvidenceAvailability
  snapshotId: string
  reconciliationRecordIds: readonly string[]
  /** §37: present only when the deterministic builder produced one. */
  detection?: DetectionCandidate
  /**
   * §32: the largest planner state serialized during the hunt. A test asserts
   * this stays bounded; it is reported so a regression is diagnosable rather
   * than merely failing.
   */
  maxPlannerStateBytes: number
  /** What the hunt did and found, in numbers read from its own records. */
  summary: HuntSummary
  /** Every entity the hunt measured or aimed a search at; the summary shows only those that stood out most. */
  ledger?: HuntLedger
  /** §26: the resolved explainability walk. */
  trace: readonly HuntTraceHop[]
}

// ── the controller ──────────────────────────────────────────────────────────

export class HuntController {
  readonly #knowledge: KnowledgeProvider
  readonly #splunk: SplunkProvider
  readonly #planner: HuntPlanner
  readonly #queryBudget: QueryBudget
  readonly #budget: BudgetLedger
  readonly #defaultLookbackSeconds: number
  readonly #plannerTimeoutMs: number
  readonly #now: () => Date
  readonly #actionExecutor: ThreatHuntActionBoundary | undefined

  // Deterministic subsystems — orchestrated, never duplicated (§6).
  readonly interpreter = new ThreatInterpreter()
  readonly hypothesisBuilder = new HypothesisBuilder()
  readonly mapper: TelemetryMapper
  readonly queryPlanner = new QueryPlanner()
  readonly optimizer: SplOptimizer
  readonly guard = new QueryGuard()
  readonly reducer = new ResultReducer()
  readonly analyzer = new EvidenceAnalyzer()
  readonly detectionBuilder = new DetectionBuilder()
  readonly overlapAnalyzer = new DetectionOverlapAnalyzer()
  readonly reconciliation = new ReconciliationEngine()

  // Ledgers — the audit surface (§25, §26). The controller owns all of them;
  // nothing else in TH7 writes to them.
  readonly evidenceLedger: EvidenceLedger = new InMemoryEvidenceLedger()
  readonly queryLedger = new InMemoryQueryLedger()
  readonly knowledgeLedger: KnowledgeLedger = new InMemoryKnowledgeLedger()
  readonly reconciliationLedger = new InMemoryReconciliationLedger()
  readonly snapshots = new InMemorySnapshotStore()
  readonly plannerLedger: PlannerLedger
  /**
   * What each completed aggregate surfaced, by query record id, in order. An
   * audit surface like the ledgers: progress reporting reads it; the planner
   * and the analyzer do not.
   */
  readonly surfaced: { readonly queryId: string; readonly entities: readonly ObservedEntity[]; readonly ranked?: readonly ObservedEntity[] }[] = []
  /** What this run's aggregates measured; the analyzer's measured rule reads it. */
  readonly #observations: MeasuredObservation[] = []
  /** The dimensions a whole-population aggregate has measured, outlier or not. */
  readonly #measuredDimensions = new Set<MeasuredDimension>()
  /**
   * When each sourcetype this hunt aggregates was active, by `index/sourcetype`.
   * One search sees one window; this is what says which window to look in.
   */
  readonly #activity = new Map<string, ActivityProfile>()

  /**
   * Field profiles read in this run, by `index/sourcetype`. Profiling is one
   * metadata call per sourcetype, one at a time; a live run spent 93 seconds
   * reading the same thirteen sourcetypes three times. A profile is reused
   * while it is younger than `FIELD_PROFILE_TTL_MS`.
   */
  readonly #fieldProfiles = new Map<string, { readAt: number; fields: readonly FieldProfile[] }>()

  #currentKnowledge: EnterpriseKnowledge = blankKnowledge()
  #currentProfile: SplunkEnvironmentProfile = blankProfile()
  #lastReductionWarnings: readonly string[] = []
  /** What the last planner state listed as not established; the summary reports it. */
  #openQuestions: readonly string[] = []
  /** The finding the planner proposed about one entity, when it named one. */
  #findings: HuntFinding[] = []
  readonly #questionPlan: boolean
  readonly #fieldPreflight: boolean
  /** Samples read before aggregates, by source, window and filters; null when the sample did not complete. */
  readonly #samples = new Map<string, readonly DescribedField[] | null>()
  /** Whether events carrying fields a sample missed were found in the window, by sample and fields. */
  readonly #confirmations = new Map<string, boolean>()
  /** Per source, the names the index summaries know it by, when a sample showed they differ. */
  readonly #indexedNames = new Map<string, readonly string[]>()
  /** The hunt plan's questions, in the planner's words; `q<n>` is entry n-1. */
  #questions: readonly string[] = []
  /** Which questions each search was run to answer, by query record id. */
  readonly #answers = new Map<string, readonly string[]>()
  /** Entities some search has already ranked without. */
  readonly #excluded = new Set<string>()
  /** The brief's words, against which sources are ranked for showing. */
  #briefWords: ReadonlySet<string> = new Set()
  /** Sources the hunt has opened by naming or searching them. */
  readonly #openedSources = new Set<string>()
  readonly #knownBenign: KnownBenignRegistry | undefined
  readonly #whitelistRegistry: WhitelistRegistry | undefined
  #whitelist = new WhitelistMatcher([])
  /** A registry of labels that could not be read: the hunt then labelled nothing from it, and says so. */
  #labelsUnreadable: string[] = []
  /** What a search found about each `isolated` rule a member of which the hunt met, by rule and source. */
  readonly #isolation = new Map<string, IsolationResult>()
  /** Values an `isolated` rule labelled that its check cannot read (a name, not an address), by rule name. */
  readonly #unverifiedNames = new Map<string, Set<string>>()
  #isolationSearches = 0
  readonly #entityHistory: EntityHistory | undefined
  readonly #briefReading: BriefReading | undefined
  readonly #seeds: readonly HuntSeed[]
  readonly #lessons: readonly HuntLesson[]
  /** The recall label of each entity looked up so far; an id looked up with nothing recalled maps to "". */
  readonly #recall = new Map<string, string>()
  /** Entries in force when the hunt began. */
  #knownEntries: readonly KnownBenignEntry[] = []
  /** What the hunt found about routine behaviour, by entity id; one check per entity. */
  readonly #routine = new Map<string, RoutineCheck>()
  /** Per source, the fewest events a window held when an unnarrowed search of it ran out of time. */
  readonly #tooLarge = new Map<string, number>()
  /** What describe aggregates returned, in order. */
  readonly #profiles: PlannerHuntState["evidence"]["profiles"][number][] = []
  /**
   * The conclusion the planner proposed and validation accepted, kept for the
   * final settle. `HypothesisStatus` cannot carry `insufficient-environment`,
   * so without this the conclusion is flattened to `inconclusive` before the
   * status is decided (§32).
   */
  #settledConclusion: HuntConclusion | undefined

  /**
   * §24: the signal for the run in progress, held as a field.
   *
   * Cancellation used to reach the planner call and nothing else: the
   * between-turns check at the top of the loop, and `#callPlanner`, were the
   * only two places that looked at it. So an abort landing during a knowledge
   * lookup, a telemetry profile or a search left that await to run to
   * completion — real provider work, and sometimes a real SPL execution, AFTER
   * the hunt had been cancelled. §24's five phases require the check to be
   * *after each await*, and the phases are reached through helpers
   * (`#retrieve`, `#runSearch`, `#profileEnvironment`) that do not take a
   * signal.
   *
   * Threading it through those signatures would mean every caller could forget
   * it — a call site that omits the argument still compiles. A per-run field
   * cannot be forgotten: `#retrieve` and `#runSearch` read `this.#signal`, so a
   * new call path is covered the moment it exists. The field is reset at the
   * top of every `run`, and the default never-aborting signal is used when the
   * caller passes none, so a controller run without cancellation behaves
   * exactly as before.
   */
  #signal: AbortSignal = new AbortController().signal
  #currentHuntId = "hunt-unstarted"

  constructor(options: HuntControllerOptions) {
    this.#knowledge = options.knowledge
    this.#splunk = options.splunk
    this.#planner = options.planner
    this.#queryBudget = options.queryBudget
    this.#budget = new BudgetLedger(options.huntBudget ?? DEFAULT_HUNT_BUDGET)
    this.mapper = new TelemetryMapper({ estateSources: options.estateSources ?? false })
    this.#questionPlan = options.questionPlan ?? false
    this.#fieldPreflight = options.fieldPreflight ?? false
    this.#knownBenign = options.knownBenign
    this.#whitelistRegistry = options.whitelist
    this.#entityHistory = options.entityHistory
    this.#briefReading = options.briefReading
    this.#seeds = options.seeds ?? []
    this.#lessons = (options.lessons ?? []).slice(0, MAX_LESSONS)
    this.#defaultLookbackSeconds = options.defaultLookbackSeconds ?? 30 * 24 * 60 * 60
    this.#plannerTimeoutMs = options.plannerTimeoutMs ?? 30_000
    this.#now = options.now ?? (() => new Date())
    this.#actionExecutor = options.actionExecutor
    this.plannerLedger = new InMemoryPlannerLedger(
      options.now !== undefined ? { now: options.now } : {},
    )
    this.optimizer = new SplOptimizer({ rawEventPreview: options.queryBudget.maxEvidenceSamples })
  }

  /** §12: exposed so a caller can see the two budgets are separate objects. */
  get queryBudget(): QueryBudget {
    return this.#queryBudget
  }

  get huntBudget(): HuntBudget {
    return this.#budget.limit
  }

  get budgetRemaining(): BudgetRemaining {
    return this.#budget.remaining()
  }

  /**
   * §6/§24: run the autonomous hunt.
   *
   * Returns an outcome for EVERY exit path. Nothing throws on the normal paths —
   * §13 requires deterministic termination, and an exception escaping the loop
   * would make the termination reason a property of the caller's `try/catch`
   * rather than a recorded fact.
   */
  async run(input: ThreatInput, options: { signal?: AbortSignal } = {}): Promise<HuntOutcome> {
    const signal = options.signal ?? new AbortController().signal
    this.#signal = signal
    // Per-run, like the signal: a conclusion from an earlier run must not settle
    // this one's status.
    this.#settledConclusion = undefined
    this.surfaced.length = 0
    this.#measuredDimensions.clear()
    this.#observations.length = 0
    this.#activity.clear()
    this.#openQuestions = []
    this.#findings = []
    this.#questions = []
    this.#answers.clear()
    this.#excluded.clear()
    this.#profiles.length = 0
    this.#tooLarge.clear()
    this.#samples.clear()
    this.#indexedNames.clear()
    this.#openedSources.clear()
    this.#routine.clear()
    // A registry that cannot be read leaves the hunt with nothing set aside, not without a hunt.
    // A label now stops an automatic investigation, so the hunt says when it could read none.
    this.#labelsUnreadable = []
    this.#confirmations.clear()
    this.#isolation.clear()
    this.#unverifiedNames.clear()
    this.#isolationSearches = 0
    this.#knownEntries =
      this.#knownBenign === undefined
        ? []
        : await this.#knownBenign.entries().catch(() => {
            this.#labelsUnreadable.push("known benign")
            return []
          })
    this.#whitelist = new WhitelistMatcher(
      this.#whitelistRegistry === undefined
        ? []
        : await this.#whitelistRegistry.rules().catch(() => {
            this.#labelsUnreadable.push("the whitelist rules")
            return []
          }),
    )
    this.#recall.clear()
    this.#briefWords = words(`${input.title} ${input.text}`)
    this.#fieldProfiles.clear()
    const huntId = `hunt-${input.id}`
    this.#currentHuntId = huntId

    // ── 1. interpret + first hypothesis (deterministic, not planner-driven) ──
    const behavior = this.interpreter.interpret(input, this.#briefReading)
    const hypotheses: HuntingHypothesis[] = [this.hypothesisBuilder.build(input, behavior)]
    // §15: the baseline the FIRST turn's progress is measured against. Captured
    // here, before any turn runs, because a baseline taken after the turn would
    // make the opening turn look like it changed nothing.
    const transitions: HypothesisTransition[] = []
    const priorStatements = new Map<string, string[]>()
    const candidateEntities = new Map<string, CandidateEntity>()
    // An observable's value is no field of any source: it is followed as a literal wherever it is searched.
    for (const seed of this.#seeds) {
      const id = `${SEED_FIELD}:${seed.value}`
      if (!candidateEntities.has(id)) candidateEntities.set(id, { id, field: SEED_FIELD, value: seed.value, count: 0, seed: seed.label })
    }
    const rejectedConclusions: { conclusion: HuntConclusion; reason: string }[] = []
    const recentActions: PlannerHuntState["recentActions"][number][] = []

    // ── 2. knowledge + evidence planes (deterministic, §16/§17) ─────────────
    //
    // §24 covers the pre-loop phases too: an operator who gives up during the
    // opening profile must not have the hunt run to the turn budget first. The
    // plane loaders read `this.#signal` and throw, so the whole prologue is
    // wrapped rather than each call checked.
    let loaded: LoadedKnowledge
    let profiled: { profile: SplunkEnvironmentProfile; availability: EvidenceAvailability }
    try {
      loaded = await this.#loadKnowledge(hypotheses[0]!)
      const loadedKnowledge = loaded.knowledge
      profiled = await this.#profileEnvironment(loadedKnowledge)
    } catch (error) {
      if (!(error instanceof HuntCancelledError) && !isAbortError(error)) throw error
      // §25: no turn is recorded, because no turn ran. The planner was never
      // called before the prologue, so a ledger entry here would claim a
      // planner call that never happened — the opposite of completeness. The
      // outcome carries the cancellation instead.
      return this.#outcome({
        huntId,
        input,
        hypotheses,
        termination: "cancelled",
        terminationDetail:
          error instanceof Error ? error.message : "the hunt was cancelled before the first turn (§24)",
        knowledgeAvailability: "unavailable",
        evidenceAvailability: "unavailable",
        // §26: a hunt cancelled before its first turn has no reconciled
        // environment and no reconciliation records. The id is minted anyway so
        // the outcome keeps ONE shape — a reader never has to branch on whether
        // a snapshot exists to know which fields are present.
        snapshotId: `snap-cancelled-${huntId}`,
        reconciliationRecordIds: [],
      })
    }
    let knowledge = loaded.knowledge
    let profile = profiled.profile
    let reconciled = this.#reconcile(knowledge, profile, loaded.availability, profiled.availability)

    const loopDetector = new LoopDetector(this.#budget.limit.maxRepeatedActions)
    let invalidStreak = 0
    let plannerErrorStreak = 0
    let termination: TerminationReason = "internal-error"
    let terminationDetail = "the loop exited without recording a reason"
    let maxPlannerStateBytes = 0
    let detection: DetectionCandidate | undefined
    let lastAssessment: HypothesisAssessment | undefined

    // ── 3. the autonomous loop (§6) ─────────────────────────────────────────
    for (;;) {
      if (signal.aborted) {
        termination = "cancelled"
        terminationDetail = "the hunt was cancelled between turns (§36)"
        break
      }
      if (this.#budget.turnsExhausted) {
        termination = "planner-budget-exhausted"
        terminationDetail = `planner turn limit reached (${this.#budget.limit.maxPlannerTurns})`
        break
      }
      // §22: both planes blind is an explicit result, not a hunt that runs and
      // finds nothing — "we could not look" is not "we looked and saw nothing".
      if (loaded.availability === "unavailable" && profiled.availability === "unavailable") {
        termination = "environment-unavailable"
        terminationDetail =
          "both the knowledge plane and the evidence plane were unavailable, so no claim about the environment could be made (§22)"
        break
      }

      const mappingResult = this.#mappingResult(hypotheses[0]!, knowledge, profile, reconciled)
      const mappings = this.#conceptMappings(mappingResult, reconciled)
      const allowedInput = this.#allowListInput({
        hypotheses,
        mappings,
        candidateEntities: [...candidateEntities.values()],
        evidenceAvailability: profiled.availability,
        knowledgeAvailability: loaded.availability,
      })
      const allowed = allowedActions(allowedInput)
      const relevance = explainAllowList(allowedInput, allowed)

      if (allowed.length === 0) {
        termination = "no-valid-actions"
        terminationDetail = relevance
        break
      }

      // ── 3a. build the planner-visible state (§8/§32) ─────────────────────
      const state = this.#plannerState({
        huntId,
        input,
        hypotheses,
        priorStatements,
        mappingResult,
        mappings,
        allowed,
        reconciled,
        candidateEntities: [...candidateEntities.values()],
        recentActions,
        rejectedConclusions,
        knowledge,
        loaded,
        evidenceAvailability: profiled.availability,
        lastAssessment,
      })
      maxPlannerStateBytes = Math.max(maxPlannerStateBytes, plannerStateBytes(state))
      this.#openQuestions = state.unresolvedQuestions

      // ── 3b. call the planner ONCE (§7) ───────────────────────────────────
      this.#budget.spendTurn()
      const turn = this.#budget.turnsUsed
      const plannerOutcome = await this.#callPlanner(state, signal)

      // ── 3c. a failed call is recorded, never synthesised (§29) ───────────
      if (plannerOutcome.status !== "ok") {
        const recordId = this.#recordFailedCall({
          huntId,
          turn,
          allowed,
          relevance,
          outcome: plannerOutcome,
        })
        if (plannerOutcome.status === "cancelled") {
          termination = "cancelled"
          terminationDetail = "the planner call was cancelled (§36)"
          this.#markTermination(recordId, termination)
          break
        }
        if (plannerOutcome.status === "provider-error" || plannerOutcome.status === "timeout") {
          // §29: a provider outage is `planner-error`. Retries are allowed up to
          // the budget so a transient blip does not end the hunt. Each retry
          // still costs a turn, so it cannot become an unbounded spin.
          plannerErrorStreak += 1
          const limit = this.#budget.limit.maxPlannerFailures
          if (plannerErrorStreak >= limit) {
            termination = "planner-error"
            terminationDetail = `planner failed ${limit === 2 ? "twice" : `${limit} times`} consecutively (${plannerOutcome.status}: ${failureDetail(plannerOutcome)})`
            this.#markTermination(recordId, termination)
            break
          }
          recentActions.push(
            recent(turn, "(planner call failed)", `${plannerOutcome.status} — retrying once`),
          )
          trim(recentActions)
          continue
        }
        // malformed: §29 corrective feedback. The violations go into the next
        // turn's state, and the planner gets `maxInvalidActions` chances.
        invalidStreak += 1
        if (invalidStreak >= this.#budget.limit.maxInvalidActions) {
          termination = "repeated-invalid-actions"
          terminationDetail = `planner produced ${invalidStreak} unusable responses in a row`
          this.#markTermination(recordId, termination)
          break
        }
        recentActions.push(
          recent(turn, "(planner response unusable)", `${plannerOutcome.status} — corrective feedback sent`),
        )
        trim(recentActions)
        continue
      }

      plannerErrorStreak = 0
      const proposed = plannerOutcome.action

      // ── 3d. validate the SHAPE (§10) ─────────────────────────────────────
      const shape = validateAction(proposed)
      if (!shape.ok) {
        invalidStreak += 1
        const recordId = this.#recordInvalid({
          huntId,
          turn,
          allowed,
          relevance,
          action: proposed,
          violations: shape.violations,
          elapsedMs: plannerOutcome.elapsedMs,
          streak: invalidStreak,
        })
        if (invalidStreak >= this.#budget.limit.maxInvalidActions) {
          termination = "repeated-invalid-actions"
          terminationDetail = `planner produced ${invalidStreak} invalid actions in a row`
          this.#markTermination(recordId, termination)
          break
        }
        recentActions.push(refusedAction(turn, proposed, shape.violations, allowed))
        trim(recentActions)
        continue
      }

      // ── 3e. validate the TRANSITION (§9/§10/§21) ─────────────────────────
      const stateCheck = validateAgainstState(shape.action, {
        allowed,
        hypothesisIds: hypotheses.map((hypothesis) => hypothesis.id),
        candidateEntityIds: [...candidateEntities.keys()],
        allowListInput: allowedInput,
        ...(lastAssessment !== undefined ? { analyzerVerdict: lastAssessment.verdict } : {}),
        hasSupportingEvidence: this.#supportingEvidence(hypotheses[0]!.id) > 0,
        evidenceAvailability: profiled.availability,
        openLeads:
          allowed.includes("RUN_AGGREGATE_SEARCH") && this.#budget.remaining().aggregateSearchesRemaining > 0
            ? [...this.#openLeads(), ...this.#unansweredQuestions()]
            : [],
        ...(this.#questionPlan ? { plan: { questionIds: this.#questions.map((_, index) => `q${index + 1}`) } } : {}),
        ...(shape.action.type === "CONCLUDE_HUNT"
          ? this.#measuredEntities(namedFindings(shape.action).map((named) => candidateEntities.get(named.entityId)), hypotheses, { knowledge, profile, reconciled })
          : {}),
      })

      if (!stateCheck.ok) {
        invalidStreak += 1
        const rejected =
          shape.action.type === "CONCLUDE_HUNT"
            ? {
                conclusion: shape.action.conclusion,
                reason: stateCheck.violations.map((violation) => violation.message).join(" "),
              }
            : undefined
        if (rejected !== undefined) rejectedConclusions.push(rejected)
        const recordId = this.#recordInvalid({
          huntId,
          turn,
          allowed,
          relevance,
          action: shape.action,
          violations: stateCheck.violations,
          elapsedMs: plannerOutcome.elapsedMs,
          streak: invalidStreak,
          ...(rejected !== undefined ? { rejectedConclusion: rejected } : {}),
        })
        if (invalidStreak >= this.#budget.limit.maxInvalidActions) {
          termination = "repeated-invalid-actions"
          terminationDetail = `planner produced ${invalidStreak} invalid actions in a row`
          this.#markTermination(recordId, termination)
          break
        }
        recentActions.push(refusedAction(turn, shape.action, stateCheck.violations, [shape.action.type]))
        trim(recentActions)
        continue
      }

      invalidStreak = 0
      const action = stateCheck.action

      // ── 3f. apply the transition (§16–§21) ───────────────────────────────
      const before = this.#facts(hypotheses, candidateEntities)
      let applied: AppliedAction
      try {
        applied = await this.#apply({
          action,
          hypotheses,
          transitions,
          priorStatements,
          candidateEntities,
          knowledge,
          profile,
          reconciled,
          lastAssessment,
          resolve: (next) => {
            knowledge = next.knowledge
            profile = next.profile
            reconciled = next.reconciled
          },
        })
      } catch (error) {
        // §24: a cancellation raised from inside an awaited phase — a knowledge
        // lookup, an environment profile, a search — lands here. §25 still wants
        // the turn on the ledger, so the refusal is recorded as a turn that was
        // chosen and NOT executed, and then the loop stops.
        if (!(error instanceof HuntCancelledError) && !isAbortError(error)) throw error
        const cancelledRecordId = this.plannerLedger.record({
          huntId,
          plannerTurn: turn,
          stateSnapshotId: reconciled.snapshotId,
          allowedActions: allowed,
          allowListReason: relevance,
          plannerCall: { status: "ok", elapsedMs: plannerOutcome.elapsedMs },
          chosenAction: {
            type: action.type,
            ...("hypothesisId" in action && action.hypothesisId !== undefined
              ? { hypothesisId: action.hypothesisId }
              : {}),
            reason: action.reason,
            fingerprint: actionFingerprint(action),
          },
          validation: { accepted: true, violations: [] },
          execution: execution("not-executed", "the hunt was cancelled during this action (§24)"),
          materialProgress: false,
          progressDetail: "cancelled before the action completed",
          repetitionCount: 0,
        })
        termination = "cancelled"
        terminationDetail =
          error instanceof Error
            ? error.message
            : `the hunt was cancelled during \`${action.type}\` (§24)`
        this.#markTermination(cancelledRecordId, termination)
        break
      }
      if (applied.assessment !== undefined) lastAssessment = applied.assessment

      // ── 3g. progress, loop detection, ledger (§14/§15/§25) ───────────────
      const progress = diffFacts(before, this.#facts(hypotheses, candidateEntities))
      const repetition = loopDetector.observe(applied.fingerprint, progress.material)

      const recordId = this.plannerLedger.record({
        huntId,
        plannerTurn: turn,
        stateSnapshotId: reconciled.snapshotId,
        allowedActions: allowed,
        allowListReason: relevance,
        plannerCall: { status: "ok", elapsedMs: plannerOutcome.elapsedMs },
        chosenAction: {
          type: action.type,
          ...(applied.hypothesisId !== undefined ? { hypothesisId: applied.hypothesisId } : {}),
          reason: action.reason,
          ...(action.expectedInformationGain !== undefined
            ? { expectedInformationGain: action.expectedInformationGain }
            : {}),
          ...(action.uncertainty !== undefined ? { uncertainty: action.uncertainty } : {}),
          fingerprint: applied.fingerprint,
        },
        validation: { accepted: true, violations: [] },
        execution: applied.execution,
        materialProgress: progress.material,
        progressDetail: progress.detail,
        repetitionCount: repetition,
      })

      recentActions.push({
        turn,
        type: action.type,
        ...(applied.hypothesisId !== undefined ? { hypothesisId: applied.hypothesisId } : {}),
        summary: applied.summary,
        materialProgress: progress.material,
        outcome: applied.outcomeLine,
      })
      trim(recentActions)

      // §14: a loop is a PROGRESS failure, not a cost one. The count rises only
      // when nothing material changed, so a follow-up query that learned
      // something new is a legitimate next step, not a repeat.
      if (loopDetector.isLoop(repetition)) {
        termination = "loop-detected"
        terminationDetail = `the planner repeated \`${action.type}\` ${repetition} times with no material progress`
        this.#markTermination(recordId, termination)
        break
      }

      // ── 3h. an accepted conclusion ends the hunt ─────────────────────────
      if (action.type === "CONCLUDE_HUNT") {
        termination = "concluded"
        // Set by `#conclude` a moment ago; read through a call so the compiler
        // does not hold it to the `undefined` this method assigned at its start.
        const findings = this.#proposedFindings()
        const carried = findings.filter((finding) => finding.carriedByEvidence)
        const proposed = findings.filter((finding) => !finding.carriedByEvidence)
        terminationDetail =
          findings.length === 0
            ? `the planner concluded \`${action.conclusion}\``
            : [
                ...(carried.length === 0 ? [] : [`the planner concluded \`${action.conclusion}\` on ${carried.map((finding) => finding.entityId).join(", ")}`]),
                ...(proposed.length === 0
                  ? []
                  : [
                      `the planner proposed \`${action.conclusion}\` on ${proposed.map((finding) => finding.entityId).join(", ")} from ` +
                        `${proposed.reduce((sum, finding) => sum + finding.measurements.length, 0)} recorded measurement(s); the evidence rules do not carry ${proposed.length === 1 ? "it" : "them"}, so a person decides`,
                    ]),
              ].join("; ")
        this.#markTermination(recordId, termination)
        break
      }
    }

    // ── 4. settle the hypothesis status deterministically (§21) ─────────────
    const finalStatus = this.#settleStatus(hypotheses, transitions, termination, {
      evidenceAvailability: profiled.availability,
      ...(lastAssessment !== undefined ? { assessment: lastAssessment } : {}),
      ...(this.#settledConclusion !== undefined
        ? { settledConclusion: this.#settledConclusion }
        : {}),
    })

    // ── 5. reconciliation, then snapshot (TH6C §13/§14/§26) ─────────────────
    const snapshotIds = this.#fileReconciliations(hypotheses[0]!, reconciled.snapshotId)
    const evidenceIds = this.evidenceLedger
      .forHypothesis(hypotheses[0]!.id)
      .map((entry) => entry.id)
    this.snapshots.record({
      hypothesisId: hypotheses[0]!.id,
      knowledgeAvailability: loaded.availability,
      evidenceAvailability: profiled.availability,
      knowledgeRecordIds: loaded.recordIds,
      reconciliationRecordIds: snapshotIds,
      queryRecordIds: this.queryLedger.all().map((record) => record.id),
      evidenceRecordIds: evidenceIds,
      scope: {
        indexes: profile.indexes.map((index) => index.name),
        lookbackSeconds: reconciled.planningBoundSeconds ?? this.#queryBudget.maxLookbackSeconds,
      },
      ...(reconciled.planningBoundSeconds !== undefined
        ? { planningBoundSeconds: reconciled.planningBoundSeconds }
        : {}),
      environment: reconciled,
    })

    // ── 6. detection candidate, only via the deterministic builder (§37) ────
    if (finalStatus === "supported" && this.#supportingEvidence(hypotheses[0]!.id) > 0) {
      const executable = this.#mappingResult(hypotheses[0]!, knowledge, profile, reconciled)
        .mappings.filter((mapping) => mapping.verification !== "absent")
        .at(0)
      const lastQuery = this.queryLedger
        .forHypothesis(hypotheses[0]!.id)
        .filter((record) => record.executionStatus === "ok")
        .at(-1)
      if (executable !== undefined && lastQuery !== undefined) {
        detection = this.detectionBuilder.build({
          hypothesis: hypotheses[0]!,
          mapping: executable,
          huntIntent: lastQuery.intent,
          huntCandidate: candidateFromRecord(lastQuery),
          evidence: this.evidenceLedger.forHypothesis(hypotheses[0]!.id),
          existingDetection: this.overlapAnalyzer.analyze({
            hypothesis: hypotheses[0]!,
            mapping: executable,
            existing: knowledge.existingDetections,
            existingDetectionsUnavailable: knowledge.existingDetectionsUnavailable === true,
          }),
          snapshotId: reconciled.snapshotId,
        })
      }
    }

    return this.#outcome({
      huntId,
      input,
      hypotheses,
      termination,
      terminationDetail,
      finalStatus,
      transitions,
      rejectedConclusions,
      knowledgeAvailability: loaded.availability,
      evidenceAvailability: profiled.availability,
      snapshotId: reconciled.snapshotId,
      reconciliationRecordIds: snapshotIds,
      maxPlannerStateBytes,
      ...(detection !== undefined ? { detection } : {}),
      ...(lastAssessment === undefined ? {} : { analyzerReason: lastAssessment.reasoning }),
    })
  }

  /**
   * §26: assemble the outcome, deriving the trace from the ledger.
   *
   * Shared with the pre-turn cancellation path, which has no profile, no
   * snapshot and no detection to report. The trace is built HERE rather than at
   * the call sites so a hunt that stopped early still yields the same shape: a
   * reader walking `PlannerAction → QueryRecord → Evidence` gets the partial
   * chain up to where the hunt actually got, instead of a differently-shaped
   * object that a strict consumer would have to special-case.
   */
  #outcome(input: {
    huntId: string
    input: ThreatInput
    hypotheses: readonly HuntingHypothesis[]
    termination: TerminationReason
    terminationDetail: string
    finalStatus?: HuntOutcome["finalStatus"]
    transitions?: readonly HypothesisTransition[]
    rejectedConclusions?: readonly { conclusion: HuntConclusion; reason: string }[]
    knowledgeAvailability: KnowledgeAvailability
    evidenceAvailability: EvidenceAvailability
    snapshotId: string
    reconciliationRecordIds: readonly string[]
    detection?: DetectionCandidate
    maxPlannerStateBytes?: number
    analyzerReason?: string
  }): HuntOutcome {
    const plannerRecords = this.plannerLedger.forHunt(input.huntId)
    const finalStatus =
      input.finalStatus ??
      this.#settleStatus([...input.hypotheses], [], input.termination, {
        evidenceAvailability: input.evidenceAvailability,
      })
    const snapshotIds = input.reconciliationRecordIds ?? []
    const summary = buildHuntSummary({
      verdict: {
        status: finalStatus,
        termination: input.termination,
        detail: input.terminationDetail,
        ...(input.analyzerReason === undefined ? {} : { analyzerReason: input.analyzerReason }),
      },
      ...(this.#findings.length === 0 ? {} : { findings: this.#findings }),
      claimed: [...new Set(input.hypotheses.flatMap((hypothesis) => hypothesis.behavior.claimedDimensions ?? []))],
      plannerTurns: this.#budget.turnsUsed,
      refusedActions: plannerRecords.filter((record) => record.chosenAction !== undefined && !record.validation.accepted).length,
      plannerFailures: plannerRecords.filter((record) => record.chosenAction === undefined).length,
      records: this.queryLedger.all(),
      surfaced: this.surfaced,
      observations: this.#observations,
      evidence: this.evidenceLedger.all(),
      peaks: this.#activityLeads().map((lead) => ({
        source: lead.concept,
        start: lead.start,
        count: lead.count,
        ratioToMedian: lead.ratioToMedian,
        covered: lead.covered,
      })),
      questions: this.#planQuestions(),
      profiles: this.#profiles,
      routine: [...this.#routine.values()],
      recalled: this.#recalledLabels(),
      ...(this.#lessons.length === 0 ? {} : { lessons: this.#lessons }),
      open: [...this.#openQuestions, ...this.#labelNotes()],
      ...(this.#seeds.length === 0 ? {} : { seeds: { origin: SEED_FIELD, values: this.#seeds.map((seed) => seed.value) } }),
    })
    return {
      huntId: input.huntId,
      objective: `${input.input.kind}: ${input.input.title}`,
      termination: input.termination,
      terminationDetail: input.terminationDetail,
      hypotheses: [...input.hypotheses],
      transitions: [...(input.transitions ?? [])],
      finalStatus,
      plannerTurns: this.#budget.turnsUsed,
      allowedActionsByTurn: plannerRecords.map((record) => record.allowedActions),
      plannerRecordIds: plannerRecords.map((record) => record.id),
      rejectedConclusions: [...(input.rejectedConclusions ?? [])],
      knowledgeAvailability: input.knowledgeAvailability,
      evidenceAvailability: input.evidenceAvailability,
      snapshotId: input.snapshotId,
      reconciliationRecordIds: snapshotIds,
      ...(input.detection !== undefined ? { detection: input.detection } : {}),
      maxPlannerStateBytes: input.maxPlannerStateBytes ?? 0,
      ledger: buildHuntLedger({
        records: this.queryLedger.all(),
        surfaced: this.surfaced,
        observations: this.#observations,
        labels: new Map([...this.#routine.values()].filter((check) => check.verdict === "known-benign").map((check) => [check.entityId, check.reason])),
        holdsAddresses: (field) => this.#holdsAddresses(field),
        unlabelled: [...this.#isolation.values()].flatMap((result) =>
          result.status === "broken" ? result.broken.map((member) => ({ value: member.value, reason: `whitelist rule "${result.ruleName}" does not hold for it: ${member.events} event(s) in ${result.source} with an address outside the rule` })) : [],
        ),
      }),
      summary,
      trace: [
        { from: "Hypothesis", to: "PlannerAction", ids: plannerRecords.map((record) => record.id) },
        {
          from: "PlannerAction",
          to: "QueryRecord",
          ids: plannerRecords.flatMap((record) => record.execution.causedQueryRecordIds),
        },
        {
          from: "QueryRecord",
          to: "Evidence",
          ids: plannerRecords.flatMap((record) => record.execution.causedEvidenceEntryIds),
        },
        { from: "Evidence", to: "Reconciliation", ids: snapshotIds },
        { from: "Reconciliation", to: "EnvironmentSnapshot", ids: [input.snapshotId] },
      ],
    }
  }

  // ── the per-action delegation (§16–§21) ───────────────────────────────────

  /**
   * One `switch` over the closed union, which is the whole security argument.
   *
   * There is no `default:` branch, so adding an eighth action type is a compile
   * error here — the inferred return type stops being assignable. That is what
   * makes "the model cannot make the controller do something not on this list"
   * a property the compiler enforces rather than a claim a reviewer re-verifies.
   */
  async #apply(context: ApplyContext): Promise<AppliedAction> {
    switch (context.action.type) {
      case "FORM_HYPOTHESIS":
        return this.#formHypothesis(context.action, context)
      case "REFINE_HYPOTHESIS":
        return this.#refineHypothesis(context.action, context)
      case "LOOKUP_KNOWLEDGE":
        return this.#lookupKnowledge(context.action, context)
      case "VERIFY_TELEMETRY":
        return this.#verifyTelemetry(context.action, context)
      case "RUN_AGGREGATE_SEARCH":
        return this.#runSearch(context.action, "AGGREGATION", context)
      case "RUN_EVIDENCE_SEARCH":
        return this.#runSearch(context.action, "EVIDENCE", context)
      case "CONCLUDE_HUNT":
        return this.#conclude(context.action, context)
    }
  }

  /**
   * §4/§23: the planner's opening act — stating the claim it will test.
   *
   * `FORM_HYPOTHESIS` carries no `hypothesisId`, and that is deliberate: an
   * action that names an id would let the planner address a hypothesis that does
   * not exist yet. So "adopt the seeded hypothesis" is decided by IDENTITY of
   * the claim rather than by an id the planner supplies — if the planner states
   * the same behaviour goal the interpreter already derived, that is the same
   * hypothesis and it is revised, not duplicated. A genuinely different claim
   * becomes a new entry on the chain, which the hypothesis budget bounds.
   *
   * The comparison is on the behaviour, not the wording: a planner that phrases
   * the same claim differently still lands on the seeded hypothesis, because
   * comparing prose would make the outcome depend on the model's vocabulary.
   */
  #formHypothesis(
    action: Extract<HuntAction, { type: "FORM_HYPOTHESIS" }>,
    context: ApplyContext,
  ): AppliedAction {
    const fingerprint = actionFingerprint(action)
    if (!this.#budget.spendHypothesis()) {
      return refused(fingerprint, context.hypotheses[0]!.id, "maxHypotheses reached; no state changed")
    }

    const seeded = context.hypotheses[0]!
    if (action.statement === seeded.statement) {
      context.hypotheses[0] = {
        ...seeded,
        alternativeExplanations: action.alternativeExplanations,
      }
      return {
        summary: `form hypothesis ${seeded.id}`,
        outcomeLine: "the planner restated the seeded hypothesis; observables and alternatives adopted",
        execution: execution("ok", `adopted ${seeded.id}`),
        fingerprint,
        hypothesisId: seeded.id,
      }
    }

    const next: HuntingHypothesis = {
      ...seeded,
      id: `${seeded.id}-r${context.hypotheses.length + 1}`,
      statement: action.statement,
      expectedObservables: action.observables,
      alternativeExplanations: action.alternativeExplanations,
      status: "open",
    }
    context.hypotheses.push(next)
    context.priorStatements.set(next.id, [seeded.statement])
    return {
      summary: `form hypothesis ${next.id}`,
      outcomeLine: `hypothesis ${next.id} opened`,
      execution: execution("ok", `formed ${next.id}`),
      fingerprint,
      hypothesisId: next.id,
    }
  }

  /**
   * §20: refinement produces a NEW revision.
   *
   * The prior statement is pushed onto a chain the planner state carries, so the
   * edit is VISIBLE. The hypothesis object is replaced wholesale rather than
   * mutated in place, and the historical ledgers are untouched — a hunt that
   * narrowed its claim still shows what it originally claimed.
   */
  #refineHypothesis(
    action: Extract<HuntAction, { type: "REFINE_HYPOTHESIS" }>,
    context: ApplyContext,
  ): AppliedAction {
    const fingerprint = actionFingerprint(action)
    const index = context.hypotheses.findIndex((hypothesis) => hypothesis.id === action.hypothesisId)
    const target = context.hypotheses[index]
    if (target === undefined) return refused(fingerprint, action.hypothesisId, "unknown hypothesis")
    if (!this.#budget.spendRefinement()) {
      return refused(fingerprint, target.id, "maxRefinements reached")
    }
    const chain = [...(context.priorStatements.get(target.id) ?? []), target.statement]
    context.priorStatements.set(target.id, chain)
    context.hypotheses[index] = {
      ...target,
      statement: action.revisedStatement,
      ...(action.revisedObservables !== undefined
        ? { expectedObservables: action.revisedObservables }
        : {}),
    }
    // The observables the planner states are the hunt plan's questions.
    if (this.#questionPlan && (action.revisedObservables ?? []).length > 0) {
      this.#questions = action.revisedObservables!.slice(0, MAX_PLAN_QUESTIONS)
    }
    return {
      summary: `refine ${target.id}`,
      outcomeLine: `statement revised (revision ${chain.length + 1})`,
      execution: execution("ok", `revised ${target.id}`),
      fingerprint,
      hypothesisId: target.id,
    }
  }

  /** §16: knowledge retrieval, through the bounded provider contract only. */
  async #lookupKnowledge(
    action: Extract<HuntAction, { type: "LOOKUP_KNOWLEDGE" }>,
    context: ApplyContext,
  ): Promise<AppliedAction> {
    const fingerprint = actionFingerprint(action)
    const target = context.hypotheses.find((hypothesis) => hypothesis.id === action.hypothesisId)
    if (target === undefined) return refused(fingerprint, action.hypothesisId, "unknown hypothesis")
    if (!this.#budget.spendKnowledgeLookup()) {
      return refused(fingerprint, target.id, "maxKnowledgeLookups reached")
    }

    const recordIds: string[] = []
    const fields: FieldKnowledge[] = []
    const dataModels: DataModelKnowledge[] = []
    let factCount = 0

    if (action.knowledgeKinds.includes("fields")) {
      for (const subject of action.subjects) {
        const retrieval = await this.#retrieveFields(target.id, subject)
        fields.push(...retrieval.value)
        factCount += retrieval.value.length
        recordIds.push(retrieval.recordId)
      }
    }
    if (action.knowledgeKinds.includes("data-models")) {
      for (const subject of action.subjects) {
        const retrieval = await this.#retrieveDataModels(target.id, subject)
        dataModels.push(...retrieval.value)
        factCount += retrieval.value.length
        recordIds.push(retrieval.recordId)
      }
    }
    if (fields.length > 0 || dataModels.length > 0) {
      context.resolve({
        ...context,
        knowledge: mergeKnowledge(context.knowledge, fields, dataModels),
      })
    }

    return {
      summary: `lookup ${action.subjects.join(", ")}`,
      outcomeLine:
        factCount > 0
          ? `${factCount} knowledge fact(s) retrieved`
          : "no new knowledge facts — the lookup answered nothing, which is an answer, not a failure (§1)",
      execution: execution("ok", `${recordIds.length} retrieval record(s)`, [], recordIds),
      fingerprint,
      hypothesisId: target.id,
    }
  }

  /**
   * §17: telemetry verification.
   *
   * "Verified" means the LIVE environment was asked, not that a document was
   * read. Step 2 answered the documentation question; this reaches
   * `SplunkProvider` discovery and re-reconciles against what the running system
   * actually reports.
   */
  async #verifyTelemetry(
    action: Extract<HuntAction, { type: "VERIFY_TELEMETRY" }>,
    context: ApplyContext,
  ): Promise<AppliedAction> {
    const fingerprint = actionFingerprint(action)
    const target = context.hypotheses.find((hypothesis) => hypothesis.id === action.hypothesisId)
    if (target === undefined) return refused(fingerprint, action.hypothesisId, "unknown hypothesis")
    if (!this.#budget.spendTelemetryVerification()) {
      return refused(fingerprint, target.id, "maxTelemetryVerifications reached")
    }
    const reprofiled = await this.#profileEnvironment(context.knowledge)
    const reconciled = this.#reconcile(
      context.knowledge,
      reprofiled.profile,
      context.knowledge.availability ?? "available",
      reprofiled.availability,
    )
    context.resolve({ ...context, profile: reprofiled.profile, reconciled })
    for (const concept of action.concepts) this.#openedSources.add(concept)
    await this.#profileActivity(target, action.concepts, { ...context, profile: reprofiled.profile, reconciled })
    const populated = reprofiled.profile.fields.filter((field) => field.coverage > 0).length
    const peaks = this.#activityLeads()
    return {
      summary: `verify ${action.concepts.join(", ")}`,
      outcomeLine: `${populated} populated field(s) across ${reprofiled.profile.indexes.length} index(es), re-reconciled against live observation`,
      execution: execution(
        "ok",
        `profiled ${reprofiled.profile.sourcetypes.length} sourcetype(s)` +
          (peaks.length === 0 ? "" : `; activity peaks: ${peaks.map((peak) => `${peak.concept} on ${peak.start.slice(0, 10)} (${peak.ratioToMedian} times the median)`).join(", ")}`),
      ),
      fingerprint,
      hypothesisId: target.id,
    }
  }

  /**
   * §18/§19: the guarded search path — the ONLY place the controller reaches
   * Splunk, and it reaches it exactly as `HuntOrchestrator` does.
   *
   * intent → planner → optimizer → guard → provider. No stage is skippable: the
   * guard call is not conditional, and the provider's argument is derived from
   * the guard's decision.
   */
  async #runSearch(
    action: Extract<HuntAction, { type: "RUN_AGGREGATE_SEARCH" | "RUN_EVIDENCE_SEARCH" }>,
    stage: Extract<SearchStage, "AGGREGATION" | "EVIDENCE">,
    context: ApplyContext,
    /** Set by `#profileActivity`: the search is the system's own time profile, not a planner action. */
    timeline?: { readonly spanSeconds: number; readonly offsetSeconds: number; readonly into: ActivityBucket[] },
    /**
     * Set by the preflight and the time profile: a sample of the action's events, read into `into`.
     * With `present`, one event that carries those fields, anywhere in the window.
     */
    sample?: { readonly into: DescribedField[]; readonly present?: readonly string[] },
    /** Set by a rare aggregate: the values of its group-by field seen in the window before, read into `into`. */
    baseline?: { readonly into: Set<string> },
  ): Promise<AppliedAction> {
    // The system's own searches: they spend none of the planner's budget and are recorded as discovery.
    const system = timeline !== undefined || sample !== undefined || baseline !== undefined
    const fingerprint = actionFingerprint(action)
    const target = context.hypotheses.find((hypothesis) => hypothesis.id === action.hypothesisId)
    if (target === undefined) return refused(fingerprint, action.hypothesisId, "unknown hypothesis")

    // A WHITELISTED ENTITY IS LISTED, NOT INVESTIGATED. Narrowing a search to it,
    // or reading its raw events, is the hunt investigating it by itself; an
    // analyst orders that from the console. Leaving it out of a ranking is fine.
    // A seed is a value a person told the hunt to follow, so it is followed.
    if (!system) {
      const named = (action.candidateEntityIds ?? [])
        .map((id) => context.candidateEntities.get(id))
        .filter((entity): entity is CandidateEntity => entity !== undefined)
      // A routine was approved in one source: its label stops a search of that source, and no other.
      let source: string | undefined | null = null
      const searched = (): string | undefined => {
        if (source === null) {
          const requested = action.concepts ?? [this.#surfacingConcept(named)].filter((concept) => concept !== undefined)
          const mapping = selectConcept(target.behavior, this.#mappingResult(target, context.knowledge, context.profile, context.reconciled).mappings, requested)?.selected
          source = mapping === undefined ? undefined : `${mapping.index}/${mapping.sourcetype ?? ""}`
        }
        return source
      }
      const labelled = named
        .filter((entity) => entity.seed === undefined)
        .map((entity) => ({ entity, label: this.#labelOf(entity, searched) }))
        .find((entry) => entry.label !== undefined)
      if (labelled !== undefined) {
        const detail =
          `${labelled.label}. A whitelisted entity stays listed and ranked, and the hunt does not investigate it by itself. ` +
          `Leave it out with "excludeEntityIds" to see who stands out behind it, or investigate the next entity that stands out.`
        return { summary: action.objective, outcomeLine: detail, execution: execution("refused", detail, []), fingerprint, hypothesisId: target.id }
      }
    }

    // The planner's first look at a sourcetype is preceded by the system's own
    // look at WHEN that sourcetype was active, when verification did not run.
    if (!system && action.type === "RUN_AGGREGATE_SEARCH") {
      await this.#profileActivity(target, action.concepts, context)
    }

    const spent =
      system ||
      (stage === "AGGREGATION" ? this.#budget.spendAggregateSearch() : this.#budget.spendEvidenceSearch())
    if (!spent) {
      return refused(
        fingerprint,
        target.id,
        `no ${stage === "AGGREGATION" ? "aggregate" : "evidence"} search budget remains`,
      )
    }

    const mappingResult = this.#mappingResult(
      target,
      context.knowledge,
      context.profile,
      context.reconciled,
    )
    // Both search kinds may narrow to surfaced entities: evidence always, an
    // aggregate when the planner is drilling into one outlier.
    const entities = (action.candidateEntityIds ?? [])
      .map((id) => context.candidateEntities.get(id))
      .filter((entity): entity is CandidateEntity => entity !== undefined)
      .map((entity) => ({ field: entity.field, value: entity.value }))

    // §1/§19 (TH7C): the concept is chosen by the named policy, never inline.
    //
    // The planner NAMES the concepts it wants observed on an aggregate, so the
    // mapping is selected by that name rather than by position. An EVIDENCE
    // search carries no concepts of its own — it narrows from a candidate an
    // aggregate already surfaced — so its concept is resolved by what the
    // BEHAVIOUR says the indicator needs.
    //
    // Both wrong rules this replaced (entity-field membership, then
    // `requiredTelemetry` order) are documented in `concept-selection.ts`, along
    // with the passing-but-wrong hunt each produced. The policy is where that
    // reasoning now lives, and it is tested there in isolation.
    // Raw events are read from the telemetry that surfaced the entity, unless
    // the planner names another to follow the entity's value into.
    const requestedConcepts =
      action.concepts ?? [this.#surfacingConcept(entities)].filter((concept) => concept !== undefined)
    const selection = selectConcept(target.behavior, mappingResult.mappings, requestedConcepts)
    const mapping = selection?.selected
    if (mapping === undefined) {
      return {
        summary: action.objective,
        outcomeLine: "no executable telemetry mapping exists for this hypothesis",
        execution: execution("refused", "telemetry mapping is not executable (TH6C §11)"),
        fingerprint,
        hypothesisId: target.id,
      }
    }

    if (action.type === "RUN_AGGREGATE_SEARCH") {
      const roles = new Set(Object.keys(mapping.fieldMapping))
      const fields = new Set(Object.values(mapping.fieldMapping))
      const unknown = action.groupBy.filter(
        (group) => !roles.has(group) && !fields.has(group),
      )
      if (unknown.length > 0) {
        return refused(
          fingerprint,
          target.id,
          `groupBy field(s) are not exposed by the ${mapping.concept} mapping: ${unknown.join(", ")}`,
        )
      }
    }

    // The measure of an aggregate: a count of events, or the number of
    // different values of one field. The field is named in the concept's
    // language and translated exactly as a group-by entry is.
    let aggregate: AggregateShape | undefined =
      timeline !== undefined
        ? { kind: "timeline", spanSeconds: timeline.spanSeconds }
        : sample !== undefined
          ? { kind: "describe", sample: sample.present === undefined ? PREFLIGHT_SAMPLE : 1 }
          : undefined
    if (!system && action.type === "RUN_AGGREGATE_SEARCH" && action.measure !== undefined && action.measure !== "count") {
      // A measured field is named in the concept's language and translated
      // exactly as a group-by entry is.
      const physical = (named: string): string | undefined =>
        mapping.fieldMapping[named] ?? (Object.values(mapping.fieldMapping).includes(named) ? named : undefined)
      const named = action.measure === "profile" ? (action.measureFields ?? []) : action.measure === "describe" || action.measure === "rare" ? [] : [action.measureField ?? ""]
      const fields = named.map(physical)
      const unknown = named.filter((_, index) => fields[index] === undefined)
      if (unknown.length > 0) {
        return refused(fingerprint, target.id, `measured field(s) are not exposed by the ${mapping.concept} mapping: ${unknown.join(", ")}`)
      }
      const resolved = fields as string[]
      aggregate =
        action.measure === "profile"
          ? { kind: "profile", fields: resolved }
          : action.measure === "describe"
            ? { kind: "describe" }
            : action.measure === "rare"
              ? { kind: "rare" }
              : { kind: action.measure, field: resolved[0]! }
    }

    // §11/§18 (TH6C): the REQUEST is clamped, never trusted. What the planner
    // asked for and what it gets are different numbers, and the clamping lives
    // here rather than in the planner's arithmetic.
    const requested =
      action.type === "RUN_AGGREGATE_SEARCH" && action.desiredTimeRangeSeconds !== undefined
        ? action.desiredTimeRangeSeconds
        : this.#defaultLookbackSeconds
    const timeRangeSeconds = this.#clampTimeRange(requested, context.reconciled)

    // ANCHOR AT THE SOURCETYPE'S LAST EVENT WHEN THE ESTATE'S END MISSES IT.
    // BOTSv1's WinEventLog ends hours before the index's newest event (which is
    // another sourcetype); a window ending at the estate's end contains no
    // WinEventLog rows, so the aggregate returns 0 and the hunt is called
    // inconclusive about data that is sitting there. When the last-seen instant
    // is OLDER than the requested reach, the estate-anchored window cannot
    // include this sourcetype, so the window ends at its last event instead.
    // RAW EVENTS ARE READ WHERE THE ENTITY WAS SEEN. An evidence search that
    // names no window of its own takes the window of the aggregate that
    // surfaced its entity; any other default can return nothing for an entity
    // the hunt has already counted, and that empty answer says nothing.
    // A time profile reads index summaries, no events: it is discovery, and it
    // is recorded as that so it is never mistaken for one of the hunt's aggregates.
    const recordedStage: SearchStage = system ? "DISCOVERY" : stage
    const mappingWindow =
      (action.type === "RUN_EVIDENCE_SEARCH" && action.windowEndOffsetSeconds === undefined
        ? this.#surfacingWindow(entities)
        : undefined) ??
      this.#offsetWindow(context.profile, timeRangeSeconds, action.windowEndOffsetSeconds ?? 0) ??
      // The time profile tiles the estate from its end; a window re-anchored at
      // the sourcetype's last event would overlap the next slice.
      (timeline === undefined ? this.#mappingWindow(mapping, context.profile, timeRangeSeconds) : undefined)

    this.#openedSources.add(mapping.concept)
    // An entity narrows by its own field where this telemetry carries that
    // field. Elsewhere its VALUE is followed as a literal the events must
    // contain: the same address, name or file is spelled the same in every
    // source, whatever the field around it is called.
    const ownFields = new Set(Object.values(mapping.fieldMapping))
    const ownEntities = entities.filter((entity) => ownFields.has(entity.field))
    const followed = entities
      .filter((entity) => !ownFields.has(entity.field))
      .map((entity) => ({ origin: entity.field, value: entity.value }))
    // Left out: only where this telemetry carries the entity's field.
    const excluded =
      action.type === "RUN_AGGREGATE_SEARCH"
        ? (action.excludeEntityIds ?? [])
            .map((id) => context.candidateEntities.get(id))
            .filter((entity): entity is CandidateEntity => entity !== undefined && ownFields.has(entity.field))
        : []
    for (const entity of excluded) this.#excluded.add(entity.id)

    const intent: QueryIntent = {
      id: `intent-${timeline !== undefined ? "time" : sample !== undefined ? "sample" : baseline !== undefined ? "baseline" : stage === "AGGREGATION" ? "agg" : "ev"}-${this.queryLedger.all().length}`,
      hypothesisId: target.id,
      purpose: action.objective,
      concept: mapping.concept,
      stage: recordedStage,
      indexes: [mapping.index],
      ...(mapping.sourcetype !== undefined ? { sourcetypes: [mapping.sourcetype] } : {}),
      timeRangeSeconds,
      ...(mappingWindow === undefined ? {} : { window: mappingWindow }),
      // §4/§18 (TH6C): the planner names group-by fields in the language the
      // CONCEPT uses (`host`, `user`), and the mapping translates those into the
      // environment's actual field names. Both `groupBy` and `requiredFields`
      // carry the TRANSLATED names, because those are what the optimizer renders
      // into `stats count by ...` and therefore what the result rows are keyed
      // by. Emitting the raw name produced `stats count by host`, which the
      // environment answers with a `host`-less projection — the aggregate came
      // back full of counts and empty of entities, so no candidate was ever
      // surfaced and `RUN_EVIDENCE_SEARCH` (§19) could never become legal.
      groupBy:
        action.type === "RUN_AGGREGATE_SEARCH" && sample === undefined
          ? action.groupBy.map((group) => mapping.fieldMapping[group] ?? group)
          : [],
      ...(aggregate === undefined ? {} : { aggregate }),
      requiredFields:
        sample !== undefined
          ? []
          : action.type === "RUN_AGGREGATE_SEARCH"
          ? [
              ...action.groupBy.map((group) => mapping.fieldMapping[group] ?? group),
              ...(aggregate?.kind === "distinct" || aggregate?.kind === "max-length" ? [aggregate.field] : []),
              ...(aggregate?.kind === "profile" ? aggregate.fields : []),
            ]
          : [...new Set(Object.values(mapping.fieldMapping))].slice(0, MAX_EVIDENCE_FIELDS),
      ...(ownEntities.length > 0 ? { entities: ownEntities } : {}),
      ...(followed.length > 0 ? { terms: followed } : {}),
      ...(excluded.length > 0 ? { exclude: excluded.map((entity) => ({ field: entity.field, value: entity.value })) } : {}),
      ...(sample?.present === undefined ? {} : { present: sample.present }),
      ...(timeline !== undefined && (this.#indexedNames.get(`${mapping.index}/${mapping.sourcetype ?? ""}`) ?? []).length > 0
        ? { indexedSourcetypes: this.#indexedNames.get(`${mapping.index}/${mapping.sourcetype ?? ""}`)! }
        : {}),
      provenance: derived(`planner:${target.id}`, mapping.confidence),
    }

    // ONE READ PER ENTITY. Raw events of an entity already read are not read
    // again in another window: the budget goes to the next entity. A read that
    // came back empty may be tried elsewhere.
    if (!system && action.type === "RUN_EVIDENCE_SEARCH") {
      const key = (list: readonly { field: string; value: string }[]): string => list.map((entry) => `${entry.field}=${entry.value}`).sort().join("&")
      const wanted = key([...(intent.entities ?? []), ...(intent.terms ?? []).map((term) => ({ field: term.origin, value: term.value }))])
      // The same entity in another source is another reading: following a value is how stages are linked.
      const sourceOf = (own: QueryIntent): string => `${own.indexes.join(",")}/${(own.sourcetypes ?? []).join(",")}`
      const already = this.queryLedger.all().find(
        (record) =>
          record.stage === "EVIDENCE" &&
          (record.executionStatus === "ok" || record.executionStatus === "rewritten") &&
          (record.resultSummary?.returnedRows ?? 0) > 0 &&
          sourceOf(record.intent) === sourceOf(intent) &&
          key([...(record.intent.entities ?? []), ...(record.intent.terms ?? []).map((term) => ({ field: term.origin, value: term.value }))]) === wanted,
      )
      if (wanted !== "" && already !== undefined) {
        this.#budget.refundSearch("evidence")
        const detail =
          `the raw events of ${wanted.replaceAll("&", " and ")} were already read in ${already.id} (${already.resultSummary?.returnedRows ?? 0} event(s)). ` +
          `Read another entity that stands out, or measure this one with an aggregate.`
        return { summary: action.objective, outcomeLine: detail, execution: execution("refused", detail, [already.id]), fingerprint, hypothesisId: target.id }
      }
    }

    // The builder refuses a shape it cannot render (a field both grouped by
    // and measured, a describe with a group-by). That is a planner action that
    // cannot be asked, so it is refused like one, and the search is given back.
    let candidate: SPLCandidate
    try {
      candidate = this.optimizer.optimize(intent, mapping, context.profile, context.reconciled)
    } catch (error) {
      if (!system) this.#budget.refundSearch(stage === "AGGREGATION" ? "aggregate" : "evidence")
      const detail = `this search cannot be built: ${error instanceof Error ? error.message : String(error)}`
      return {
        summary: action.objective,
        outcomeLine: detail,
        execution: execution("refused", detail),
        fingerprint,
        hypothesisId: target.id,
      }
    }
    const decision: GuardDecision = this.guard.evaluate(
      candidate,
      intent,
      this.#queryBudget,
      context.profile,
    )
    // THE SAME SEARCH TWICE IS NOT A SECOND LOOK. A live run re-issued an
    // aggregate it had already run, character for character, and paid a query
    // of its budget for rows it already had. Same SPL over the same window is
    // the same answer, so the planner is told where that answer is and the
    // budget unit is returned.
    const plannedSpl = decision.rewrittenSpl ?? candidate.spl
    const earlier = this.queryLedger
      .all()
      .find(
        (record) =>
          (record.executionStatus === "ok" || record.executionStatus === "rewritten") &&
          (record.executedSPL ?? record.guardDecision.rewrittenSpl ?? record.generatedSPL) === plannedSpl &&
          JSON.stringify(record.window) === JSON.stringify(candidate.window),
      )
    if (earlier !== undefined) {
      if (!system) this.#budget.refundSearch(stage === "AGGREGATION" ? "aggregate" : "evidence")
      const found =
        earlier.resultSummary === undefined
          ? ""
          : ` (${earlier.resultSummary.totalEvents} event(s), ${earlier.resultSummary.returnedRows} row(s))`
      const detail = `this exact search already ran in this hunt as ${earlier.id}${found}; its answer has not changed. Ask something it did not answer: another field, another entity or another window.`
      return {
        summary: action.objective,
        outcomeLine: detail,
        execution: execution("refused", detail, [earlier.id]),
        fingerprint,
        hypothesisId: target.id,
      }
    }

    // A SEARCH KNOWN NOT TO FINISH IS NOT TRIED AGAIN. When an unnarrowed
    // search of this source ran out of time, the time profile says how many
    // events its window held; a window holding about as many or more is
    // refused at once, with the width that does fit, instead of waiting out
    // the same limit a second time.
    const unnarrowed = ownEntities.length === 0 && followed.length === 0
    const sourceKey = `${mapping.index}/${mapping.sourcetype ?? ""}`
    const tooMany = this.#tooLarge.get(sourceKey)
    const holds = this.#eventsIn(sourceKey, candidate.window)
    if (!system && unnarrowed && tooMany !== undefined && holds !== undefined && holds >= tooMany * TOO_LARGE_MARGIN) {
      this.#budget.refundSearch(stage === "AGGREGATION" ? "aggregate" : "evidence")
      const period = this.#activity.get(sourceKey)?.spanSeconds ?? 86_400
      const detail =
        `this window holds about ${holds} event(s) of ${mapping.concept}, and a search over ${tooMany} did not finish in time. ` +
        `Search one period at a time ("desiredTimeRangeSeconds": ${period}, with the "windowEndOffsetSeconds" of the period you want), or narrow to an entity.`
      return {
        summary: action.objective,
        outcomeLine: detail,
        execution: execution("refused", detail),
        fingerprint,
        hypothesisId: target.id,
      }
    }

    // LOOK BEFORE A LONG SEARCH. The 100 latest events the filters match say
    // whether there is anything to measure and whether the fields it groups by
    // or measures are there at all, for the price of a short read.
    if (!system && this.#fieldPreflight && stage === "AGGREGATION" && intent.aggregate?.kind !== "describe") {
      const sampleKey = JSON.stringify([sourceKey, candidate.window, intent.entities ?? [], intent.terms ?? [], intent.exclude ?? []])
      let sampled = this.#samples.get(sampleKey)
      if (sampled === undefined) {
        const into: DescribedField[] = []
        const read = await this.#runSearch(action, stage, context, undefined, { into })
        // A sample that did not complete says nothing: the search runs as it would have.
        sampled = read.execution.status === "ok" ? into : null
        this.#samples.set(sampleKey, sampled)
        // What the latest events carry can be narrowed to next, without a group-by first:
        // a method, a path, an event code the planner has not ranked yet.
        if (sampled !== null) offerLeadingValues(sampled, new Set(Object.values(mapping.fieldMapping)), context.candidateEntities)
      }
      let problem = sampled === null ? undefined : noEventProblem(sampled, mapping.concept, candidate.window)
      // A field none of the newest events carries may still sit in older ones: one event that
      // carries it, anywhere in the window, settles it before the aggregate is refused.
      const missing = sampled === null || problem !== undefined ? [] : missingFields(sampled, intent.requiredFields)
      if (missing.length > 0) {
        const confirmKey = JSON.stringify([sampleKey, missing])
        let confirmed = this.#confirmations.get(confirmKey)
        if (confirmed === undefined) {
          const into: DescribedField[] = []
          const read = await this.#runSearch(action, stage, context, undefined, { into, present: missing })
          // A check that did not complete says nothing: the aggregate runs as it would have.
          confirmed = read.execution.status !== "ok" || sampleSize(into) > 0
          this.#confirmations.set(confirmKey, confirmed)
        }
        problem = confirmed ? undefined : absentProblem(sampled ?? [], missing, mapping.concept, candidate.window)
      }
      if (problem !== undefined) {
        this.#budget.refundSearch("aggregate")
        return {
          summary: action.objective,
          outcomeLine: problem,
          execution: execution("refused", problem),
          fingerprint,
          hypothesisId: target.id,
        }
      }
    }

    const recordId = `query-${candidate.id}-${this.queryLedger.all().length}`

    if (decision.status === "DENY") {
      // §16: the guard is authoritative and is NOT re-implemented here. A DENY
      // ends the action; it never falls through to an execution.
      this.queryLedger.append({
        id: recordId,
        hypothesisId: target.id,
        intentId: intent.id,
        stage: recordedStage,
        intent,
        generatedSPL: candidate.spl,
        window: candidate.window,
        guardDecision: decision,
        executionStatus: "not-run",
        timestamp: this.#timestamp(),
      })
      return {
        summary: action.objective,
        outcomeLine: `query denied by the guard: ${decision.reasons.map((reason) => reason.code).join(", ")}`,
        execution: execution(
          "refused",
          `guard DENY: ${decision.reasons.map((reason) => reason.message).join("; ")}`,
          [recordId],
        ),
        fingerprint,
        hypothesisId: target.id,
      }
    }

    // §16 (TH6C): this site takes its DECISION from the `QueryGuard.evaluate`
    // call above, so a `DENY` never reaches `guardedSearch`. It is NOT the only
    // call site — there are five, and the model-facing tool module was the one
    // that asserted `"ALLOW"` until GUARD-01 fixed it (see docs/BACKLOG.md).
    //
    // TW-01 turned that per-site discipline into a type: `guardedSearch` now
    // takes the decision rather than a status string, so "this status came from
    // a real evaluation" is no longer a property each caller must remember.
    // TW-01: the window comes from the CANDIDATE, which is the object the
    // optimizer resolved the interval on before it wrote the SPL. Reading it
    // from anywhere else — re-resolving the intent here, say — would be a second
    // resolution, and a second resolution is a second chance to disagree with
    // the interval the guard just checked containment for.
    const search: GuardedSearch = guardedSearch(
      decision.rewrittenSpl ?? candidate.spl,
      this.#queryBudget,
      decision,
      candidate.window,
    )

    const executableSpl = decision.rewrittenSpl ?? candidate.spl
    const authorization = await this.#authorizeSearch({
      runId: this.#currentHuntId,
      stepId: recordId,
      operation: stage === "AGGREGATION" ? "aggregate" : "evidence",
      indexes: intent.indexes,
      ...(intent.sourcetypes === undefined ? {} : { sourcetypes: intent.sourcetypes }),
      lookbackSeconds: timeRangeSeconds,
      guardedSpl: executableSpl,
      ...(stage === "EVIDENCE" ? { maxRawEvents: this.#queryBudget.maxRawEvents } : {}),
      ...(stage === "AGGREGATION" ? { maxResultRows: this.#queryBudget.maxResultRows } : {}),
      remainingSearches: this.#budget.remaining().totalQueriesRemaining,
      reason: action.reason,
    })
    if (authorization.kind === "denied") {
      this.queryLedger.append({
        id: recordId,
        hypothesisId: target.id,
        intentId: intent.id,
        stage: recordedStage,
        intent,
        generatedSPL: candidate.spl,
        window: candidate.window,
        guardDecision: decision,
        executionStatus: "not-run",
        ...(decision.rewrittenSpl !== undefined ? { executedSPL: decision.rewrittenSpl } : {}),
        timestamp: this.#timestamp(),
      })
      return {
        summary: action.objective,
        outcomeLine: `query was not authorized: ${authorization.reason}`,
        execution: execution("refused", `permission denied: ${authorization.reason}`, [recordId]),
        fingerprint,
        hypothesisId: target.id,
      }
    }

    this.queryLedger.append({
      id: recordId,
      hypothesisId: target.id,
      intentId: intent.id,
      stage: recordedStage,
      intent,
      generatedSPL: candidate.spl,
      window: candidate.window,
      guardDecision: decision,
      executionStatus: "pending",
      ...(decision.rewrittenSpl !== undefined ? { executedSPL: decision.rewrittenSpl } : {}),
      timestamp: this.#timestamp(),
    })

    const started = Date.now()
    let transportSettled = false
    try {
      const result: AggregateSearchResult | EvidenceSearchResult =
        stage === "AGGREGATION"
          ? await this.#splunk.runAggregateSearch(search)
          : await this.#splunk.runEvidenceSearch(search)
      this.#completeSearch(authorization, "completed")
      transportSettled = true

      // §24: the abort may have landed while the provider was working. The
      // query DID reach Splunk — that part cannot be undone — but nothing may
      // be built on it, and no record may transition to successful completion
      // after cancellation. So this throws before reduction, which is what
      // closes the record and which is where evidence entries, assessments and
      // detection candidates are created.
      if (this.#signal.aborted) {
        throw new HuntCancelledError("the search was cancelled after the provider was called (§24)")
      }

      // A clipped or unknown result is no reading: not "nothing there", not "never seen".
      if ((baseline !== undefined || sample !== undefined) && "rows" in result && result.rows.length === 0 && !accountsForEmptyResult(result.meta.outcome, 0)) {
        this.queryLedger.complete?.(recordId, {
          executionStatus: "error",
          failure: { category: "provider-error", recoverable: true, message: `the search returned no rows with outcome ${result.meta.outcome}` },
        })
        return { summary: action.objective, outcomeLine: `no reading (${result.meta.outcome})`, execution: execution("error", `no reading (${result.meta.outcome})`, [recordId]), fingerprint, hypothesisId: target.id }
      }
      if ((baseline !== undefined || sample !== undefined) && "rows" in result && result.meta.outcome === "partial") {
        this.queryLedger.complete?.(recordId, {
          executionStatus: "error",
          failure: { category: "provider-error", recoverable: true, message: "the search returned a partial result" },
        })
        return { summary: action.objective, outcomeLine: "partial result: no reading", execution: execution("error", "partial result: no reading", [recordId]), fingerprint, hypothesisId: target.id }
      }

      if (baseline !== undefined && "rows" in result) {
        const field = intent.groupBy[0] ?? ""
        for (const row of result.rows) if ((Number(row["count"]) || 0) > 0) baseline.into.add(String(row[field] ?? ""))
        this.queryLedger.complete?.(recordId, {
          executionStatus: decision.status === "REWRITE_REQUIRED" ? "rewritten" : "ok",
          ...(decision.rewrittenSpl !== undefined ? { executedSPL: decision.rewrittenSpl } : {}),
          resultSummary: { totalEvents: result.rows.reduce((sum, row) => sum + (Number(row["count"]) || 0), 0), returnedRows: result.rows.length, elapsedMs: Date.now() - started },
        })
        return {
          summary: action.objective,
          outcomeLine: `${baseline.into.size} value(s) seen in the window before`,
          execution: execution("ok", `baseline read ${result.rows.length} row(s)`, [recordId]),
          fingerprint,
          hypothesisId: target.id,
        }
      }

      if (sample !== undefined && "rows" in result) {
        const fields = describedFields(result.rows)
        sample.into.push(...fields)
        this.queryLedger.complete?.(recordId, {
          executionStatus: decision.status === "REWRITE_REQUIRED" ? "rewritten" : "ok",
          ...(decision.rewrittenSpl !== undefined ? { executedSPL: decision.rewrittenSpl } : {}),
          resultSummary: { totalEvents: sampleSize(fields), returnedRows: result.rows.length, elapsedMs: Date.now() - started },
        })
        return {
          summary: action.objective,
          outcomeLine: `a sample of ${sampleSize(fields)} event(s) carrying ${fields.length} field(s)`,
          execution: execution("ok", `sampled ${sampleSize(fields)} event(s)`, [recordId]),
          fingerprint,
          hypothesisId: target.id,
        }
      }

      if (timeline !== undefined && "rows" in result) {
        for (const row of result.rows) {
          const at = row["_time"]
          const startMs = typeof at === "number" ? at * 1000 : Date.parse(String(at))
          const count = Number(row["count"])
          if (!Number.isFinite(startMs) || !Number.isFinite(count)) continue
          timeline.into.push({ startMs, count, offsetSeconds: timeline.offsetSeconds })
        }
        this.queryLedger.complete?.(recordId, {
          executionStatus: decision.status === "REWRITE_REQUIRED" ? "rewritten" : "ok",
          ...(decision.rewrittenSpl !== undefined ? { executedSPL: decision.rewrittenSpl } : {}),
          resultSummary: {
            totalEvents: result.rows.reduce((sum, row) => sum + (Number(row["count"]) || 0), 0),
            returnedRows: result.rows.length,
            elapsedMs: Date.now() - started,
          },
        })
        return {
          summary: action.objective,
          outcomeLine: `${result.rows.length} time bucket(s)`,
          execution: execution("ok", `time profile returned ${result.rows.length} bucket(s)`, [recordId]),
          fingerprint,
          hypothesisId: target.id,
        }
      }

      if (intent.aggregate?.kind === "describe" && "rows" in result) {
        const ownFieldNames = new Set(Object.values(mapping.fieldMapping))
        const fields = describedFields(result.rows)
          .filter((entry) => !PLATFORM_FIELDS.test(entry.field))
          .sort((left, right) => right.events - left.events || left.field.localeCompare(right.field))
          .slice(0, MAX_DESCRIBED_FIELDS)
        this.#profiles.push({
          of: populationFilter(intent),
          source: `${mapping.index}/${mapping.sourcetype ?? ""}`,
          fields: fields.map((entry) => ({
            field: entry.field,
            distinct: entry.distinct,
            top: entry.top.map((value) => `${value.value.slice(0, MAX_SHOWN_VALUE)} (${value.count})`),
          })),
        })
        // Each leading value can now be narrowed to or left out.
        const added = offerLeadingValues(fields, ownFieldNames, context.candidateEntities)
        const events = fields.reduce((most, entry) => Math.max(most, entry.events), 0)
        this.queryLedger.complete?.(recordId, {
          executionStatus: decision.status === "REWRITE_REQUIRED" ? "rewritten" : "ok",
          ...(decision.rewrittenSpl !== undefined ? { executedSPL: decision.rewrittenSpl } : {}),
          resultSummary: { totalEvents: events, returnedRows: result.rows.length, elapsedMs: Date.now() - started },
        })
        if (action.questionIds !== undefined) this.#answers.set(recordId, action.questionIds)
        return {
          summary: action.objective,
          outcomeLine: `${fields.length} field(s) described over ${events} event(s); ${added} leading value(s) became candidate entities`,
          execution: execution("ok", `described ${fields.length} field(s) of ${events} event(s)`, [recordId]),
          fingerprint,
          hypothesisId: target.id,
        }
      }

      const context_ = {
        queryId: candidate.id,
        hypothesisId: target.id,
        lookbackSeconds: timeRangeSeconds,
        // The intent's groupBy is already translated to the estate's physical
        // names; those are the identity dimensions the aggregate surfaced.
        entityFields: intent.groupBy,
      }
      const reduced: ReducedEvidence =
        "rows" in result
          ? this.reducer.reduceAggregate(result, this.#queryBudget, context_)
          : this.reducer.reduceEvidence(result, this.#queryBudget, context_)

      this.#lastReductionWarnings = reduced.warnings.map((warning) => warning.message)
      if (!system && action.questionIds !== undefined) this.#answers.set(recordId, action.questionIds)

      // A value followed into this telemetry and found there is a measured
      // link between the two sources; followed and not found, the link was
      // looked for and is not there. Values of one origin are alternatives in
      // the search: followed together, its events are those of any of them,
      // and which one is there is not known.
      if (followed.length > 0) {
        this.#measuredDimensions.add("linkage")
        const alone = followed.filter((term) => followed.every((other) => other.origin !== term.origin || other.value === term.value))
        for (const term of reduced.totalEvents > 0 ? alone : []) {
          const known = this.#observations.some(
            (observation) =>
              observation.dimension === "linkage" &&
              observation.field === term.origin &&
              observation.value === term.value &&
              observation.linkedTo === mapping.concept,
          )
          if (known) continue
          this.#observations.push({
            dimension: "linkage",
            field: term.origin,
            value: term.value,
            measure: reduced.totalEvents,
            ratioToMedian: 0,
            population: 0,
            queryId: reduced.queryId,
            linkedTo: mapping.concept,
          })
        }
      }
      this.queryLedger.complete?.(recordId, {
        executionStatus: decision.status === "REWRITE_REQUIRED" ? "rewritten" : "ok",
        ...(decision.rewrittenSpl !== undefined ? { executedSPL: decision.rewrittenSpl } : {}),
        resultSummary: {
          totalEvents: reduced.totalEvents,
          returnedRows: reduced.returnedRows,
          elapsedMs: Date.now() - started,
        },
      })

      if (stage === "AGGREGATION") {
        // §19/§34.C: the aggregate's job is to surface CANDIDATES. It records no
        // evidence entry — an aggregate is prevalence, not a finding.
        this.surfaced.push({ queryId: recordId, entities: reduced.entities, ...(reduced.ranked === undefined ? {} : { ranked: reduced.ranked }) })
        // The same shape `observationsFrom` reads: one field, ranked among its peers.
        if (intent.groupBy.length === 1 && !(intent.entities ?? []).some((entity) => entity.field === intent.groupBy[0])) {
          const kind = intent.aggregate?.kind
          // A rare aggregate ranks from the bottom: it shows no volume outlier, and `#rarity` records what it did measure.
          if (kind !== "rare") this.#measuredDimensions.add(kind === "distinct" ? "breadth" : kind === "max-length" ? "length" : "volume")
          if (kind === "profile") this.#measuredDimensions.add("breadth")
        }
        const rows = "rows" in result ? result.rows : []
        for (const observation of [...observationsFrom(reduced, intent), ...profileObservations(rows, intent, reduced.queryId)]) {
          // One observation per entity, dimension and population: the strongest
          // reading. The same entity ranked inside another filter, or on the
          // variety of another field, is another fact.
          const index = this.#observations.findIndex(
            (known) =>
              known.dimension === observation.dimension &&
              known.field === observation.field &&
              known.value === observation.value &&
              known.within === observation.within &&
              known.measuredField === observation.measuredField,
          )
          if (index < 0) this.#observations.push(observation)
          else if (observation.ratioToMedian > (this.#observations[index]?.ratioToMedian ?? 0)) {
            this.#observations[index] = observation
          }
        }
        // Ranked inside a filter, or with a second field splitting its count, the numbers
        // describe that population and not the entity among all its peers: they are kept
        // with the filter they came from, and give way to a ranking over everything.
        const filter = populationFilter(intent)
        const scope = filter !== "" ? filter : intent.groupBy.length > 1 ? `a ranking by ${intent.groupBy.join(", ")}` : undefined
        for (const entity of reduced.entities) {
          const id = `${entity.field}:${entity.value}`
          const known = context.candidateEntities.get(id)
          // A leading value of a 100-event sample carries that sample's count and no
          // standing. The ranking that measures the entity among its peers replaces
          // it, and a stronger whole-population ranking replaces a weaker one.
          const measured = entity.standing !== undefined
          const stronger =
            known !== undefined &&
            measured &&
            (known.standing === undefined ||
              (scope === undefined && (known.within !== undefined || (entity.standing?.ratioToMedian ?? 0) > (known.standing.ratioToMedian ?? 0))))
          if (known === undefined || stronger) {
            const { within: _within, ...kept } = known ?? {}
            context.candidateEntities.set(id, {
              ...kept,
              ...(scope === undefined || !measured ? {} : { within: scope }),
              id,
              field: entity.field,
              value: entity.value,
              count: entity.count,
              // The standings travel WITH the entity so the planner receives
              // them on the same object it names in `candidateEntityIds`. Any
              // other arrangement — a parallel ranking list, a summary line —
              // is one more thing a caller can forget to populate, and the
              // planner would then rank by position in an array.
              ...(entity.standing !== undefined ? { standing: entity.standing } : {}),
            })
          }
        }
        await this.#recallEntities(reduced.entities)
        if (intent.aggregate?.kind === "rare" && action.type === "RUN_AGGREGATE_SEARCH" && "rows" in result) {
          await this.#rarity(action, context, intent, reduced.queryId, result.rows, result.meta.outcome, candidate.window)
        }

        // A profile's other columns travel with the entity they belong to.
        if (intent.aggregate?.kind === "profile") {
          for (const row of rows.slice(0, MAX_PROFILED_ENTITIES)) {
            const known = context.candidateEntities.get(`${intent.groupBy[0]}:${String(row[intent.groupBy[0] ?? ""] ?? "")}`)
            if (known !== undefined) known.measures = { ...known.measures, ...profileMeasures(row, intent) }
          }
        }
        // Routine behaviour: what is already known, then the entities that
        // stand out most, checked by the hunt itself.
        await this.#applyRoutine(mapping, reduced.entities, candidate.window, context)
        return {
          summary: action.objective,
          outcomeLine: `${reduced.totalEvents} event(s) across ${reduced.entities.length} candidate entit(ies)`,
          execution: execution("ok", `aggregate returned ${reduced.totalEvents} event(s)`, [recordId]),
          fingerprint,
          hypothesisId: target.id,
        }
      }

      // §21: the VERDICT is the analyzer's. The controller reads it; it never
      // forms one of its own from the row counts.
      const assessment = this.analyzer.analyze(
        {
          hypothesis: target,
          intent,
          evidence: reduced,
          mapping: this.#mappingResult(target, context.knowledge, context.profile, context.reconciled),
          observations: this.#observations,
        },
        this.evidenceLedger.forHypothesis(target.id),
      )
      const entry: EvidenceLedgerEntry = {
        id: `ev-${this.evidenceLedger.all().length}`,
        hypothesisId: target.id,
        queryId: candidate.id,
        finding: firstSentence(assessment.reasoning),
        stance: stanceFor(assessment.verdict),
        confidence: assessment.confidence,
        provenance: derived(`planner:${target.id}`, assessment.confidence),
        supportingValues: reduced.topValues.slice(0, 5),
        sampleReferences: reduced.representativeSamples.slice(0, 3),
        timestamp: this.#timestamp(),
      }
      this.evidenceLedger.append(entry)

      return {
        summary: action.objective,
        outcomeLine: `${reduced.totalEvents} event(s); the analyzer returned \`${assessment.verdict}\``,
        execution: execution(
          "ok",
          `evidence returned ${reduced.totalEvents} event(s)`,
          [recordId],
          [],
          [entry.id],
        ),
        fingerprint,
        hypothesisId: target.id,
        assessment,
      }
    } catch (error) {
      if (!transportSettled) this.#completeSearch(authorization, "failed")
      const message = error instanceof Error ? error.message : String(error)
      // §24: an abort is NOT a provider outage. The controller's own
      // `HuntCancelledError` and an `AbortError` escaping a slow provider are
      // both cancellation; classifying either as `provider-error` would record
      // the operator's decision as the environment failing, and would leave the
      // ledger claiming a search that was abandoned had errored on its own.
      if (error instanceof HuntCancelledError || isAbortError(error)) {
        this.queryLedger.complete?.(recordId, {
          executionStatus: "error",
          failure: { category: "cancelled", recoverable: false, message },
        })
        return {
          summary: action.objective,
          outcomeLine: "search cancelled",
          execution: execution("error", "cancelled (§24)", [recordId]),
          fingerprint,
          hypothesisId: target.id,
        }
      }
      this.queryLedger.complete?.(recordId, {
        executionStatus: "error",
        failure: { category: "provider-error", recoverable: true, message },
      })
      // Out of time on an unnarrowed search: remember how much that window held.
      if (!system && unnarrowed && holds !== undefined && /did not complete|time[d]? ?out/i.test(message)) {
        this.#tooLarge.set(sourceKey, Math.min(holds, tooMany ?? Infinity))
      }
      // §2 (TH6C): a FAILED search is not an ABSENT environment. The failure is
      // recorded and nothing is fabricated from it — no empty evidence entry,
      // and no `refuted` verdict from a query that never returned.
      return {
        summary: action.objective,
        outcomeLine: `search failed: ${message}`,
        execution: execution("error", `provider error: ${message}`, [recordId]),
        fingerprint,
        hypothesisId: target.id,
      }
    }
  }

  /**
   * §21: the planner may PROPOSE a conclusion; the controller records it.
   *
   * Note what this does NOT do: it does not decide the verdict. Validation has
   * already checked the claim against the analyzer and availability, and the
   * final status is settled again at loop exit. This branch exists so the
   * conclusion is attributed to the turn that made it — the authority is
   * elsewhere.
   */
  #conclude(
    action: Extract<HuntAction, { type: "CONCLUDE_HUNT" }>,
    context: ApplyContext,
  ): AppliedAction {
    const fingerprint = actionFingerprint(action)
    const index = context.hypotheses.findIndex((hypothesis) => hypothesis.id === action.hypothesisId)
    const target = context.hypotheses[index]
    if (target === undefined) return refused(fingerprint, action.hypothesisId, "unknown hypothesis")
    // A finding per entity the planner names. Every number in it is read
    // here, from the searches it cited; the planner contributed the entities,
    // the ids and one sentence.
    const supporting = this.evidenceLedger.forHypothesis(target.id).filter((entry) => entry.stance === "supporting")
    this.#findings = []
    for (const named of namedFindings(action)) {
      const entity = context.candidateEntities.get(named.entityId)
      if (entity === undefined) continue
      const cited = new Set(named.measurementIds)
      const about = (queryId: string): boolean => {
        const intent = this.queryLedger.all().find((record) => record.id.includes(queryId))?.intent
        return (
          (intent?.entities ?? []).some((own) => own.field === entity.field && own.value === entity.value) ||
          (intent?.terms ?? []).some((term) => term.origin === entity.field && term.value === entity.value)
        )
      }
      this.#findings.push({
        entityId: entity.id,
        field: entity.field,
        value: entity.value,
        conclusion: action.conclusion,
        carriedByEvidence: action.conclusion === "supported" && supporting.some((entry) => about(entry.queryId)),
        statement: action.reason,
        measurements: measurementsOf(entity, this.queryLedger.all(), this.surfaced).filter((measurement) =>
          cited.has(measurement.searchId),
        ),
      })
    }
    // The hunt's status is what the evidence rules carry. `supported` proposed
    // without a supporting reading stays a proposal, and the status says so.
    const conclusion: HuntConclusion =
      action.conclusion === "supported" && supporting.length === 0 ? "inconclusive" : action.conclusion
    context.hypotheses[index] = { ...target, status: conclusionToStatus(conclusion) }
    // §32: keep the planner's own conclusion, so `insufficient-environment`
    // survives to the outcome instead of being flattened by the status mapping.
    context.settledConclusion = conclusion
    // The same value, held where the final settle can see it. `context` is the
    // per-action apply context and is discarded when the action completes.
    this.#settledConclusion = conclusion
    return {
      summary: `conclude ${action.conclusion}`,
      outcomeLine: `hypothesis status set to \`${conclusionToStatus(conclusion)}\``,
      execution: execution("ok", `concluded ${conclusion}`),
      fingerprint,
      hypothesisId: target.id,
    }
  }

  // ── planner-visible state (§8/§32) ────────────────────────────────────────

  #plannerState(input: {
    huntId: string
    input: ThreatInput
    hypotheses: readonly HuntingHypothesis[]
    priorStatements: Map<string, string[]>
    mappingResult: TelemetryMappingResult
    mappings: readonly PlannerConceptMapping[]
    allowed: readonly HuntActionType[]
    reconciled: ReconciledEnvironment
    candidateEntities: readonly CandidateEntity[]
    recentActions: readonly PlannerHuntState["recentActions"][number][]
    rejectedConclusions: readonly { conclusion: HuntConclusion; reason: string }[]
    knowledge: EnterpriseKnowledge
    loaded: LoadedKnowledge
    evidenceAvailability: EvidenceAvailability
    lastAssessment: HypothesisAssessment | undefined
  }): PlannerHuntState {
    const entries = this.evidenceLedger.forHypothesis(input.hypotheses[0]!.id)
    const shown = shownEntities(input.candidateEntities)
    const candidateIds = new Set(input.candidateEntities.map((entity) => entity.id))
    const shownObservations = observationsShown(this.#observations, (entityId) => candidateIds.has(entityId))
    return {
      huntId: input.huntId,
      objective: `${input.input.kind}: ${input.input.title}`,
      turn: this.#budget.turnsUsed,
      currentHypotheses: input.hypotheses.map((hypothesis) => ({
        id: hypothesis.id,
        statement: hypothesis.statement,
        status: hypothesis.status,
        revision: (input.priorStatements.get(hypothesis.id)?.length ?? 0) + 1,
        requiredTelemetry: hypothesis.requiredTelemetry,
        expectedObservables: hypothesis.expectedObservables,
        priorStatements: input.priorStatements.get(hypothesis.id) ?? [],
      })),
      environment: {
        snapshotId: input.reconciled.snapshotId,
        indexes: input.reconciled.profile.indexes.map((index) => index.name),
        ...(input.reconciled.planningBoundSeconds !== undefined
          ? { planningBoundSeconds: input.reconciled.planningBoundSeconds }
          : {}),
        searchWindowMaxSeconds: this.#clampTimeRange(MAX_SEARCH_WINDOW_SECONDS, input.reconciled),
        ...(estateSpanSeconds(input.reconciled.profile) !== undefined
          ? { estateSpanSeconds: estateSpanSeconds(input.reconciled.profile)! }
          : {}),
        hasVerifiedAcceleration: (input.reconciled.profile.dataModelCapabilities ?? []).some(
          (capability) => capability.accelerated,
        ),
      },
      knowledge: {
        availability: input.loaded.availability,
        documentedConcepts: input.mappingResult.mappings.map((mapping) => mapping.concept),
        existingDetectionNames: input.knowledge.existingDetections.map(
          (detection) => detection.name,
        ),
        detectionsUnavailable: input.knowledge.existingDetectionsUnavailable === true,
      },
      knowledgeAvailability: input.loaded.availability,
      evidenceAvailability: input.evidenceAvailability,
      reconciliation: {
        aligned: countState(input.reconciled.records, "aligned"),
        liveOnly: countState(input.reconciled.records, "live-only"),
        knowledgeOnly: countState(input.reconciled.records, "knowledge-only"),
        schemaDrift: subjectsInState(input.reconciled.records, "schema-drift"),
        coverageDrift: subjectsInState(input.reconciled.records, "coverage-drift"),
        records: input.reconciled.records.length,
      },
      mappings: input.mappings,
      budgetRemaining: this.#budget.remaining(),
      recentActions: input.recentActions,
      evidence: {
        entries: entries.length,
        supporting: entries.filter((entry) => entry.stance === "supporting").length,
        refuting: entries.filter((entry) => entry.stance === "refuting").length,
        neutral: entries.filter((entry) => entry.stance === "neutral").length,
        ...(input.lastAssessment !== undefined
          ? {
              lastVerdict: input.lastAssessment.verdict,
              // The analyzer's WHY, bounded. The verdict word alone left the
              // planner guessing what to ask next; the reasoning already says.
              lastVerdictReason: input.lastAssessment.reasoning.slice(0, 500),
            }
          : {}),
        ...(input.candidateEntities.length > shown.length ? { omittedEntities: input.candidateEntities.length - shown.length } : {}),
        candidateEntities: shown.map((entity) => {
          const label = this.#labelOf(entity)
          const history = this.#recall.get(entity.id) ?? ""
          return {
            ...entity,
            ...(label === undefined ? {} : { knownBenign: label }),
            ...(history === "" ? {} : { history }),
          }
        }),
        ...(shownObservations.length < this.#observations.length ? { omittedObservations: this.#observations.length - shownObservations.length } : {}),
        observations: shownObservations.map((observation) => ({
          entityId: `${observation.field}:${observation.value}`,
          dimension: observation.dimension,
          ...(observation.linkedTo === undefined
            ? { ratioToMedian: observation.ratioToMedian, population: observation.population }
            : { linkedTo: observation.linkedTo, events: observation.measure }),
          ...(observation.measuredField === undefined ? {} : { measuredField: observation.measuredField }),
          ...(observation.within === undefined ? {} : { within: observation.within }),
        })),
        activityPeaks: this.#activityLeads().map((lead) => ({
          concept: lead.concept,
          start: lead.start,
          count: lead.count,
          ratioToMedian: lead.ratioToMedian,
          desiredTimeRangeSeconds: lead.rangeSeconds,
          windowEndOffsetSeconds: lead.offsetSeconds,
          covered: lead.covered,
        })),
        profiles: this.#profiles.slice(-MAX_SHOWN_PROFILES),
        questions: this.#planQuestions(),
        searches: this.#searches(),
        lastReductionWarnings: this.#lastReductionWarnings,
      },
      ...(this.#lessons.length === 0 ? {} : { lessons: this.#lessons.map(lessonLine) }),
      unresolvedQuestions: [
        ...input.mappingResult.unmappedConcepts.map((concept) => `${concept.concept}: ${concept.reason}`),
        ...this.#openLeads(),
        ...this.#unansweredQuestions(),
        ...this.#uninvestigatedOutliers(input.hypotheses, (entityId) => input.candidateEntities.some((entity) => entity.id === entityId)),
        ...this.#dominanceHints(input.candidateEntities),
        // A claim about how much or how varied is open until it is measured
        // against the population; the analyzer supports nothing on it before.
        ...input.hypotheses.flatMap((hypothesis) =>
          (hypothesis.behavior.claimedDimensions ?? [])
            .filter((dimension) => !this.#measuredDimensions.has(dimension))
            .map((dimension) =>
              dimension === "linkage"
                ? `${hypothesis.id}: the brief claims one stage is linked to another, and no value has been followed from ` +
                  `one telemetry source into another yet (pass an entity id to a search whose "concepts" names a different source)`
                : `${hypothesis.id}: the brief claims ${dimension}, which no aggregate over the whole population has measured yet ` +
                  `(one groupBy field, measure "${dimension === "breadth" ? "distinct" : "count"}")`,
            ),
        ),
      ],
      rejectedConclusions: input.rejectedConclusions,
      allowedNextActions: input.allowed,
    }
  }

  #allowListInput(input: {
    hypotheses: readonly HuntingHypothesis[]
    mappings: readonly PlannerConceptMapping[]
    candidateEntities: readonly CandidateEntity[]
    evidenceAvailability: EvidenceAvailability
    knowledgeAvailability: KnowledgeAvailability
  }): AllowedActionInput {
    return {
      hypothesisCount: input.hypotheses.length,
      openHypotheses: input.hypotheses.filter((hypothesis) => hypothesis.status === "open").length,
      hasExecutableMapping: input.mappings.some((mapping) => mapping.executable),
      hasLiveVerification: input.mappings.some((mapping) => mapping.verification === "verified"),
      hasCandidateEntities: input.candidateEntities.length > 0,
      hasEvidence: this.evidenceLedger.all().length > 0,
      knowledgeAvailability: input.knowledgeAvailability,
      evidenceAvailability: input.evidenceAvailability,
      maxTelemetryVerifications: this.#budget.limit.maxTelemetryVerifications,
      remaining: this.#budget.remaining(),
    }
  }

  /**
   * The window the mapping's sourcetype can actually answer over, if the
   * estate-anchored one cannot reach it.
   *
   * Absent means "the normal estate anchor is fine": either the sourcetype has
   * no reported last-seen, or its last event is inside the reach the planner
   * asked for. That keeps the synthetic and live-in-the-present paths unchanged.
   */
  #mappingWindow(
    mapping: TelemetryMapping,
    profile: SplunkEnvironmentProfile,
    timeRangeSeconds: number,
  ): SearchWindow | undefined {
    if (mapping.sourcetype === undefined) return undefined
    const lastSeen = profile.sourcetypes.find(
      (candidate) =>
        candidate.index === mapping.index &&
        candidate.name.toLowerCase() === mapping.sourcetype!.toLowerCase(),
    )?.lastSeen
    if (lastSeen === undefined) return undefined
    const lastMs = Date.parse(lastSeen)
    if (!Number.isFinite(lastMs)) return undefined

    const estate = profile.estateWindow
    const estateLatest = estate === undefined ? undefined : Date.parse(estate.latest)
    const estateEarliest = estate === undefined ? undefined : Date.parse(estate.earliest)
    // Inside the estate-anchored reach: the default window already includes
    // this sourcetype, and shifting it would change every existing fixture.
    if (
      estateLatest !== undefined &&
      Number.isFinite(estateLatest) &&
      estateLatest - lastMs < timeRangeSeconds * 1000
    ) {
      return undefined
    }

    const latestMs =
      estateLatest !== undefined && Number.isFinite(estateLatest)
        ? Math.min(lastMs, estateLatest)
        : lastMs
    const earliestMs = Math.max(
      latestMs - timeRangeSeconds * 1000,
      estateEarliest !== undefined && Number.isFinite(estateEarliest)
        ? estateEarliest
        : Number.NEGATIVE_INFINITY,
    )
    if (!(earliestMs < latestMs)) return undefined
    const resolved = trySearchWindow(
      new Date(earliestMs).toISOString(),
      new Date(latestMs).toISOString(),
    )
    return isRefusal(resolved) ? undefined : resolved
  }

  /** The plan's questions with the searches that answered each, by search id. */
  #planQuestions(): PlannerHuntState["evidence"]["questions"] {
    const ids = searchIds(this.queryLedger.all())
    return this.#questions.map((text, index) => {
      const id = `q${index + 1}`
      const searches = this.queryLedger
        .all()
        .filter((record) => (record.executionStatus === "ok" || record.executionStatus === "rewritten") && (this.#answers.get(record.id) ?? []).includes(id))
        .map((record) => ids.get(record.id))
        .filter((search): search is string => search !== undefined)
      return { id, text, searches }
    })
  }

  #unansweredQuestions(): string[] {
    return this.#planQuestions()
      .filter((question) => question.searches.length === 0)
      .map((question) => `question ${question.id} has no search yet: ${question.text}`)
  }

  /**
   * One entity holding most of a ranking is one answer and hides the others.
   * Until some search has ranked without it, the planner is told so.
   */
  #dominanceHints(entities: readonly CandidateEntity[]): string[] {
    return entities
      .filter((entity) => entity.standing?.isLargest === true && entity.standing.shareOfTotal >= DOMINANT_SHARE && !this.#excluded.has(entity.id))
      .slice(0, 2)
      .map(
        (entity) =>
          `${entity.id} holds ${Math.round(entity.standing!.shareOfTotal * 100)}% of its ranking and can hide every other actor: ` +
          `rank again with "excludeEntityIds": ["${entity.id}"] before settling on an entity`,
      )
  }

  /**
   * Labels what an analyst approved: a value that belongs to a whitelist rule,
   * or a routine approved as known benign in this source; and what an analyst
   * revoked. The entity is still ranked and listed with its measurements; the
   * hunt does not investigate it further by itself. Searches nothing.
   */
  async #applyRoutine(mapping: TelemetryMapping, entities: readonly ObservedEntity[], window: SearchWindow, context: ApplyContext): Promise<void> {
    const source = `${mapping.index}/${mapping.sourcetype ?? ""}`
    const touched: string[] = []
    for (const entity of entities) {
      const id = `${entity.field}:${entity.value}`
      if (this.#routine.has(id)) continue
      const rule = this.#whitelist.match(entity.value, { holdsAddresses: this.#holdsAddresses(entity.field) })
      if (rule !== undefined) {
        // An `isolated` rule says its members talk only to each other: checked once per rule and source, by a search.
        if (rule.condition === "isolated") {
          const key = `${rule.id}\u0000${source}`
          if (!this.#isolation.has(key)) {
            // Only a check that searches counts against the cap: one that could not be made costs nothing.
            const searched = [...this.#isolation.values()].filter((result) => result.searches.length > 0).length
            const result: IsolationResult =
              searched >= MAX_ISOLATION_CHECKS
                ? {
                    ruleId: rule.id, ruleName: rule.name, source, window: { earliest: window.earliest, latest: window.latest }, status: "unverified", broken: [], searches: [],
                    reason: `a hunt checks at most ${MAX_ISOLATION_CHECKS} rule-and-source pairs by search`,
                  }
                : await new IsolationChecker({ provider: this.#splunk, budget: this.#queryBudget, now: this.#now, hooks: this.#isolationHooks(context.hypotheses[0]?.id ?? "") }).check({
                    rule,
                    index: mapping.index,
                    ...(mapping.sourcetype === undefined ? {} : { sourcetype: mapping.sourcetype }),
                    fields: addressPair(mapping, context.reconciled.profile.fields),
                    window,
                  })
            this.#isolation.set(key, result)
            // A member found outside loses a label an earlier ranking gave it, in whatever field that was.
            for (const [known, check] of this.#routine) {
              if (check.ruleId === rule.id && result.broken.some((member) => member.value === check.value)) this.#routine.delete(known)
            }
          }
          // A member seen talking outside the set no longer carries the label: it is an entity like any other.
          if (this.#brokenRule(rule.id, entity.value) !== undefined) continue
          // The check compares addresses: a member that is a name was not read by it.
          if (isIP(entity.value) === 0) this.#unverifiedNames.set(rule.name, (this.#unverifiedNames.get(rule.name) ?? new Set<string>()).add(entity.value))
        }
        this.#routine.set(id, {
          entityId: id, field: entity.field, value: entity.value, source, verdict: "known-benign", daysChecked: 0, daysPresent: 0,
          reason: `${entity.value} is ${whitelistLabel(rule)}. It stays listed and ranked, and the hunt does not investigate it further by itself`,
          ruleId: rule.id,
        })
        continue
      }
      const entry = this.#knownEntries.find((known) => known.source === source && known.field === entity.field && known.value === entity.value)
      // A proposal nobody approved is not applied.
      if (entry === undefined || entry.state === "proposed") continue
      if (entry.state === "revoked") {
        this.#routine.set(id, { entityId: id, field: entity.field, value: entity.value, source, verdict: "overruled", daysChecked: 0, daysPresent: 0, reason: routineReason({ entityId: id, field: entity.field, value: entity.value, source, verdict: "overruled", daysChecked: 0, daysPresent: 0 }), entryId: entry.id })
        continue
      }
      touched.push(entry.id)
      this.#routine.set(id, {
        entityId: id, field: entity.field, value: entity.value, source, verdict: "known-benign", daysChecked: 0, daysPresent: 0,
        ...(entry.medianPerDay === undefined ? {} : { medianPerDay: entry.medianPerDay }),
        reason: `${routineReason({ entityId: id, field: entity.field, value: entity.value, source, verdict: "known-benign", daysChecked: 0, daysPresent: 0 })}. Approved because: ${entry.reason}`,
        entryId: entry.id,
      })
    }
    if (touched.length > 0) await this.#knownBenign?.touch(touched).catch(() => undefined)
  }

  /**
   * The label an analyst's approval put on an entity: a whitelist rule its
   * value belongs to, or a routine known benign in its source. A rule covers
   * the value wherever it is seen, unless a check found it outside the rule's
   * condition; a routine was approved in one source, so with `searched` (the
   * source a search is about to read) it labels only there.
   */
  #labelOf(entity: { readonly id: string; readonly field: string; readonly value: string }, searched?: () => string | undefined): string | undefined {
    const check = this.#routine.get(entity.id)
    if (check?.verdict === "known-benign" && check.ruleId === undefined) {
      const source = searched?.()
      return source === undefined || source === check.source ? check.reason : undefined
    }
    const rule = this.#whitelist.match(entity.value, { holdsAddresses: this.#holdsAddresses(entity.field) })
    if (rule === undefined || this.#brokenRule(rule.id, entity.value) !== undefined) return undefined
    return check?.verdict === "known-benign" ? check.reason : `${entity.value} is ${whitelistLabel(rule)}`
  }

  /**
   * Whether the estate's profile shows the field holding addresses: an address
   * or range of a rule labels only there. A lone `-` is how a log writes "none".
   */
  #holdsAddresses(field: string): boolean {
    return this.#currentProfile.fields.some((profile) => profile.name === field && fieldKind(profile.sampleValues.filter((sample) => sample.trim() !== "-")) === "address")
  }

  /**
   * An isolation check's searches are the hunt's own: each is authorised like
   * any other, stops with the hunt, and is on the query ledger as discovery,
   * so the trace shows what was asked on a rule's behalf.
   */
  #isolationHooks(hypothesisId: string): IsolationHooks {
    const open = new Map<IsolationSearch, { recordId: string; authorization: Extract<ThreatHuntSearchAuthorization, { kind: "allowed" }> }>()
    return {
      before: async (search) => {
        if (this.#signal.aborted) return "the hunt was cancelled"
        const recordId = `query-isolation-${(this.#isolationSearches += 1)}`
        const record = {
          id: recordId,
          hypothesisId,
          intentId: search.intent.id,
          stage: "DISCOVERY" as const,
          intent: search.intent,
          generatedSPL: search.generatedSpl,
          window: search.window,
          guardDecision: search.decision,
          ...(search.decision.rewrittenSpl !== undefined ? { executedSPL: search.decision.rewrittenSpl } : {}),
          timestamp: this.#timestamp(),
        }
        const authorization = await this.#authorizeSearch({
          runId: this.#currentHuntId,
          stepId: recordId,
          operation: "aggregate",
          indexes: search.intent.indexes,
          ...(search.intent.sourcetypes === undefined ? {} : { sourcetypes: search.intent.sourcetypes }),
          lookbackSeconds: search.window.widthSeconds,
          guardedSpl: search.executedSpl,
          maxResultRows: this.#queryBudget.maxResultRows,
          remainingSearches: this.#budget.remaining().totalQueriesRemaining,
          reason: search.intent.purpose,
        })
        if (authorization.kind === "denied") {
          this.queryLedger.append({ ...record, executionStatus: "not-run" })
          return `not authorised: ${authorization.reason}`
        }
        this.queryLedger.append({ ...record, executionStatus: "pending" })
        open.set(search, { recordId, authorization })
        return undefined
      },
      after: (search, outcome) => {
        const known = open.get(search)
        if (known === undefined) return
        open.delete(search)
        this.#completeSearch(known.authorization, outcome.ok ? "completed" : "failed")
        this.queryLedger.complete?.(
          known.recordId,
          outcome.ok
            ? { executionStatus: search.decision.status === "REWRITE_REQUIRED" ? "rewritten" : "ok", resultSummary: { totalEvents: outcome.events ?? 0, returnedRows: outcome.rows ?? 0, elapsedMs: outcome.elapsedMs } }
            : { executionStatus: "error", failure: { category: "provider-error", recoverable: true, message: outcome.reason ?? "the search did not complete" } },
        )
      },
    }
  }

  /** The check that found a member of an `isolated` rule talking outside the rule's set, when one did. */
  #brokenRule(ruleId: string, value: string): IsolationResult | undefined {
    return [...this.#isolation.values()].find((result) => result.ruleId === ruleId && result.status === "broken" && result.broken.some((member) => member.value === value))
  }

  /** What the labels left open, for the summary: outliers the hunt did not investigate because they are whitelisted, and a registry it could not read. */
  #labelNotes(): string[] {
    const notes: string[] = []
    // Read from the observation itself: a field name or an address may hold a colon, so an id cannot be split back.
    const labelled = [
      ...new Set(
        this.#observations
          .filter((observation) => observation.dimension !== "linkage" && this.#labelOf({ id: `${observation.field}:${observation.value}`, field: observation.field, value: observation.value }) !== undefined)
          .map((observation) => `${observation.field}:${observation.value}`),
      ),
    ]
    if (labelled.length > 0) {
      notes.push(
        `${labelled.length} entit${labelled.length === 1 ? "y that stands" : "ies that stand"} out ${labelled.length === 1 ? "is" : "are"} whitelisted and ${labelled.length === 1 ? "was" : "were"} not investigated: ` +
          `${labelled.slice(0, 5).join(", ")}${labelled.length > 5 ? `, and ${labelled.length - 5} more` : ""}. An analyst can order an investigation from the ledger.`,
      )
    }
    for (const registry of this.#labelsUnreadable) notes.push(`${registry} could not be read: this hunt applied no label from it`)
    for (const result of this.#isolation.values()) {
      const period = `${result.window.earliest.slice(0, 16)} to ${result.window.latest.slice(0, 16)}`
      if (result.status === "broken") {
        notes.push(
          `whitelist rule "${result.ruleName}" says its members talk only to each other, and in ${result.source} from ${period} ` +
            `${result.broken.slice(0, 5).map((member) => `${member.value} (${member.events} event(s))`).join(", ")}${result.broken.length > 5 ? `, and ${result.broken.length - 5} more` : ""} ` +
            `${result.broken.length === 1 ? "was" : "were"} seen with an address outside the rule: ${result.broken.length === 1 ? "it is" : "they are"} treated as not whitelisted` +
            (result.partial === true ? ". One direction of the check did not complete: the rule's other members are labelled unverified" : ""),
        )
      } else if (result.status === "unverified") {
        notes.push(`whitelist rule "${result.ruleName}" (isolated) was not checked in ${result.source}: ${result.reason ?? "unknown"}. Its label is applied unverified`)
      }
    }
    for (const [rule, names] of this.#unverifiedNames) {
      const list = [...names]
      notes.push(
        `whitelist rule "${rule}" (isolated) labels ${list.slice(0, 5).join(", ")}${list.length > 5 ? `, and ${list.length - 5} more` : ""} by name: ` +
          `the isolation check compares addresses and did not read ${list.length === 1 ? "it" : "them"}. The label is applied unverified`,
      )
    }
    return notes
  }

  #proposedFindings(): readonly HuntFinding[] {
    return this.#findings
  }

  /**
   * The rare values of a rare aggregate: of the lower half of its population,
   * those with no event in the window just before, read by one search of the
   * system's own. Without that window (before the estate's history) or when
   * the search fails, no value is called rare: unknown stays unknown.
   */
  async #rarity(
    action: Extract<HuntAction, { type: "RUN_AGGREGATE_SEARCH" }>,
    context: ApplyContext,
    intent: QueryIntent,
    queryId: string,
    rows: readonly Readonly<Record<string, string | number>>[],
    outcome: string,
    window: SearchWindow,
  ): Promise<void> {
    const field = intent.groupBy[0]
    if (field === undefined) return
    // The whole distribution is needed for a median: a result clipped at the row cap, or partial, has none.
    if (outcome !== "complete" || rows.length >= this.#queryBudget.maxResultRows) return
    const values = rows
      .map((row) => ({ value: String(row[field] ?? ""), count: Number(row["count"]) || 0 }))
      .filter((entry) => entry.value !== "" && entry.count > 0)
    if (values.length === 0) return
    const counts = values.map((entry) => entry.count).sort((left, right) => left - right)
    const middle = counts.length >> 1
    const median = counts.length % 2 === 1 ? counts[middle]! : (counts[middle - 1]! + counts[middle]!) / 2
    const lower = values
      .filter((entry) => entry.count <= median)
      .sort((left, right) => left.count - right.count)
      .slice(0, MAX_RARE_VALUES)
      .map((entry) => ({ field, ...entry }))
    if (lower.length === 0) return
    // The rare values become entities: the window before is narrowed to them, and a finding may name them.
    for (const entry of lower) {
      const id = `${field}:${entry.value}`
      if (!context.candidateEntities.has(id)) context.candidateEntities.set(id, { id, field, value: entry.value, count: entry.count })
    }
    const fromMs = Date.parse(window.earliest)
    const widthSeconds = Math.round((Date.parse(window.latest) - fromMs) / 1000)
    const estateEarliest = Date.parse(context.profile.estateWindow?.earliest ?? "")
    const estateLatest = Date.parse(context.profile.estateWindow?.latest ?? window.latest)
    if (!Number.isFinite(estateLatest) || (Number.isFinite(estateEarliest) && fromMs - widthSeconds * 1000 < estateEarliest)) return
    const seen = new Set<string>()
    const read = await this.#runSearch(
      {
        ...action,
        reason: "system: were these values there in the window before",
        objective: `the window before, for the rare values of ${field}`,
        measure: "count",
        candidateEntityIds: [...(action.candidateEntityIds ?? []), ...lower.map((entity) => `${entity.field}:${entity.value}`)],
        desiredTimeRangeSeconds: widthSeconds,
        windowEndOffsetSeconds: Math.round((estateLatest - fromMs) / 1000),
      },
      "AGGREGATION",
      context,
      undefined,
      undefined,
      { into: seen },
    )
    if (read.execution.status !== "ok") return
    const within = populationFilter(intent)
    for (const entity of lower) {
      if (seen.has(entity.value)) continue
      this.#observations.push({
        dimension: "rarity",
        field,
        value: entity.value,
        measure: entity.count,
        // How many times rarer than the median value.
        ratioToMedian: Math.round((median / entity.count) * 100) / 100,
        population: counts.length,
        queryId,
        ...(within === "" ? {} : { within }),
      })
    }
    this.#measuredDimensions.add("rarity")
  }

  /**
   * Looks up what earlier hunts know about the entities an aggregate surfaced,
   * heaviest first and each once. A history that cannot answer leaves them
   * without a label: unknown, not "never seen".
   */
  async #recallEntities(entities: readonly ObservedEntity[]): Promise<void> {
    if (this.#entityHistory === undefined) return
    const ids = [...entities]
      .sort((left, right) => right.count - left.count)
      .map((entity) => `${entity.field}:${entity.value}`)
      .filter((id) => !this.#recall.has(id))
      .slice(0, MAX_RECALLED_PER_SEARCH)
    if (ids.length === 0) return
    const recalled = await this.#entityHistory.history(ids).catch(() => undefined)
    if (recalled === undefined) return
    for (const id of ids) {
      const recall = recalled.get(id)
      this.#recall.set(id, recall === undefined ? "" : recallLabel(recall))
    }
  }

  /** The recall labels found, for the summary. */
  #recalledLabels(): ReadonlyMap<string, string> {
    return new Map([...this.#recall].filter(([, label]) => label !== ""))
  }

  /** How many events of a source a window holds, by its time profile; unknown without one. */
  #eventsIn(sourceKey: string, window: SearchWindow): number | undefined {
    const profile = this.#activity.get(sourceKey)
    if (profile === undefined || profile.buckets.length === 0) return undefined
    const from = Date.parse(window.earliest)
    const to = Date.parse(window.latest)
    return profile.buckets.reduce((sum, bucket) => (bucket.startMs >= from && bucket.startMs < to ? sum + bucket.count : sum), 0)
  }

  /** The planner's searches, under the ids a conclusion cites. */
  #searches(): PlannerHuntState["evidence"]["searches"] {
    const records = this.queryLedger.all()
    const ids = searchIds(records)
    return records.flatMap((record) => {
      const id = ids.get(record.id)
      return id === undefined ? [] : [searchSummary(record, id)]
    })
  }

  /** For a conclusion that names entities: the searches that measured each, and which had their raw events read. */
  #measuredEntities(
    entities: readonly (CandidateEntity | undefined)[],
    hypotheses: readonly HuntingHypothesis[],
    estate: { readonly knowledge: EnterpriseKnowledge; readonly profile: SplunkEnvironmentProfile; readonly reconciled: ReconciledEnvironment },
  ): Pick<StateValidationContext, "entityMeasurements" | "entitiesRead" | "misplacedEntities"> {
    const known = entities.filter((entity): entity is CandidateEntity => entity !== undefined)
    if (known.length === 0) return {}
    const kinds = new Map(this.#searches().map((search) => [search.id, search.kind]))
    const entityMeasurements: Record<string, string[]> = {}
    const entitiesRead: string[] = []
    for (const entity of known) {
      const measurements = measurementsOf(entity, this.queryLedger.all(), this.surfaced)
      entityMeasurements[entity.id] = measurements.map((measurement) => measurement.searchId)
      if (measurements.some((measurement) => kinds.get(measurement.searchId) === "evidence")) entitiesRead.push(entity.id)
    }
    // The brief may place the actor inside or outside the estate. An address in a source role on the
    // other side is somebody else's activity: the analyzer does not let it carry the hypothesis, and a
    // proposal may not name it either. A value that is no address, or a field in no source role, is never judged.
    const misplacedEntities: Record<string, string> = {}
    const hypothesis = hypotheses[0]
    const scope = hypothesis?.behavior.claimedSourceScope
    if (hypothesis !== undefined && scope !== undefined) {
      const sourceFields = new Set(
        this.#mappingResult(hypothesis, estate.knowledge, estate.profile, estate.reconciled).mappings.flatMap((mapping) =>
          Object.entries(mapping.fieldMapping).filter(([role]) => role.startsWith("source")).map(([, field]) => field),
        ),
      )
      for (const entity of known) {
        const placed = sourceFields.has(entity.field) ? addressScope(entity.value) : undefined
        if (placed !== undefined && placed !== scope) {
          misplacedEntities[entity.id] = `it is an ${placed} address, and the brief describes an ${scope} source`
        }
      }
    }
    return { entityMeasurements, entitiesRead, ...(Object.keys(misplacedEntities).length === 0 ? {} : { misplacedEntities }) }
  }

  /** The telemetry concept of the latest aggregate that surfaced one of these entities. */
  #surfacingConcept(entities: readonly { field: string; value: string }[]): string | undefined {
    for (const entry of [...this.surfaced].reverse()) {
      const saw = entry.entities.some((observed) =>
        entities.some((entity) => entity.field === observed.field && entity.value === observed.value),
      )
      if (saw) return this.queryLedger.all().find((record) => record.id === entry.queryId)?.intent.concept
    }
    return undefined
  }

  /** The window of the latest aggregate that surfaced one of these entities. */
  #surfacingWindow(entities: readonly { field: string; value: string }[]): SearchWindow | undefined {
    for (const entry of [...this.surfaced].reverse()) {
      const saw = entry.entities.some((observed) =>
        entities.some((entity) => entity.field === observed.field && entity.value === observed.value),
      )
      if (!saw) continue
      const window = this.queryLedger.all().find((record) => record.id === entry.queryId)?.window
      if (window !== undefined) return window
    }
    return undefined
  }

  /** A window ending `offsetSeconds` before the estate's newest event, clamped to the estate. */
  #offsetWindow(
    profile: SplunkEnvironmentProfile,
    timeRangeSeconds: number,
    offsetSeconds: number,
  ): SearchWindow | undefined {
    const estate = profile.estateWindow
    if (offsetSeconds <= 0 || estate === undefined) return undefined
    const earliestBound = Date.parse(estate.earliest)
    const latestMs = Date.parse(estate.latest) - offsetSeconds * 1000
    // The hard ceiling applies here too: this window is explicit, so the
    // optimizer will not clamp it and the guard would deny it instead.
    const width = Math.min(timeRangeSeconds, MAX_SEARCH_WINDOW_SECONDS)
    const earliestMs = Math.max(latestMs - width * 1000, earliestBound)
    if (!Number.isFinite(latestMs) || !(earliestMs < latestMs)) return undefined
    const resolved = trySearchWindow(new Date(earliestMs).toISOString(), new Date(latestMs).toISOString())
    return isRefusal(resolved) ? undefined : resolved
  }

  /**
   * Reads when the sourcetype behind `concepts` was active, once per hunt.
   *
   * It runs only when the estate holds more history than one search window can
   * see: then most of the history is outside the planner's default window, and
   * nothing else tells it which slice holds the activity. The searches are the
   * system's own, built and guarded like any other and visible in the trace;
   * they are counted by `maxActivityProfileSearches`, apart from the planner's.
   * A slice that fails or returns nothing leaves that stretch unknown, and an
   * unknown stretch raises no lead.
   */
  async #profileActivity(
    target: HuntingHypothesis,
    concepts: readonly string[],
    context: ApplyContext,
  ): Promise<void> {
    const span = estateSpanSeconds(context.profile)
    const width = this.#clampTimeRange(MAX_SEARCH_WINDOW_SECONDS, context.reconciled)
    if (span === undefined || width <= 0 || span <= width) return
    // History older than the budgeted slices stays unprofiled, and raises no lead.
    const slices = Math.min(Math.ceil(span / width), this.#budget.limit.maxActivityProfileSearches)
    if (slices <= 0) return
    const mappingResult = this.#mappingResult(target, context.knowledge, context.profile, context.reconciled)
    const mapping = selectConcept(target.behavior, mappingResult.mappings, concepts)?.selected
    if (mapping === undefined) return
    const key = `${mapping.index}/${mapping.sourcetype ?? ""}`
    if (this.#activity.has(key)) return
    const buckets: ActivityBucket[] = []
    // Days when the history is long enough to rank them, hours otherwise.
    const spanSeconds = span >= MIN_POPULATION * 86_400 ? 86_400 : 3_600
    this.#activity.set(key, {
      concept: mapping.concept,
      index: mapping.index,
      ...(mapping.sourcetype === undefined ? {} : { sourcetype: mapping.sourcetype }),
      buckets,
      spanSeconds,
      estateLatestMs: Date.parse(context.profile.estateWindow?.latest ?? ""),
    })
    const readSlice = (slice: number): Promise<AppliedAction> =>
      this.#runSearch(
        {
          type: "RUN_AGGREGATE_SEARCH",
          hypothesisId: target.id,
          reason: "system: when was this telemetry active",
          objective: `events per ${spanSeconds === 86_400 ? "day" : "hour"} of ${mapping.concept}`,
          concepts: [mapping.concept],
          desiredTimeRangeSeconds: width,
          groupBy: [],
          ...(slice === 0 ? {} : { windowEndOffsetSeconds: slice * width }),
        },
        "AGGREGATION",
        context,
        { spanSeconds, offsetSeconds: slice * width, into: buckets },
      )
    for (let slice = 0; slice < slices; slice += 1) {
      if (this.#signal.aborted) return
      const read = await readSlice(slice)
      // NOTHING IN THE SUMMARIES IS NOT A QUIET SOURCE. A sourcetype renamed at
      // search time is kept in the index summaries under its old name, so the
      // profile reads zero for a source full of events. When the newest window
      // reads nothing, one sample of the source's events says which name the
      // summaries use, and that window is read again under it: one sample and
      // one search more than the budgeted slices, once per source.
      if (slice !== 0 || read.execution.status !== "ok" || buckets.some((bucket) => bucket.count > 0)) continue
      const into: DescribedField[] = []
      await this.#runSearch(
        {
          type: "RUN_AGGREGATE_SEARCH",
          hypothesisId: target.id,
          reason: "system: which name the index summaries know this telemetry by",
          objective: `a sample of ${mapping.concept}`,
          concepts: [mapping.concept],
          desiredTimeRangeSeconds: width,
          groupBy: [],
        },
        "AGGREGATION",
        context,
        undefined,
        { into },
      )
      const names = (into.find((field) => field.field === INDEXED_SOURCETYPE_FIELD)?.top ?? [])
        .map((value) => value.value)
        .filter((name) => name !== "" && name !== mapping.sourcetype)
      if (names.length === 0) continue
      // shortcut: a sample of the latest events names the dominant indexed names; a rare one is missed and its days undercounted.
      this.#indexedNames.set(key, names)
      buckets.length = 0
      await readSlice(0)
    }
  }

  /** The time buckets that stand out, and whether a population aggregate has looked at each. */
  #activityLeads(): ActivityLead[] {
    const leads: ActivityLead[] = []
    for (const profile of this.#activity.values()) {
      // A bucket cut by a slice boundary arrives in two parts.
      const whole = new Map<number, ActivityBucket>()
      for (const bucket of profile.buckets) {
        const known = whole.get(bucket.startMs)
        whole.set(
          bucket.startMs,
          known === undefined
            ? bucket
            : { ...(bucket.count > known.count ? bucket : known), count: bucket.count + known.count },
        )
      }
      for (const peak of activityPeaks([...whole.values()]).slice(0, MAX_ACTIVITY_LEADS)) {
        const covered = this.queryLedger.all().some((record) => {
          if (record.stage !== "AGGREGATION" || record.executionStatus === "not-run") return false
          if (record.intent.aggregate?.kind === "timeline" || (record.intent.entities ?? []).length > 0) return false
          if (record.intent.indexes[0] !== profile.index || record.intent.sourcetypes?.[0] !== profile.sourcetype) {
            return false
          }
          const window = record.window
          return (
            window !== undefined &&
            Date.parse(window.earliest) <= peak.startMs &&
            peak.startMs < Date.parse(window.latest)
          )
        })
        leads.push({
          concept: profile.concept,
          start: new Date(peak.startMs).toISOString(),
          count: peak.count,
          ratioToMedian: peak.ratioToMedian,
          // The window to look in is the period itself, stated whole so nothing
          // is left to combine. A wider window ranks the period's actors among
          // the ordinary activity of the days around it.
          rangeSeconds: profile.spanSeconds,
          offsetSeconds: Math.max(
            0,
            Math.floor((profile.estateLatestMs - peak.startMs) / 1000) - profile.spanSeconds,
          ),
          covered,
        })
      }
    }
    return leads
  }

  /**
   * Entities that stand out on a dimension the brief claims and that no search
   * of the hunt was aimed at: a lead for the planner, strongest first. Advice,
   * not a rule: it never blocks a conclusion. Whitelisted entities are left out,
   * since the hunt does not investigate those by itself, and so is a row the
   * planner cannot name: only a candidate entity can be searched for.
   */
  #uninvestigatedOutliers(hypotheses: readonly HuntingHypothesis[], isCandidate: (entityId: string) => boolean): string[] {
    const claimed = new Set(hypotheses.flatMap((hypothesis) => hypothesis.behavior.claimedDimensions ?? []))
    // A search that did not run was aimed at nothing.
    const aimedAt = new Set(
      this.queryLedger
        .all()
        .filter((record) => record.stage !== "DISCOVERY" && (record.executionStatus === "ok" || record.executionStatus === "rewritten"))
        .flatMap((record) => [...(record.intent.entities ?? []).map((entity) => `${entity.field}:${entity.value}`), ...(record.intent.terms ?? []).map((term) => `${term.origin}:${term.value}`)]),
    )
    const strongest = new Map<string, number>()
    for (const observation of this.#observations) {
      if (!claimed.has(observation.dimension)) continue
      const id = `${observation.field}:${observation.value}`
      if (aimedAt.has(id) || !isCandidate(id) || this.#labelOf({ id, field: observation.field, value: observation.value }) !== undefined) continue
      strongest.set(id, Math.max(strongest.get(id) ?? 0, observation.ratioToMedian))
    }
    if (strongest.size === 0) return []
    const ranked = [...strongest].sort((left, right) => right[1] - left[1])
    return [
      `${ranked.length} entit${ranked.length === 1 ? "y stands" : "ies stand"} out on a claimed dimension and no search has been aimed at ${ranked.length === 1 ? "it" : "them"} yet: ` +
        `${ranked.slice(0, 3).map(([id, ratio]) => `${id} (${ratio} times the median)`).join(", ")}${ranked.length > 3 ? `, and ${ranked.length - 3} more` : ""}. ` +
        `Describe or read the strongest before concluding.`,
    ]
  }

  /** What the hunt has been pointed at and has not looked at yet, as the planner reads it. */
  #openLeads(): string[] {
    return this.#activityLeads()
      .filter((lead) => !lead.covered)
      .map(
        (lead) =>
          `${lead.concept}: ${lead.count} event(s) on ${lead.start.slice(0, 10)}, ${lead.ratioToMedian} times the median ` +
          `of the other periods, and no aggregate over the whole population has covered that period yet ` +
          `(RUN_AGGREGATE_SEARCH with one groupBy field, "desiredTimeRangeSeconds": ${lead.rangeSeconds} and ` +
          `"windowEndOffsetSeconds": ${lead.offsetSeconds})`,
      )
  }

  #mappingResult(
    hypothesis: HuntingHypothesis,
    knowledge: EnterpriseKnowledge,
    profile: SplunkEnvironmentProfile,
    reconciled: ReconciledEnvironment,
  ): TelemetryMappingResult {
    return this.mapper.map(hypothesis, knowledge, profile, reconciled)
  }

  /**
   * §9: the mapping as the PLANNER sees it.
   *
   * `executable` comes from the reconciliation record when one exists — §17 of
   * TH6C makes the engine the single authority on whether a subject may be named
   * in a query — and falls back to the mapper's own verdict only when
   * reconciliation has nothing to say about that field.
   */
  #conceptMappings(
    result: TelemetryMappingResult,
    reconciled: ReconciledEnvironment,
  ): readonly PlannerConceptMapping[] {
    // WHICH SOURCES ARE SHOWN IN FULL. An estate may hold hundreds of
    // sourcetypes; a prompt cannot hold every field list. A source is shown
    // with its fields when a named concept claimed it, when the hunt has
    // opened or searched it, or when it ranks among the few whose own names
    // share the most words with the brief. The rest are listed by name with a
    // count of what is hidden, and are opened by naming them.
    const shown = new Set(this.#openedSources)
    const estate = result.mappings.filter((mapping) => mapping.concept === mapping.sourcetype)
    const ranked = estate
      .map((mapping) => ({ concept: mapping.concept, score: sourceRelevance(this.#briefWords, { name: mapping.concept, fields: Object.values(mapping.fieldMapping) }) }))
      .sort((left, right) => right.score - left.score || left.concept.localeCompare(right.concept))
    for (const entry of ranked.slice(0, MAX_SHOWN_SOURCES)) shown.add(entry.concept)
    const samples = new Map(reconciled.profile.fields.map((field) => [`${field.sourcetype}\u0000${field.name}`, field.sampleValues]))

    return result.mappings.map((mapping) => {
      const firstField = Object.values(mapping.fieldMapping)[0]
      const record = reconciled.fields.find((field) => field.name === firstField)
      const fields = [...new Set(Object.values(mapping.fieldMapping))]
      const hidden = mapping.concept === mapping.sourcetype && !shown.has(mapping.concept)
      const kinds: Record<string, string[]> = {}
      for (const field of hidden ? [] : fields) {
        const kind = fieldKind(samples.get(`${mapping.sourcetype ?? ""}\u0000${field}`) ?? [])
        if (kind !== undefined && kind !== "number" && kind !== "time") (kinds[kind] ??= []).push(field)
      }
      return {
        concept: mapping.concept,
        index: mapping.index,
        ...(mapping.sourcetype !== undefined ? { sourcetype: mapping.sourcetype } : {}),
        ...(Object.keys(kinds).length === 0 ? {} : { kinds }),
        ...(hidden ? { fieldsHidden: fields.length } : {}),
        usableFields: hidden ? [] : Object.values(mapping.fieldMapping),
        verification: mapping.verification,
        executable: record?.executionAllowed ?? mapping.verification !== "absent",
        notes: [
          ...(mapping.disagreements ?? []).map((disagreement) => disagreement.reason),
          ...(record !== undefined && !record.executionAllowed
            ? [`not executable: ${record.state} (TH6C §11)`]
            : []),
        ],
      }
    })
  }

  // ── deterministic helpers ─────────────────────────────────────────────────

  /**
   * §29/§36: call the planner exactly once, with a timeout and a signal.
   *
   * `Promise.race` deliberately does NOT cancel the losing branch — a planner is
   * responsible for honouring its own `AbortSignal`, which is why `nextAction`
   * takes one. What the race guarantees is that the CONTROLLER is never blocked
   * past its timeout, which is the property §36 needs to hold.
   */
  async #callPlanner(state: PlannerHuntState, signal: AbortSignal): Promise<PlannerOutcome> {
    const started = Date.now()
    if (signal.aborted) return { status: "cancelled", elapsedMs: 0 }
    let timer: ReturnType<typeof setTimeout> | undefined
    const timeout = new Promise<PlannerOutcome>((resolve) => {
      timer = setTimeout(() => {
        resolve({
          status: "timeout",
          detail: `planner exceeded ${this.#plannerTimeoutMs}ms`,
          elapsedMs: Date.now() - started,
        })
      }, this.#plannerTimeoutMs)
    })
    try {
      const outcome = await Promise.race([this.#planner.nextAction(state, signal), timeout])
      return { ...outcome, elapsedMs: outcome.elapsedMs > 0 ? outcome.elapsedMs : Date.now() - started }
    } catch (error) {
      // §29: an untyped throw is a provider failure, never a synthesised action.
      return {
        status: "provider-error",
        detail: error instanceof Error ? error.message : String(error),
        elapsedMs: Date.now() - started,
      }
    } finally {
      if (timer !== undefined) clearTimeout(timer)
    }
  }

  /**
   * §11/§18 (TH6C): clamp a requested window to what the environment permits.
   *
   * The planner's number is an INPUT to this function, never its result. A
   * planner that asks for 90 days against a 30-day bound gets 30 days, and the
   * ledger records the window that actually ran.
   */
  #clampTimeRange(requested: number, reconciled: ReconciledEnvironment): number {
    const bounds = [requested, this.#queryBudget.maxLookbackSeconds, this.#defaultLookbackSeconds]
    if (reconciled.planningBoundSeconds !== undefined) bounds.push(reconciled.planningBoundSeconds)
    return Math.max(60, Math.min(...bounds))
  }

  #reconcile(
    knowledge: EnterpriseKnowledge,
    profile: SplunkEnvironmentProfile,
    knowledgeAvailability: KnowledgeAvailability,
    evidenceAvailability: EvidenceAvailability,
  ): ReconciledEnvironment {
    // The engine is pure and writes nothing; the caller owns the write. This is
    // that caller. Filing the drafts here is what makes the snapshot's
    // `reconciliationRecordIds` non-empty — the ledger used to be appended to
    // nowhere, so every outcome named zero records and `sources.reconciliation`
    // claimed a reading that did not exist.
    //
    // Every reconcile in one run shares `snap-${snapshots.length}` deliberately:
    // only ONE environment snapshot is written per run, at the end, and the
    // intermediate reconciliations (after VERIFY_TELEMETRY) are observations
    // that led to it. The second RUN gets a different id because the snapshot
    // count has advanced.
    const result = this.reconciliation.reconcile({
      knowledge,
      profile,
      knowledgeAvailability,
      evidenceAvailability,
      snapshotId: `snap-${this.snapshots.length}`,
    })
    const snapshotId = result.environment.snapshotId
    for (const draft of result.drafts) {
      this.reconciliationLedger.record(snapshotId, draft)
    }
    this.#currentReconciledSnapshotId = snapshotId
    return result.environment
  }

  /** §17/§1: a bounded retrieval, recorded whichever way it goes. */
  async #retrieveFields(
    hypothesisId: string,
    subject: string,
  ): Promise<{ value: readonly FieldKnowledge[]; recordId: string }> {
    return this.#retrieve(
      hypothesisId,
      "fields",
      { operation: "fields", subject },
      () => this.#knowledge.lookupFields(subject),
      (value) => value.length,
      [],
    )
  }

  async #retrieveDataModels(
    hypothesisId: string,
    subject: string,
  ): Promise<{ value: readonly DataModelKnowledge[]; recordId: string }> {
    return this.#retrieve(
      hypothesisId,
      "data-models",
      { operation: "data-models", subject },
      () => this.#knowledge.lookupDataModels(subject),
      (value) => value.length,
      [],
    )
  }

  async #retrieve<T>(
    hypothesisId: string,
    operation: KnowledgeOperation,
    request: KnowledgeRequest,
    run: () => Promise<T>,
    count: (value: T) => number,
    fallback: T,
  ): Promise<{ value: T; recordId: string }> {
    try {
      const value = await run()

      // §24: name the cancellation BEFORE the knowledge availability is derived.
      // A cancelled lookup recorded as `provider-error` would make a live plane
      // look dead, and §22's whole point is that an outage and a gap are
      // different findings. Throwing here means the run's outer handler — not
      // this function's catch — decides what a cancellation is.
      if (this.#signal.aborted) {
        throw new HuntCancelledError(`the ${operation} lookup was cancelled after the provider was called (§24)`)
      }

      const found = count(value)
      return {
        value,
        recordId: this.knowledgeLedger.record(
          draft(
            operation,
            hypothesisId,
            request,
            found > 0 ? "success" : "not-found",
            this.#knowledge.sourceId,
            found,
          ),
        ),
      }
    } catch (error) {
      // §24: an abort is not a provider fault. Re-thrown so it reaches the
      // run's handler, which terminates the hunt as `cancelled` rather than
      // recording a knowledge outage the environment never had.
      if (error instanceof HuntCancelledError || isAbortError(error)) throw error

      // §17 (TH6B): a knowledge FAILURE resolves to EMPTY and is recorded. It
      // never becomes a negative finding — absence of knowledge is not evidence
      // of absence.
      return {
        value: fallback,
        recordId: this.knowledgeLedger.record(
          draft(
            operation,
            hypothesisId,
            request,
            "provider-error",
            this.#knowledge.sourceId,
            0,
            error instanceof Error ? error.message : String(error),
          ),
        ),
      }
    }
  }

  /**
   * §1: load the knowledge plane, then derive availability from THE LEDGER.
   *
   * Deriving from records captured locally is the point: a provider that never
   * sets `hypothesisId` looks perfectly healthy to a `forHypothesis` query, and
   * reporting `available` for a dead plane is the exact defect this replaces.
   * `not-found` counts as ANSWERED — a lookup that succeeded and found nothing
   * has answered.
   */
  async #loadKnowledge(hypothesis: HuntingHypothesis): Promise<LoadedKnowledge> {
    const concepts = hypothesis.requiredTelemetry
    const recordIds: string[] = []

    const telemetry = await this.#retrieve(
      hypothesis.id,
      "telemetry",
      { operation: "telemetry", concepts },
      () => this.#knowledge.lookupTelemetry(concepts),
      (value) => value.indexes.length + value.sourcetypes.length,
      { indexes: [], sourcetypes: [] },
    )
    recordIds.push(telemetry.recordId)
    const guidelines = await this.#retrieve(
      hypothesis.id,
      "guidelines",
      { operation: "guidelines" },
      () => this.#knowledge.lookupSearchGuidelines(),
      (value) => value.length,
      [],
    )
    recordIds.push(guidelines.recordId)
    const detections = await this.#retrieve(
      hypothesis.id,
      "detections",
      { operation: "detections", concepts },
      () => this.#knowledge.lookupExistingDetections(concepts),
      (value) => value.length,
      [],
    )
    recordIds.push(detections.recordId)

    const telemetryValue = telemetry.value as unknown as {
      indexes?: readonly EnterpriseKnowledge["indexes"][number][]
      sourcetypes?: readonly EnterpriseKnowledge["sourcetypes"][number][]
      fields?: readonly FieldKnowledge[]
      dataModels?: readonly DataModelKnowledge[]
    }
    const availability = deriveAvailability(recordIds, this.knowledgeLedger)
    const detectionsFailed = this.knowledgeLedger
      .all()
      .some((record) => record.id === detections.recordId && isFailure(record.status))

    const knowledge: EnterpriseKnowledge = {
      indexes: telemetryValue.indexes ?? [],
      sourcetypes: telemetryValue.sourcetypes ?? [],
      fields: telemetryValue.fields ?? [],
      dataModels: telemetryValue.dataModels ?? [],
      guidelines: guidelines.value as readonly SearchGuideline[],
      existingDetections:
        detections.value as unknown as EnterpriseKnowledge["existingDetections"],
      sourceId: this.#knowledge.sourceId,
      retrievedAt: this.#timestamp(),
      availability,
      ...(detectionsFailed ? { existingDetectionsUnavailable: true } : {}),
    }
    this.#currentKnowledge = knowledge

    return {
      knowledge,
      availability,
      recordIds,
      factCount:
        (telemetryValue.indexes?.length ?? 0) +
        (telemetryValue.sourcetypes?.length ?? 0) +
        (telemetryValue.fields?.length ?? 0) +
        (telemetryValue.dataModels?.length ?? 0),
    }
  }

  /**
   * §17: profile the live environment.
   *
   * Every call is individually guarded, because availability is per-OPERATION,
   * not per-plane: discovering indexes but failing to profile one sourcetype is
   * `partial`, and a partial evidence plane still hunts.
   */
  async #profileEnvironment(
    knowledge: EnterpriseKnowledge,
  ): Promise<{ profile: SplunkEnvironmentProfile; availability: EvidenceAvailability }> {
    // The initial profile and a later VERIFY_TELEMETRY action are distinct
    // executions. The turn number makes their receipt keys stable on replay
    // without incorrectly treating a deliberate re-profile as a duplicate.
    const profileCycle = this.#budget.turnsUsed
    const safely = async <T>(
      request: ThreatHuntSearchRequest,
      run: () => Promise<T>,
      fallback: T,
    ): Promise<{ value: T; ok: boolean }> => {
      const authorization = await this.#authorizeSearch(request)
      if (authorization.kind === "denied") return { value: fallback, ok: false }
      try {
        const value = await run()
        this.#completeSearch(authorization, "completed")
        return { value, ok: true }
      } catch {
        this.#completeSearch(authorization, "failed")
        return { value: fallback, ok: false }
      }
    }

    const indexes = await safely<readonly LiveIndex[]>(
      {
        runId: this.#currentHuntId,
        stepId: `profile-${profileCycle}-indexes`,
        operation: "metadata",
        indexes: ["*"],
        remainingSearches: this.#budget.remaining().totalQueriesRemaining,
        reason: "discover live Splunk indexes",
      },
      () => this.#splunk.discoverIndexes(),
      [],
    )
    const sourcetypes = await safely<readonly LiveSourcetype[]>(
      {
        runId: this.#currentHuntId,
        stepId: `profile-${profileCycle}-sourcetypes`,
        operation: "metadata",
        indexes: ["*"],
        remainingSearches: this.#budget.remaining().totalQueriesRemaining,
        reason: "discover live Splunk sourcetypes",
      },
      () => this.#splunk.discoverSourcetypes(),
      [],
    )

    // §24: profiling is the phase most likely to be mid-flight when an operator
    // gives up — it is one discovery call per sourcetype against the search
    // head. The checks are here rather than in `safely` because `safely` maps
    // EVERY throw to `ok: false`, which is right for a provider fault and wrong
    // for an abort: a cancelled profile swallowed as a failed one would report
    // the environment as `unavailable` and drive §22's "we could not look"
    // termination for what was really "we stopped looking".
    if (this.#signal.aborted) {
      throw new HuntCancelledError("the environment profile was cancelled during discovery (§24)")
    }

    // One profile per sourcetype, as many in flight as the query budget allows:
    // the same ceiling the transport enforces on searches. Results keep the
    // discovery order, so the profile does not depend on which read ended first.
    let fieldFailures = 0
    const bySourcetype: (readonly FieldProfile[])[] = sourcetypes.value.map(() => [])
    let nextSourcetype = 0
    const profileNext = async (): Promise<void> => {
      for (;;) {
        // Not a skip: a cancelled run must not keep profiling the remaining
        // sourcetypes one discovery call at a time.
        if (this.#signal.aborted) {
          throw new HuntCancelledError("the environment profile was cancelled during field profiling (§24)")
        }
        const profileIndex = nextSourcetype
        const sourcetype = sourcetypes.value[profileIndex]
        if (sourcetype === undefined) return
        nextSourcetype += 1
        const cacheKey = `${sourcetype.index}/${sourcetype.name}`
        const cached = this.#fieldProfiles.get(cacheKey)
        if (cached !== undefined && this.#now().getTime() - cached.readAt < FIELD_PROFILE_TTL_MS) {
          bySourcetype[profileIndex] = cached.fields
          continue
        }
        const profiled = await safely<readonly FieldProfile[]>(
          {
            runId: this.#currentHuntId,
            stepId: `profile-${profileCycle}-fields-${profileIndex}`,
            operation: "metadata",
            indexes: [sourcetype.index],
            sourcetypes: [sourcetype.name],
            remainingSearches: this.#budget.remaining().totalQueriesRemaining,
            reason: `profile fields for ${sourcetype.index}/${sourcetype.name}`,
          },
          () => this.#splunk.profileFields(sourcetype.name, sourcetype.index),
          [],
        )
        if (!profiled.ok) fieldFailures += 1
        // Only a successful read is kept: a failed one must be tried again.
        else this.#fieldProfiles.set(cacheKey, { readAt: this.#now().getTime(), fields: profiled.value })
        bySourcetype[profileIndex] = profiled.value
      }
    }
    const lanes = Math.max(1, Math.min(this.#queryBudget.maxConcurrentSearches, sourcetypes.value.length))
    await Promise.all(Array.from({ length: lanes }, profileNext))
    const fields: FieldProfile[] = bySourcetype.flat()

    const availability: EvidenceAvailability =
      !indexes.ok || !sourcetypes.ok ? "unavailable" : fieldFailures > 0 ? "partial" : "available"

    const profile: SplunkEnvironmentProfile = {
      indexes: indexes.value,
      sourcetypes: sourcetypes.value,
      fields,
      dataModels: knowledge.dataModels,
      // TW-01: the domain comes from the provider that read the extents — see
      // `estateWindowField`. Without it every window in an autonomous hunt is
      // anchored to wall-clock now.
      ...estateWindowField(this.#splunk),
      guidelines: knowledge.guidelines,
      disagreements: [],
      lastVerifiedAt: this.#timestamp(),
    }
    this.#currentProfile = profile
    return { profile, availability }
  }

  async #authorizeSearch(
    request: ThreatHuntSearchRequest,
  ): Promise<ThreatHuntSearchAuthorization> {
    if (this.#actionExecutor === undefined) {
      return {
        kind: "allowed",
        requestDigest: "legacy-controller-path",
        decision: { kind: "allow", reason: "no action executor configured" },
        facts: {
          toolName: "legacy-controller-path",
          readOnly: request.operation !== "evidence",
          resources: [],
        },
      }
    }
    return this.#actionExecutor.authorize(request)
  }

  #completeSearch(
    authorization: Extract<ThreatHuntSearchAuthorization, { kind: "allowed" }>,
    outcome: "completed" | "failed",
  ): void {
    this.#actionExecutor?.completeExecution?.(authorization.requestDigest, outcome)
  }

  /** §25/§26: the records the snapshot will reference, from this snapshot's shard. */
  #fileReconciliations(
    hypothesis: HuntingHypothesis,
    snapshotId: string,
  ): readonly string[] {
    void hypothesis
    return this.reconciliationLedger
      .forSnapshot(snapshotId)
      .map((record: ReconciliationRecord) => record.id)
  }

  #recordFailedCall(input: {
    huntId: string
    turn: number
    allowed: readonly HuntActionType[]
    relevance: string
    outcome: PlannerOutcome
  }): string {
    return this.plannerLedger.record({
      huntId: input.huntId,
      plannerTurn: input.turn,
      stateSnapshotId: this.#currentReconciledSnapshotId,
      allowedActions: input.allowed,
      allowListReason: input.relevance,
      plannerCall: {
        status: input.outcome.status,
        elapsedMs: input.outcome.elapsedMs,
        failure: failureDetail(input.outcome),
      },
      validation: { accepted: false, violations: [] },
      execution: execution(
        "not-executed",
        // The reason is what an operator needs to tell a flaky provider from a
        // model that cannot follow the contract; clipped, it is one trace line.
        `planner call did not return an action (${input.outcome.status}${
          "detail" in input.outcome ? `: ${input.outcome.detail.slice(0, 160)}` : ""
        })`,
      ),
      materialProgress: false,
      progressDetail: "",
      repetitionCount: 0,
    })
  }

  /**
   * Record a turn whose action was refused.
   *
   * `action` is the RAW decoded payload, not a `HuntAction`. That is not a
   * widening for convenience — it is the correction of a type that lied. This
   * method is called from two places, and only one of them has a validated
   * action:
   *
   *   - shape validation failed, so by definition there is no `HuntAction`
   *   - transition validation failed, so there IS one
   *
   * Declaring `HuntAction` let a raw payload pass through a type it never
   * satisfied, and `actionFingerprint(action)` then crashed on a model response
   * whose `concepts` was a string instead of an array — killing the process
   * inside the very path that exists to contain a malformed payload. A ledger
   * entry about a REFUSED action must be recordable for an action that is not
   * yet an action; that is what makes the refusal reviewable at all.
   */
  #recordInvalid(input: {
    huntId: string
    turn: number
    allowed: readonly HuntActionType[]
    relevance: string
    /** The decoded payload as it arrived. May not be a valid action. */
    action: unknown
    violations: readonly Violation[]
    elapsedMs: number
    streak: number
    rejectedConclusion?: { conclusion: HuntConclusion; reason: string }
  }): string {
    // Read the two fields the ledger carries, defensively. A payload can be a
    // string, an array, or an object missing both — and every one of those is
    // reachable here, because this is where the model's output lands when it is
    // not an action.
    const record = isRecordValue(input.action) ? input.action : {}
    const type = typeof record["type"] === "string" ? record["type"] : "(no type)"
    const reason = typeof record["reason"] === "string" ? record["reason"] : ""
    return this.plannerLedger.record({
      huntId: input.huntId,
      plannerTurn: input.turn,
      stateSnapshotId: this.#currentReconciledSnapshotId,
      allowedActions: input.allowed,
      allowListReason: input.relevance,
      plannerCall: { status: "ok", elapsedMs: input.elapsedMs },
      chosenAction: {
        type: type as HuntActionType,
        reason,
        fingerprint: actionFingerprint(input.action),
      },
      validation: {
        accepted: false,
        violations: input.violations,
        ...(input.rejectedConclusion !== undefined
          ? { rejectedConclusion: input.rejectedConclusion }
          : {}),
      },
      execution: execution(
        "refused",
        `invalid action (${input.streak}/${this.#budget.limit.maxInvalidActions}): ${input.violations
          .map((violation) => violation.code)
          .join(", ")}`,
      ),
      materialProgress: false,
      progressDetail: "",
      repetitionCount: 0,
    })
  }

  /** Set immediately before the loop, so failure records carry the real id. */
  #currentReconciledSnapshotId = "snap-0"

  #markTermination(recordId: string, reason: TerminationReason): void {
    this.plannerLedger.setTerminationImpact(recordId, reason)
  }

  #supportingEvidence(hypothesisId: string): number {
    return this.evidenceLedger
      .forHypothesis(hypothesisId)
      .filter((entry) => entry.stance === "supporting").length
  }

  #facts(
    hypotheses: readonly HuntingHypothesis[],
    candidateEntities: ReadonlyMap<string, CandidateEntity>,
  ): Facts {
    return {
      hypothesisStatements: hypotheses.map(
        (hypothesis) => `${hypothesis.id}:${hypothesis.status}:${hypothesis.statement}`,
      ),
      evidenceEntries: this.evidenceLedger.all().length,
      candidateEntities: candidateEntities.size,
      knowledgeFacts:
        this.#currentKnowledge.fields.length +
        this.#currentKnowledge.indexes.length +
        this.#currentKnowledge.sourcetypes.length,
    }
  }

  /**
   * §21: settle the final status from evidence and availability.
   *
   * Runs on EVERY exit path, including the ones where the planner never
   * concluded — a hunt that ran out of budget while its evidence supported the
   * hypothesis should report `supported`, and a hunt that could not see the
   * environment reports `inconclusive` however the evidence looked. Neither
   * answer is the planner's to give.
   */
  #settleStatus(
    hypotheses: HuntingHypothesis[],
    transitions: HypothesisTransition[],
    termination: TerminationReason,
    context: {
      evidenceAvailability: EvidenceAvailability
      assessment?: HypothesisAssessment
      settledConclusion?: HuntConclusion
    },
  ): "open" | "supported" | "refuted" | "inconclusive" | "insufficient-environment" {
    const current = hypotheses[0]!
    // §24: a cancelled run has no verdict, and the prologue's cancellation path
    // has no readings either — it reports both planes `unavailable` because
    // nobody asked them. Settling that as `insufficient-environment` would
    // report an unreadable estate when what happened is that the operator
    // stopped the hunt. `open` is the status the hypothesis actually has.
    if (termination === "cancelled") return "open"
    // §32: an explicit `insufficient-environment` conclusion outlives the status
    // collapse. `HypothesisStatus` has no such member, so the hypothesis reads
    // `inconclusive`; but the hunt's FINDING was about the environment, and that
    // is the part an operator acts on.
    if (context.settledConclusion === "insufficient-environment") return "insufficient-environment"
    if (current.status !== "open") return current.status
    if (termination === "environment-unavailable") return "insufficient-environment"
    if (context.evidenceAvailability === "unavailable") return "insufficient-environment"

    const verdict = context.assessment?.verdict
    if (verdict === undefined || verdict === "needs-more-evidence") return "inconclusive"
    const status: "supported" | "refuted" | "inconclusive" =
      verdict === "supported" ? "supported" : verdict === "refuted" ? "refuted" : "inconclusive"

    const index = hypotheses.indexOf(current)
    try {
      const result = transition(
        current,
        status,
        "hunt-exit",
        "deterministic settlement at loop exit (§21: the planner does not arbitrate environment truth)",
        "derived",
      )
      hypotheses[index] = result.hypothesis
      transitions.push(result.transition)
    } catch {
      // Already settled by another path; the recorded status stands.
    }
    return status
  }

  #timestamp(): string {
    return this.#now().toISOString()
  }
}

// ── internal shapes ─────────────────────────────────────────────────────────

interface LoadedKnowledge {
  knowledge: EnterpriseKnowledge
  availability: KnowledgeAvailability
  recordIds: readonly string[]
  factCount: number
}

interface CandidateEntity {
  id: string
  field: string
  value: string
  count: number
  /** §19: the entity's standing in its own field's distribution, when computed. */
  standing?: ObservedEntity["standing"]
  /** The filter that standing was measured inside; absent when it is among every entity of the field. */
  within?: string
  /** Its other numbers from a profile aggregate. */
  measures?: Readonly<Record<string, number | string>>
  /** Where a value the hunt started from came from (an approved observable set). */
  seed?: string
}

interface Facts {
  hypothesisStatements: readonly string[]
  evidenceEntries: number
  candidateEntities: number
  knowledgeFacts: number
}

interface AppliedAction {
  summary: string
  outcomeLine: string
  execution: PlannerLedgerEntry["execution"]
  fingerprint: string
  hypothesisId?: string
  assessment?: HypothesisAssessment
}

/**
 * The mutable environment view a turn operates on.
 *
 * Passed explicitly rather than reached through `this` because `VERIFY_TELEMETRY`
 * legitimately REPLACES the reconciled environment mid-hunt, and a field on the
 * controller would make "which environment did this action see?" a question
 * about when the read happened rather than about the turn. `resolve` is the one
 * writer.
 */
interface ApplyContext {
  action: HuntAction
  hypotheses: HuntingHypothesis[]
  transitions: HypothesisTransition[]
  priorStatements: Map<string, string[]>
  candidateEntities: Map<string, CandidateEntity>
  knowledge: EnterpriseKnowledge
  profile: SplunkEnvironmentProfile
  reconciled: ReconciledEnvironment
  lastAssessment: HypothesisAssessment | undefined
  /**
   * §32: the conclusion the planner actually chose, when it concluded.
   *
   * The hypothesis STATUS collapses `insufficient-environment` into
   * `inconclusive` (`HypothesisStatus` has no such member, and this task does
   * not widen the frozen TH6 hypothesis type), but the OUTCOME must not: the two
   * conclusions are different findings, and the planner already had to pick
   * between them. Recording the choice here is what lets the exit status report
   * which one it was.
   */
  settledConclusion?: HuntConclusion
  resolve: (next: {
    knowledge: EnterpriseKnowledge
    profile: SplunkEnvironmentProfile
    reconciled: ReconciledEnvironment
  }) => void
}

// ── module helpers ──────────────────────────────────────────────────────────

/**
 * Whether a decoded planner payload is an object at all.
 *
 * The controller reads two fields off a payload it has already REFUSED, so it
 * cannot assume either exists: the payload may be a bare string, an array, or
 * `null`. This is the narrowing those reads need, and it is deliberately local
 * rather than imported — the validator's copy is private to its own trust
 * boundary, and a shared guard would couple two files that must be able to
 * change independently.
 */
/** Raw events an evidence search projects: the concept's roles first, then the fullest fields. */
const MAX_EVIDENCE_FIELDS = 24
/** How many of the estate's own sources are shown with their fields before any is opened. */
const MAX_SHOWN_SOURCES = 6
/** A window holding this share of a size that ran out of time is not tried. */
const TOO_LARGE_MARGIN = 0.8
/**
 * Makes the leading values of described fields candidate entities, which the
 * planner may then narrow to or leave out. Only fields this telemetry carries
 * by name, and a bounded number. Returns how many were added.
 */
function offerLeadingValues(
  fields: readonly DescribedField[],
  ownFieldNames: ReadonlySet<string>,
  candidates: Map<string, CandidateEntity>,
): number {
  let added = 0
  for (const entry of fields) {
    if (!ownFieldNames.has(entry.field) || entry.field === INDEXED_SOURCETYPE_FIELD) continue
    for (const value of entry.top.slice(0, 3)) {
      const id = `${entry.field}:${value.value}`
      if (added >= MAX_DESCRIBED_ENTITIES || value.value === "" || value.value.length > MAX_SHOWN_VALUE || candidates.has(id)) continue
      candidates.set(id, { id, field: entry.field, value: value.value, count: value.count })
      added += 1
    }
  }
  return added
}

/** How many entities of one aggregate are looked up in the hunts before. */
const MAX_RECALLED_PER_SEARCH = 20
/** How many of the rarest values a rare aggregate checks against the window before. */
const MAX_RARE_VALUES = 20
/** How many of the latest matching events a preflight reads. */
const PREFLIGHT_SAMPLE = 100
/** How many fields a refusal names, most common first. */
const MAX_NAMED_SAMPLE_FIELDS = 12

/** The required fields no event of a sample carries. */
function missingFields(sample: readonly DescribedField[], required: readonly string[]): string[] {
  const carried = new Set(sample.filter((field) => field.events > 0).map((field) => field.field))
  return [...new Set(required)].filter((field) => !carried.has(field))
}

/** The refusal once a search for events carrying the fields found none in the whole window. */
function absentProblem(
  sample: readonly DescribedField[],
  missing: readonly string[],
  concept: string,
  window: { readonly earliest: string; readonly latest: string },
): string {
  const span = `${window.earliest.slice(0, 16)} to ${window.latest.slice(0, 16)}`
  return (
    `${missing.join(", ")} ${missing.length === 1 ? "is" : "are"} in no event of ${concept} this search matches from ${span}. ` +
    `The latest ones carry: ${carriedNames(sample)}. Measure a field they carry, or look in another window.`
  )
}

/** The fields a sample's events carry, most common first, as the planner is shown them. */
function carriedNames(sample: readonly DescribedField[]): string {
  const named = sample
    .filter((field) => field.events > 0 && field.field !== INDEXED_SOURCETYPE_FIELD && !PLATFORM_FIELDS.test(field.field))
    .sort((left, right) => right.events - left.events || left.field.localeCompare(right.field))
    .slice(0, MAX_NAMED_SAMPLE_FIELDS)
    .map((field) => `${field.field} (${field.events})`)
  return named.join(", ") || "no field"
}

/** Events in a sample: every event carries the field the sample adds. */
function sampleSize(fields: readonly DescribedField[]): number {
  return fields.reduce((most, field) => Math.max(most, field.events), 0)
}

/**
 * Why an aggregate is not worth running, from a sample of the events its
 * filters match: none matches at all. Exact, since the sample is the newest
 * matching events and holds none only when the window holds none.
 */
function noEventProblem(
  sample: readonly DescribedField[],
  concept: string,
  window: { readonly earliest: string; readonly latest: string },
): string | undefined {
  if (sampleSize(sample) > 0) return undefined
  const span = `${window.earliest.slice(0, 16)} to ${window.latest.slice(0, 16)}`
  return `no event of ${concept} matches this search's filters from ${span}: there is nothing to measure there. Check the values it narrows to, or look in another window.`
}

/** The planner sees the newest few describe results; older ones stay in the summary. */
const MAX_SHOWN_PROFILES = 3
const MAX_DESCRIBED_FIELDS = 30
const MAX_DESCRIBED_ENTITIES = 30
/** How many `isolated` whitelist rules one hunt checks, each with two searches of its own. */
const MAX_ISOLATION_CHECKS = 2
/** How many measured entities, and how many unmeasured ones, a planner turn is shown. Every entity stays nameable. */
const MAX_SHOWN_MEASURED = 40
/** Of those, how many are kept for entities measured only inside a filter. */
const MAX_SHOWN_MEASURED_INSIDE = 15
const MAX_SHOWN_UNMEASURED = 20

/**
 * The entities one planner turn is shown: the values the hunt started from,
 * then the measured ones, strongest ratio first, then leading values no
 * ranking has measured yet. A long hunt surfaces hundreds; the rest are counted,
 * stay valid ids, and are in the ledger.
 */
/**
 * The observations a planner turn is shown, in the order they were measured:
 * every followed value, the strongest rankings among every peer, and the
 * strongest made inside a filter, each kind with its own bound so a drill-down
 * does not crowd out the estate's outliers nor they it. A profile ranks
 * hundreds of groups on several measures; the ones on rows that are no
 * candidate entity cannot be acted on, and the weakest of the rest add length
 * without adding a lead. The ledger keeps them all.
 */
export function observationsShown<T extends { readonly field: string; readonly value: string; readonly linkedTo?: string; readonly within?: string; readonly ratioToMedian: number }>(
  all: readonly T[],
  isCandidate: (entityId: string) => boolean,
): T[] {
  const nameable = all.filter((observation) => observation.linkedTo !== undefined || isCandidate(`${observation.field}:${observation.value}`))
  const strongest = (inside: boolean, most: number): T[] =>
    nameable
      .filter((observation) => observation.linkedTo === undefined && (observation.within !== undefined) === inside)
      .sort((left, right) => right.ratioToMedian - left.ratioToMedian)
      .slice(0, most)
  const kept = new Set([...strongest(false, MAX_SHOWN_OBSERVATIONS.amongAll), ...strongest(true, MAX_SHOWN_OBSERVATIONS.insideFilter)])
  return nameable.filter((observation) => observation.linkedTo !== undefined || kept.has(observation))
}
const MAX_SHOWN_OBSERVATIONS = { amongAll: 40, insideFilter: 20 } as const

export function shownEntities<T extends { readonly seed?: string; readonly count: number; readonly within?: string; readonly standing?: { readonly ratioToMedian?: number } }>(all: readonly T[]): T[] {
  const seeds = all.filter((entity) => entity.seed !== undefined)
  // Measured among all their peers before measured inside a filter: the second kind is strong only within
  // what was filtered. Each kind has room of its own, so a drill-down's entities are shown beside the estate's.
  const measured = strongestOfEachKind(
    all.filter((entity) => entity.seed === undefined && entity.standing !== undefined).map((entity) => ({ entity, within: entity.within, count: entity.count, ratioToMedian: entity.standing?.ratioToMedian })),
    MAX_SHOWN_MEASURED,
    MAX_SHOWN_MEASURED_INSIDE,
  ).map((entry) => entry.entity)
  const unmeasured = all.filter((entity) => entity.seed === undefined && entity.standing === undefined)
  return [...seeds, ...measured, ...unmeasured.slice(0, MAX_SHOWN_UNMEASURED)]
}
const MAX_PROFILED_ENTITIES = 25
/** A value longer than this is shown cut, and is not offered as an entity. */
const MAX_SHOWN_VALUE = 120

/** A hunt plan holds at most this many questions; a brief that asks for more is two hunts. */
const MAX_PLAN_QUESTIONS = 8
/** An entity with at least this share of a ranking dominates it. */
const DOMINANT_SHARE = 0.5

/** The planner is pointed at the heaviest few periods of a sourcetype, not at every one. */
const MAX_ACTIVITY_LEADS = 3

interface ActivityProfile {
  readonly concept: string
  readonly index: string
  readonly sourcetype?: string
  readonly buckets: ActivityBucket[]
  readonly spanSeconds: number
  readonly estateLatestMs: number
}

interface ActivityLead {
  readonly concept: string
  /** The start of the period, ISO 8601. */
  readonly start: string
  readonly count: number
  readonly ratioToMedian: number
  /** The window to look in: its width and how far before the estate's end it ends. */
  readonly rangeSeconds: number
  readonly offsetSeconds: number
  readonly covered: boolean
}

function estateSpanSeconds(profile: SplunkEnvironmentProfile): number | undefined {
  const estate = profile.estateWindow
  if (estate === undefined) return undefined
  const span = (Date.parse(estate.latest) - Date.parse(estate.earliest)) / 1000
  return Number.isFinite(span) && span > 0 ? Math.round(span) : undefined
}

function isRecordValue(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
}

function execution(
  status: PlannerLedgerEntry["execution"]["status"],
  detail: string,
  causedQueryRecordIds: readonly string[] = [],
  causedKnowledgeRecordIds: readonly string[] = [],
  causedEvidenceEntryIds: readonly string[] = [],
): PlannerLedgerEntry["execution"] {
  return { status, detail, causedQueryRecordIds, causedEvidenceEntryIds, causedKnowledgeRecordIds }
}

/** How long a field profile read in this run stands in for a new read. */
const FIELD_PROFILE_TTL_MS = 15 * 60 * 1000

function refused(fingerprint: string, hypothesisId: string, detail: string): AppliedAction {
  return {
    summary: detail,
    outcomeLine: detail,
    execution: execution("budget-refused", detail),
    fingerprint,
    hypothesisId,
  }
}

function recent(
  turn: number,
  summary: string,
  outcome: string,
): PlannerHuntState["recentActions"][number] {
  return { turn, type: "CONCLUDE_HUNT", summary, materialProgress: false, outcome }
}

/** How much of a refused action the planner is shown back. */
const MAX_REFUSED_ACTION_CHARS = 640

/**
 * A refused action as the planner reads it on its next turn: what it sent, and
 * why that did not run. The planner keeps no memory between calls, so a refusal
 * it is not shown is an action it sends again.
 */
function refusedAction(
  turn: number,
  action: unknown,
  violations: readonly Violation[],
  /** The types the entry may carry: the action's own once its shape is valid, else the turn's allowed ones. */
  known: readonly HuntActionType[],
): PlannerHuntState["recentActions"][number] {
  const record = isRecordValue(action) ? action : {}
  // The planner's own reason is the longest field and the one it needs least.
  const sent = JSON.stringify(isRecordValue(action) ? { ...record, reason: undefined } : action) ?? "nothing"
  return {
    turn,
    // An entry needs a type of the closed set; a reply that named none of them is quoted in the summary.
    type: known.find((type) => type === record["type"]) ?? "CONCLUDE_HUNT",
    summary: `REFUSED, not executed. You sent: ${sent.length > MAX_REFUSED_ACTION_CHARS ? `${sent.slice(0, MAX_REFUSED_ACTION_CHARS)}… (cut)` : sent}`,
    materialProgress: false,
    outcome: `refused: ${violations.map((violation) => violation.message).join(" ")}`,
  }
}

function failureDetail(outcome: PlannerOutcome): string {
  return "detail" in outcome ? outcome.detail : outcome.status
}

function draft(
  operation: KnowledgeOperation,
  hypothesisId: string,
  request: KnowledgeRequest,
  status: KnowledgeRetrievalDraft["status"],
  provider: string,
  factCount: number,
  failureMessage?: string,
): KnowledgeRetrievalDraft {
  return {
    hypothesisId,
    operation,
    provider,
    request,
    requestKey: requestKey(request),
    status,
    cacheHit: false,
    factIds: [],
    citations: [],
    factCount,
    ...(failureMessage !== undefined
      ? { failure: { category: "provider-error", recoverable: true, message: failureMessage } }
      : {}),
  }
}

function isFailure(status: string): boolean {
  return status === "provider-error" || status === "timeout" || status === "invalid"
}

/**
 * §1: availability from the records THIS batch produced.
 *
 * The distinction that matters is `not-found` versus a failure: a lookup that
 * SUCCEEDED and found nothing has answered, and only a transport failure or an
 * unparseable response degrades the plane.
 */
function deriveAvailability(
  recordIds: readonly string[],
  ledger: KnowledgeLedger,
): KnowledgeAvailability {
  const records = ledger.all().filter((record) => recordIds.includes(record.id))
  if (records.length === 0) return "available"
  const required = records.filter(
    (record) => record.operation === "telemetry" || record.operation === "detections",
  )
  if (required.some((record) => isFailure(record.status))) return "unavailable"
  return records.some((record) => isFailure(record.status)) ? "partial" : "available"
}

function mergeKnowledge(
  base: EnterpriseKnowledge,
  fields: readonly FieldKnowledge[],
  dataModels: readonly DataModelKnowledge[],
): EnterpriseKnowledge {
  const mergeBy = <T>(existing: readonly T[], incoming: readonly T[], key: (item: T) => string): T[] => {
    const merged = new Map(existing.map((item) => [key(item), item]))
    for (const item of incoming) merged.set(key(item), item)
    return [...merged.values()]
  }
  return {
    ...base,
    fields: mergeBy(base.fields, fields, (field) => `${field.of}.${field.name}`),
    dataModels: mergeBy(base.dataModels, dataModels, (model) => model.name),
  }
}

function blankKnowledge(): EnterpriseKnowledge {
  return {
    indexes: [],
    sourcetypes: [],
    fields: [],
    dataModels: [],
    guidelines: [],
    existingDetections: [],
    sourceId: "",
    retrievedAt: new Date().toISOString(),
  }
}

function blankProfile(): SplunkEnvironmentProfile {
  return {
    indexes: [],
    sourcetypes: [],
    fields: [],
    dataModels: [],
    guidelines: [],
    disagreements: [],
    lastVerifiedAt: new Date().toISOString(),
  }
}

function candidateFromRecord(record: QueryRecord): SPLCandidate {
  return {
    id: `spl-${record.intentId}`,
    intentId: record.intentId,
    spl: record.executedSPL ?? record.generatedSPL,
    // TW-01: replayed from the record, not re-resolved. This path rebuilds a
    // candidate purely so the detection builder can read the query it produced,
    // and resolving a fresh window here would attach a DIFFERENT interval to a
    // query that already ran — the record's own window is the only honest one.
    window: record.window,
    appliedGuidelines: [],
    usesDataModel: false,
    rationale: [],
  }
}

function countState(records: readonly ReconciliationRecord[], state: string): number {
  return records.filter((record) => record.state === state).length
}

function subjectsInState(records: readonly ReconciliationRecord[], state: string): string[] {
  return records.filter((record) => record.state === state).map((record) => record.subject)
}

function conclusionToStatus(conclusion: HuntConclusion): "supported" | "refuted" | "inconclusive" {
  switch (conclusion) {
    case "supported":
      return "supported"
    case "refuted":
      return "refuted"
    case "inconclusive":
    case "insufficient-environment":
      return "inconclusive"
  }
}

function stanceFor(verdict: HypothesisAssessment["verdict"]): EvidenceLedgerEntry["stance"] {
  return verdict === "supported" ? "supporting" : verdict === "refuted" ? "refuting" : "neutral"
}

function firstSentence(text: string): string {
  const trimmed = text.trim()
  const stop = trimmed.indexOf(". ")
  return stop === -1 ? trimmed : trimmed.slice(0, stop + 1)
}

function trim(actions: PlannerHuntState["recentActions"][number][]): void {
  if (actions.length > 8) actions.shift()
}

/**
 * §15: what counts as material change.
 *
 * The definition is deliberately NEGATIVE-first: a planner response is not
 * progress, a repeat query returning the same rows is not progress, and a
 * re-worded action is not progress. Only new facts are.
 */
function diffFacts(before: Facts, after: Facts): { material: boolean; detail: string } {
  const changes: string[] = []
  if (after.hypothesisStatements.join("|") !== before.hypothesisStatements.join("|")) {
    changes.push("hypothesis state changed")
  }
  if (after.evidenceEntries > before.evidenceEntries) {
    changes.push(`${after.evidenceEntries - before.evidenceEntries} new evidence entr(ies)`)
  }
  if (after.candidateEntities > before.candidateEntities) {
    changes.push(`${after.candidateEntities - before.candidateEntities} new candidate entit(ies)`)
  }
  if (after.knowledgeFacts > before.knowledgeFacts) {
    changes.push(`${after.knowledgeFacts - before.knowledgeFacts} new knowledge fact(s)`)
  }
  return { material: changes.length > 0, detail: changes.join("; ") }
}

export { MAX_PLANNER_STATE_BYTES } from "./planner-state.ts"
