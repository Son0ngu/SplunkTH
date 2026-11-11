/**
 * PEAK-01-04: the hunting program — the layer ABOVE the hunt.
 *
 * ── THE BOUNDARY RULE, WHICH IS THE WHOLE DESIGN ──────────────────────────
 *
 * This module reads the pipeline through its PUBLIC CONTRACTS and changes
 * nothing below it. It never builds SPL, never constructs a `GuardedSearch`,
 * never writes to a ledger, and never reads a pipeline internal. Every import
 * below is either a type or a read-only accessor on a runner that was handed in,
 * and `tests/threat-hunting/program/program-boundary.test.ts` source-scans this
 * directory against an allowlist so that "the layer above changed nothing below
 * it" is a checked fact rather than a promise.
 *
 * That is the same rule `ARCHITECTURE.md` already states for every other layer.
 * It is worth restating here because this layer is the first one that sits above
 * the RUNNER rather than beside it, and the temptation to reach in is new: the
 * ledgers this layer wants are right there on the orchestrator object.
 *
 * ── WHY THERE ARE TWO ADAPTERS AND NOT ONE ────────────────────────────────
 *
 * The two runners are not interchangeable and pretending otherwise would be the
 * first lie this layer told:
 *
 *   `HuntOrchestrator.run()` → `HuntResult`
 *       carries `mapping: TelemetryMappingResult`, which is the richest gap
 *       source in the repository — `unmappedConcepts` plus per-field
 *       disagreements. It carries NO termination reason and no evidence
 *       availability of its own.
 *
 *   `HuntController.run()` → `HuntOutcome`
 *       carries `termination`, `evidenceAvailability` and a five-value
 *       `finalStatus` directly, but computes NO mapping at all.
 *
 * So each adapter fills what its runner actually has and records what it does
 * not, in `GapSourceAvailability`. The bundle never claims a source it was not
 * given, which is what keeps "we could not look" from arriving as "we looked and
 * saw nothing" — the rule this repository is organised around.
 *
 * ── THE HONEST GAP: NEITHER RUNNER EXPOSES REDUCTION WARNINGS ─────────────
 *
 * `sources.reduction` is `false` on BOTH paths today, and that is a finding
 * rather than an oversight. `ReducedEvidence.warnings` is computed inside each
 * runner and then discarded: `HuntResult` carries no warnings, `HuntOutcome`
 * carries none, and the controller keeps only the message strings in a private
 * field it feeds to the planner. `EvidenceLedgerEntry` — the one public artifact
 * that survives — is a finding with a stance and deliberately has no warnings on
 * it.
 *
 * So the program cannot currently say whether any hunt's result was truncated.
 * Rather than defaulting that to "not truncated" — which would be the exact
 * collapse this layer exists to prevent — the adapter records
 * `sources.reduction: false` and the register reports it. The day a runner
 * exposes its warnings, that flag flips and the gap closes by itself, with no
 * change to the register.
 *
 * ── WHAT THIS LAYER CANNOT DO ─────────────────────────────────────────────
 *
 * It cannot approve a detection. `ApprovedDetection` is reachable only through
 * `recordDecision` with a reviewer marked `kind: "human"`, and this module names
 * no member of that path. It records proposals and decisions; it produces
 * neither. See `detection/review-decision.ts` — the boundary there is an
 * ABSENCE, and this layer is written so that the absence still holds from above.
 */

import { accumulateGaps } from "./gap-register.ts"
import { buildHuntReport } from "./hunt-report.ts"
import { deriveMetrics } from "./metrics.ts"
import { InMemoryHuntProgramStore } from "./store.ts"

import type { HuntProgramStore } from "./store.ts"
import type { HuntResult } from "../hunt-orchestrator.ts"
import type { HuntOutcome } from "../autonomy/hunt-controller.ts"
import type { ReconciliationLedger } from "../reconciliation/ledger.ts"
import type { EnvironmentSnapshot } from "../reconciliation/snapshot.ts"
import type { ThreatInput } from "../types/threat.ts"
import type {
  GapKind,
  GapRecord,
  HuntBacklogItem,
  HuntBacklogStatus,
  HuntExecution,
  HuntFinalStatus,
  HuntMetrics,
  HuntProposalSummary,
  HuntReport,
  HuntSource,
} from "../types/program.ts"

/**
 * PEAK-02's result, as a TYPE ONLY.
 *
 * The program layer must not be able to build a query, which is why
 * `program-boundary.test.ts` forbids it from reaching `query-guard`,
 * `spl-optimizer` and `telemetry-mapper`. `baseline/types.ts` is a different
 * kind of module — interfaces and one string union, importing nothing but other
 * types — so learning its shape adds no capability. A type-only import is what
 * makes that structural rather than a promise: the baseline ENGINE, which does
 * build queries, stays on the other side of the boundary and the caller passes
 * its result in.
 */
import type { BaselineRun } from "../baseline/types.ts"

// ── the runner contracts, narrowed ──────────────────────────────────────────

/**
 * The snapshot store, as this layer uses it.
 *
 * Structural rather than the class itself: the program needs to resolve one
 * snapshot by id and nothing else, and a narrower contract is a smaller thing to
 * keep true. `InMemorySnapshotStore` satisfies it without being named.
 */
export interface SnapshotLookup {
  get(id: string): EnvironmentSnapshot | undefined
}

/**
 * `HuntOrchestrator`, narrowed to what the program layer touches.
 *
 * Two read-only accessors and one method. The orchestrator has a dozen more
 * public members — every ledger, the guard, the optimizer — and none of them is
 * here, which is the boundary stated as a type rather than as a comment.
 */
export interface OrchestratorRunner {
  run(input: ThreatInput, options?: { maxRounds?: number }): Promise<HuntResult>
  readonly reconciliationLedger: ReconciliationLedger
  readonly snapshots: SnapshotLookup
}

/** `HuntController`, narrowed the same way. */
export interface ControllerRunner {
  run(input: ThreatInput, options?: { signal?: AbortSignal }): Promise<HuntOutcome>
  readonly reconciliationLedger: ReconciliationLedger
  readonly snapshots: SnapshotLookup
}

/**
 * Either runner, tagged.
 *
 * A discriminated union rather than a common interface, because the two runners
 * genuinely differ and the difference should be visible at the call site. A
 * single `run()` signature they both satisfied would have to erase the return
 * type, and the caller would then be trusting that the adapter picked the right
 * one rather than stating it.
 */
export type ProgramRunner =
  | { kind: "orchestrator"; runner: OrchestratorRunner }
  | { kind: "controller"; runner: ControllerRunner }

/**
 * What the runner cannot tell us, supplied by the caller.
 *
 * `startedAt` and `finishedAt` are required and are NOT defaulted to "now": the
 * runners record neither, and a program that stamped its own clock would be
 * dating the hunt by when the record was written rather than by when it ran —
 * which would make `firstSeenAt`/`lastSeenAt` in the register wrong in exactly
 * the case they matter, a program folding in hunts that ran earlier.
 */
export interface ExecutionContext {
  startedAt: string
  finishedAt: string
  /** Defaults to the hypothesis id, which the orchestrator does mint. */
  huntId?: string
  /** Set when the hunt was run from the backlog. */
  backlogItemId?: string
}

// ── the adapters ────────────────────────────────────────────────────────────

/**
 * `HuntResult` → `HuntExecution`.
 *
 * ── THE ONE DERIVATION THAT IS A JUDGEMENT ────────────────────────────────
 *
 * `HuntOrchestrator` has no `insufficient-environment` verdict. `AssessmentVerdict`
 * offers four values and none of them means "we could not look", so a hunt whose
 * mapper could not assemble enough telemetry to plan a query arrives as
 * `inconclusive` — indistinguishable from a hunt that looked and found the
 * evidence ambiguous.
 *
 * Those want opposite remedies, so this adapter splits them: a non-committal
 * verdict on a mapping that is NOT `sufficientForQueryPlanning` is
 * `insufficient-environment`, because that is what the mapper actually
 * established. A `supported` or `refuted` verdict is never re-read this way — a
 * hunt that reached a conclusion plainly did look.
 *
 * This is a judgement, stated here so a reader can disagree with it explicitly
 * rather than discovering it by surprise.
 */
export function executionFromResult(
  result: HuntResult,
  runner: OrchestratorRunner,
  context: ExecutionContext,
): HuntExecution {
  const snapshot = requireSnapshot(runner.snapshots, result.snapshotId, "HuntResult")
  const detection = result.detection

  return {
    huntId: context.huntId ?? result.hypothesis.id,
    ...(context.backlogItemId === undefined ? {} : { backlogItemId: context.backlogItemId }),
    objective: result.hypothesis.statement,
    startedAt: context.startedAt,
    finishedAt: context.finishedAt,
    finalStatus: finalStatusFromVerdict(result),
    // The orchestrator has no termination vocabulary: `HuntResult` carries no
    // reason because the orchestrator runs to its round budget or throws. This
    // says exactly that rather than borrowing a controller word, which would
    // imply a decision the orchestrator never made.
    termination: "run-completed",
    knowledgeAvailability: result.knowledgeAvailability,
    evidenceAvailability: snapshot.evidenceAvailability,
    snapshotId: result.snapshotId,
    ...(detection === undefined ? {} : { detection }),
    ...(detection === undefined ? {} : { overlap: detection.existingDetection }),
    mapping: result.mapping,
    // See the header: neither runner exposes these. Empty and declared absent is
    // the honest pair; empty and declared present would read as "not truncated".
    reductionWarnings: [],
    reconciliationRecords: runner.reconciliationLedger.forSnapshot(result.snapshotId),
    sources: {
      mapping: true,
      // Records, not reachability. An empty list is "nothing was reconciled",
      // and claiming the source was available would present that as a reading.
      reconciliation: runner.reconciliationLedger.forSnapshot(result.snapshotId).length > 0,
      overlap: detection !== undefined,
      reduction: false,
    },
  }
}

/**
 * `HuntOutcome` → `HuntExecution`.
 *
 * The easy one, and the asymmetry is the point: the controller already carries
 * `finalStatus` in exactly the five-value vocabulary the bundle uses, along with
 * `termination` and `evidenceAvailability`. Nothing has to be inferred, which is
 * why this adapter has no judgement in it at all.
 *
 * What it lacks is the mapping — the controller never builds a
 * `TelemetryMappingResult` — so `sources.mapping` is `false` and the register
 * reports the unmapped-concept reading as UNKNOWN for every controller-run hunt.
 */
export function executionFromOutcome(
  outcome: HuntOutcome,
  runner: ControllerRunner,
  context: ExecutionContext,
): HuntExecution {
  const snapshot = requireSnapshot(runner.snapshots, outcome.snapshotId, "HuntOutcome")
  const detection = outcome.detection

  return {
    huntId: context.huntId ?? outcome.huntId,
    ...(context.backlogItemId === undefined ? {} : { backlogItemId: context.backlogItemId }),
    objective: outcome.objective,
    startedAt: context.startedAt,
    finishedAt: context.finishedAt,
    finalStatus: outcome.finalStatus,
    termination: outcome.termination,
    knowledgeAvailability: outcome.knowledgeAvailability,
    evidenceAvailability: snapshot.evidenceAvailability,
    snapshotId: outcome.snapshotId,
    ...(detection === undefined ? {} : { detection }),
    ...(detection === undefined ? {} : { overlap: detection.existingDetection }),
    reductionWarnings: [],
    reconciliationRecords: runner.reconciliationLedger.forSnapshot(outcome.snapshotId),
    sources: {
      mapping: false,
      // The outcome names the records it filed; an empty list means none were.
      // The ledger is re-read rather than trusting the list alone, because the
      // two must agree and a disagreement is the defect this flag reports.
      reconciliation:
        outcome.reconciliationRecordIds.length > 0 &&
        runner.reconciliationLedger.forSnapshot(outcome.snapshotId).length > 0,
      overlap: detection !== undefined,
      reduction: false,
    },
  }
}

/** `AssessmentVerdict` plus the mapping, resolved into the bundle's vocabulary. */
function finalStatusFromVerdict(result: HuntResult): HuntFinalStatus {
  switch (result.assessment.verdict) {
    case "supported":
      return "supported"
    case "refuted":
      return "refuted"
    case "inconclusive":
      // The split the orchestrator cannot make for itself. See the doc above.
      return result.mapping.sufficientForQueryPlanning ? "inconclusive" : "insufficient-environment"
    case "needs-more-evidence":
      return result.mapping.sufficientForQueryPlanning ? "open" : "insufficient-environment"
  }
}

/**
 * Resolve the snapshot, or refuse.
 *
 * Refusing rather than defaulting, because both the evidence availability and
 * the completeness of the reconciliation reading come from here. A bundle built
 * without it would carry an availability nobody observed — and "available" is
 * the default that reads as a clean result, which is the one wrong answer this
 * repository will not ship. A missing snapshot means the caller handed in a
 * result from a different runner instance, which is a caller bug.
 */
function requireSnapshot(
  snapshots: SnapshotLookup,
  snapshotId: string,
  from: string,
): EnvironmentSnapshot {
  const snapshot = snapshots.get(snapshotId)
  if (snapshot === undefined) {
    throw new Error(
      `refusing to build a hunt execution from a ${from}: its snapshot \`${snapshotId}\` is not in the ` +
        "runner's snapshot store, so the evidence availability and the reconciliation records for this hunt " +
        "cannot be read — and a bundle built without them would state an availability nobody observed",
    )
  }
  return snapshot
}

// ── filters ─────────────────────────────────────────────────────────────────

export interface BacklogFilter {
  status?: HuntBacklogStatus
  source?: HuntSource
}

/**
 * How to narrow the register.
 *
 * `recurringOnly` is the one filter with no counterpart in the store, because
 * recurrence is the thing the store cannot represent: it is a property of the
 * ACCUMULATION, and the accumulation is what this layer computes.
 */
export interface GapFilter {
  kind?: GapKind
  status?: "open" | "closed"
  /** Only gaps seen in more than one hunt. */
  recurringOnly?: boolean
}

export interface HuntReportOptions {
  /** Injectable so a report's timestamp is assertable. */
  generatedAt?: string
}

// ── the program ─────────────────────────────────────────────────────────────

export interface HuntProgramOptions {
  /** Defaults to the in-memory store. A file store survives the process. */
  store?: HuntProgramStore
  /** Injectable so a report's timestamp and a minted id are assertable. */
  now?: () => string
}

/**
 * The hunting program.
 *
 * A FACADE over the store, the register, the metrics and the report, and nothing
 * more. It owns exactly one piece of policy — that the register is DERIVED on
 * every call rather than persisted — and one piece of state, the store it was
 * handed.
 *
 * `proposeFromGap` is the arrow that closes PEAK's loop: something the
 * enterprise could not see becomes something to hunt for. It is the reason this
 * is a program rather than a pile of reports.
 */
export class HuntProgram {
  readonly #store: HuntProgramStore
  readonly #now: () => string
  #reportCounter = 0

  constructor(options: HuntProgramOptions = {}) {
    this.#store = options.store ?? new InMemoryHuntProgramStore()
    this.#now = options.now ?? (() => new Date().toISOString())
  }

  // ── PEAK: PREPARE ─────────────────────────────────────────────────────────

  /**
   * Add a plan to the backlog.
   *
   * The id is minted here rather than accepted, and minted as the lowest unused
   * `backlog-<n>` rather than from a counter. A counter would reset on restart
   * and hand a file-backed program a duplicate id, which would make
   * `updateBacklogStatus` silently move the wrong item.
   */
  addBacklogItem(
    draft: Omit<HuntBacklogItem, "id" | "createdAt"> & { id?: string; createdAt?: string },
  ): HuntBacklogItem {
    const item: HuntBacklogItem = {
      ...draft,
      id: draft.id ?? this.#mintBacklogId(),
      createdAt: draft.createdAt ?? this.#now(),
    }
    this.#store.appendBacklogItem(item)
    return item
  }

  backlog(filter: BacklogFilter = {}): readonly HuntBacklogItem[] {
    return this.#store.backlog().filter((item) => {
      if (filter.status !== undefined && item.status !== filter.status) return false
      if (filter.source !== undefined && item.source !== filter.source) return false
      return true
    })
  }

  // ── PEAK: EXECUTE ─────────────────────────────────────────────────────────

  /**
   * Run a backlog item, then fold the result in.
   *
   * The status moves to `running` before the hunt and `completed` after, so a
   * program that crashes mid-hunt leaves the item visibly in flight rather than
   * looking untouched. A hunt that THROWS leaves it `running` too — deliberately,
   * because the alternative is a status that claims a hunt completed when it did
   * not, and the item being visibly stuck is the honest failure.
   */
  async execute(input: {
    backlogItemId: string
    threat: ThreatInput
    runner: ProgramRunner
    /**
     * The hunt's identity, when the caller needs to name it.
     *
     * `HuntController` derives its id as `hunt-<threat input id>`, so re-running
     * the same input is the SAME hunt in its vocabulary and `record` would refuse
     * the second one. That refusal is right — a duplicate record would report one
     * hunt as a recurrence — but it leaves no way to say "this is a deliberate
     * re-run a month later", which is exactly the case a register is for. This is
     * that way. Omitted, the runner's own id is used.
     */
    huntId?: string
    now?: () => string
  }): Promise<HuntExecution> {
    const item = this.#requireBacklogItem(input.backlogItemId)
    const clock = input.now ?? this.#now

    this.#store.updateBacklogStatus(item.id, "running")
    const startedAt = clock()

    const context: ExecutionContext = {
      startedAt,
      finishedAt: clock(),
      backlogItemId: item.id,
      ...(input.huntId === undefined ? {} : { huntId: input.huntId }),
    }

    const execution =
      input.runner.kind === "orchestrator"
        ? executionFromResult(await input.runner.runner.run(input.threat), input.runner.runner, context)
        : executionFromOutcome(await input.runner.runner.run(input.threat), input.runner.runner, context)

    this.record(execution)
    this.#store.updateBacklogStatus(item.id, "completed")
    return execution
  }

  /**
   * Fold in a hunt that ran elsewhere.
   *
   * The escape hatch for a hunt run directly against an orchestrator, which is
   * how every existing test and the tool layer drive the pipeline. Refuses a
   * duplicate `huntId` rather than appending a second copy: two records for one
   * hunt would count as a recurrence in the register, which is the one number
   * this whole layer exists to get right.
   */
  record(execution: HuntExecution): void {
    if (this.#store.executions().some((existing) => existing.huntId === execution.huntId)) {
      throw new Error(
        `refusing to record \`${execution.huntId}\` twice — the register counts a gap by how many hunts ` +
          "produced it, so a duplicated record would report a single hunt as a recurrence",
      )
    }
    this.#store.appendExecution(execution)
  }

  // ── PEAK: ACT ─────────────────────────────────────────────────────────────

  /**
   * The gap register, DERIVED.
   *
   * Computed from the executions and the dispositions on every call rather than
   * stored. That is the design decision the store's header turns on: the register
   * is a pure function of the executions, so persisting it would be persisting a
   * cache — a second copy of a derived value that can disagree with the thing it
   * was derived from. Executions are facts, the register is a reading of them,
   * and the only hand-authored state is a human's disposition.
   */
  gaps(filter: GapFilter = {}): readonly GapRecord[] {
    return accumulateGaps(this.#store.executions(), this.#store.gapDispositions()).filter((gap) => {
      if (filter.kind !== undefined && gap.kind !== filter.kind) return false
      if (filter.status !== undefined && gap.status !== filter.status) return false
      if (filter.recurringOnly === true && gap.occurrences.length < 2) return false
      return true
    })
  }

  /** Record a human's decision about a gap. The only authored state here. */
  setGapDisposition(gapId: string, status: "open" | "closed"): void {
    if (!this.gaps().some((gap) => gap.id === gapId)) {
      throw new Error(
        `no gap \`${gapId}\` in the register to dispose of — a disposition is a decision about a finding ` +
          "the program actually made, and recording one for a gap nothing produced would invent it",
      )
    }
    this.#store.setGapDisposition(gapId, status)
  }

  metrics(): HuntMetrics {
    return deriveMetrics({
      executions: this.#store.executions(),
      gaps: this.gaps(),
      backlog: this.#store.backlog(),
      proposals: this.#store.proposals(),
    })
  }

  report(options: HuntReportOptions = {}): HuntReport {
    this.#reportCounter += 1
    return buildHuntReport({
      id: `report-${this.#reportCounter}`,
      generatedAt: options.generatedAt ?? this.#now(),
      executions: this.#store.executions(),
      gaps: this.gaps(),
      backlog: this.#store.backlog(),
      proposals: this.#store.proposals(),
    })
  }

  /** Record a proposal summary. The program never approves one — see DET-01 §10. */
  recordProposal(proposal: HuntProposalSummary): void {
    this.#store.appendProposal(proposal)
  }

  /**
   * PEAK's loop, closed: a gap becomes a hunt.
   *
   * THE MONEY METHOD. Everything else in this layer is a reading; this is the
   * one that changes what happens next. A gap says what the enterprise cannot
   * see, and this turns that into a question someone can go and answer.
   *
   * The hypothesis it writes is deliberately about the ENTERPRISE rather than
   * about a threat — "this concept is observable here" — because that is the
   * claim a gap actually puts in doubt. A hunt that established it can then be
   * followed by a hunt for the behaviour, and the two are different questions
   * that a single backlog item would have conflated.
   *
   * Priority comes from the recurrence count, which is the one thing no single
   * hunt could have told us: a gap seen once is worth a look, a gap seen five
   * times is why this method exists.
   */
  proposeFromGap(gapId: string, author: string): HuntBacklogItem {
    const gap = this.gaps().find((candidate) => candidate.id === gapId)
    if (gap === undefined) {
      throw new Error(
        `no gap \`${gapId}\` in the register — a hunt proposed from a gap that does not exist would be ` +
          "a plan with nothing behind it, and its rationale would name a finding nobody made",
      )
    }

    const subject = gap.concept ?? gap.subject
    const hunts = gap.occurrences.length

    return this.addBacklogItem({
      objective: `determine whether \`${subject}\` can be observed in this environment`,
      source: "gap",
      priority: hunts > 1 ? "high" : "medium",
      requiredConcepts: [subject],
      hypothesisToTest:
        `\`${subject}\` is observable in this environment, so a hunt that depends on it can be answered ` +
        "from evidence rather than from documentation",
      status: "proposed",
      rationale:
        `proposed from gap \`${gap.id}\` (${gap.kind}), seen in ${hunts} hunt${hunts === 1 ? "" : "s"}: ${gap.detail}`,
      createdBy: author,
    })
  }

  // ── PEAK-02: baseline / EDA ───────────────────────────────────────────────

  /**
   * PEAK's second arrow, in the same place and for the same reason.
   *
   * A baseline run produces LEADS. A lead is not a hunt, and the difference is
   * the whole point of this method: what turns one into the other is the
   * HYPOTHESIS, which this writes and the ranker could not.
   *
   * `AUTONOMOUS-HUNTING.md` §3 says a quantity the environment produces about
   * itself is CONTEXT, and becomes evidence only when a hypothesis predicted
   * something specific about it before it was measured. That is honoured here
   * structurally rather than by convention — an outlier is context, and the item
   * carries a claim about it that a hunt could refute. Nothing in this layer
   * treats an outlier as a finding, and the ranker has no notion of suspicion it
   * could hand over even if it wanted to.
   *
   * The hypothesis is deliberately the EXPECTED-EXPLANATION one. An EDA ranker
   * cannot tell benign from malicious — on a real estate it will happily put a
   * software-deployment host at the top — so the claim it can honestly put in
   * doubt is "this is ordinary for its role", not "this is bad". A hunt that
   * fails to establish it has learned something; a hunt handed "this is bad"
   * would be a hunt handed the answer it was supposed to test.
   *
   * Refuses an entity that was not ranked, exactly as `proposeFromGap` refuses a
   * gap that is not in the register. A hunt proposed from an outlier nobody
   * ranked would name a finding nobody made.
   */
  proposeFromOutlier(run: BaselineRun, entity: string, author: string): HuntBacklogItem {
    const outlier = run.outliers.find((candidate) => candidate.entity === entity)
    if (outlier === undefined) {
      throw new Error(
        `no outlier \`${entity}\` in baseline run \`${run.id}\` — a hunt proposed from an entity the ranker did ` +
          "not return would name a finding nobody made",
      )
    }

    const concept = run.request.concept
    const unseen = outlier.exclusiveValues.length

    return this.addBacklogItem({
      objective: `determine whether the activity confined to \`${entity}\` is expected on this estate`,
      source: "baseline-outlier",
      // NOT derived from the score. `proposeFromGap` reads a recurrence count,
      // which no single hunt could have produced; a baseline run has no such
      // history, and inventing a priority from `exclusiveShare` would dress a
      // lead up as a finding — the exact move §3 forbids.
      priority: "medium",
      requiredConcepts: [concept],
      hypothesisToTest:
        `the ${outlier.valueField} values seen only on \`${entity}\` are expected for its role in this estate, ` +
        "so a hunt over them finds no behaviour the estate does not already account for",
      status: "proposed",
      rationale:
        `proposed from baseline outlier \`${entity}\` in run \`${run.id}\` — ` +
        `${unseen} of ${outlier.distinctValues} \`${outlier.valueField}\` values unseen on any other ` +
        `\`${outlier.entityField}\` (exclusiveShare ${outlier.exclusiveShare}): ${outlier.reason}`,
      createdBy: author,
    })
  }

  // ── internals ─────────────────────────────────────────────────────────────

  #mintBacklogId(): string {
    const used = new Set(this.#store.backlog().map((item) => item.id))
    let next = 1
    while (used.has(`backlog-${next}`)) next += 1
    return `backlog-${next}`
  }

  #requireBacklogItem(id: string): HuntBacklogItem {
    const item = this.#store.backlog().find((candidate) => candidate.id === id)
    if (item === undefined) {
      throw new Error(
        `no backlog item \`${id}\` — running one that does not exist would produce a hunt with no objective ` +
          "anyone agreed to, and its result would be folded in against nothing",
      )
    }
    return item
  }
}
