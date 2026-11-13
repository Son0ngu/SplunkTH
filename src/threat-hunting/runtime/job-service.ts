import { randomUUID } from "node:crypto"
import type { HuntLedger } from "../autonomy/hunt-ledger.ts"
import type { EntityInvestigation } from "./entity-investigator.ts"

import type { JsonValue } from "../../types/json.ts"
import { redactSecrets } from "../../util/redact.ts"
import type { ThreatInput } from "../types/threat.ts"
import type { HuntExecution } from "../types/program.ts"
import type { BriefReading } from "../planning/brief-reading.ts"
import type { HuntSeed } from "../planning/exploit-observables.ts"
import { analyseSpl } from "../../permissions/spl-risk.ts"
import { autoAccept, capMode } from "./approval-mode.ts"
import { digestJson } from "./digest.ts"
import { HuntApprovalStore } from "./approval-store.ts"
import { HuntCheckpointStore } from "./checkpoint-store.ts"
import { HuntEventStore } from "./event-store.ts"
import { HuntRunStore, StaleRunRevisionError } from "./run-store.ts"
import {
  ThreatHuntActionExecutor,
  type ThreatHuntApprovalPrompt,
  type ThreatHuntApprovalResolution,
} from "./action-executor.ts"
import { summaryOf } from "./run-summary.ts"
import { findingsOf } from "../autonomy/hunt-summary.ts"
import type { RoutineCheck } from "../analysis/recurrence.ts"
import {
  FINDING_DECISIONS,
  findingDecisionOf,
  TERMINAL_HUNT_RUN_STATES,
  type FindingDecision,
  type HuntApprovalDecision,
  type HuntApprovalMode,
  type HuntApprovalRequest,
  type HuntExecutionReceipt,
  type HuntEventType,
  type HuntRunRecord,
  type HuntRunState,
  type HuntTraceData,
} from "./types.ts"

export interface HuntJobRunnerInput {
  readonly run: HuntRunRecord
  readonly signal: AbortSignal
  readonly actionExecutor: ThreatHuntActionExecutor
  readonly write: (line: string, data?: HuntTraceData) => void
}

export interface HuntJobRunnerResult {
  readonly exitCode: number
  readonly status: string
  readonly proposal?: string
  readonly programExecution?: HuntExecution
  /** Every entity the hunt measured or aimed a search at: kept beside the run. */
  readonly ledger?: HuntLedger
}

export type HuntJobRunner = (input: HuntJobRunnerInput) => Promise<HuntJobRunnerResult>

export interface HuntJobServiceOptions {
  readonly rootDirectory: string
  readonly workingDirectory: string
  readonly runner: HuntJobRunner
  readonly planIndexes: readonly string[]
  readonly now?: () => Date
  /** The deployment's ceiling: a mode above it is refused, and never acted on. */
  readonly maxApprovalMode?: HuntApprovalMode
  /**
   * Reads a submitted brief before its plan is asked for (`planning/brief-reader.ts`).
   * Absent, the plan is asked for at once and the hunt reads the brief with the table.
   */
  readonly briefReader?: (run: HuntRunRecord, signal: AbortSignal) => BriefReading | Promise<BriefReading>
}

export interface SubmitHuntInput {
  readonly threat: ThreatInput
  readonly startedBy: string
  readonly planner: string
  readonly noExclusionsJustification?: string
  /** Absent means `manual`. The person in `startedBy` answers for what the mode accepts. */
  readonly approvalMode?: HuntApprovalMode
  /** A reading the brief already has (a hunt written by code from an approved set): no reader is asked. */
  readonly briefReading?: BriefReading
  /** Values the hunt starts from. */
  readonly seeds?: readonly HuntSeed[]
}

export interface DecideHuntApprovalInput {
  readonly approvalId: string
  readonly expectedRevision: number
  readonly decision: HuntApprovalDecision
  /** A plan approved with the brief read differently: the analyst's reading, already checked against the lists. */
  readonly briefReading?: BriefReading
}

type ApprovalWaiter = (decision: HuntApprovalDecision) => void

class HuntWorkerPausedError extends Error {
  constructor() {
    super("hunt worker paused for server shutdown")
    this.name = "HuntWorkerPausedError"
  }
}

/**
 * Durable owner of web hunt lifecycle. The stores are the source of truth; the
 * in-memory maps only avoid polling latency while this process is alive.
 */
export class HuntJobService {
  readonly runs: HuntRunStore
  readonly events: HuntEventStore
  readonly approvals: HuntApprovalStore
  readonly checkpoints: HuntCheckpointStore
  readonly #options: HuntJobServiceOptions
  readonly #active = new Map<string, { controller: AbortController; promise: Promise<void> }>()
  /** Briefs being read before their plan, by run. */
  readonly #reading = new Map<string, { controller: AbortController; promise: Promise<void> }>()
  readonly #waiters = new Map<string, ApprovalWaiter>()
  #closing = false

  constructor(options: HuntJobServiceOptions) {
    this.#options = options
    this.runs = new HuntRunStore(options.rootDirectory)
    this.events = new HuntEventStore(options.rootDirectory)
    this.approvals = new HuntApprovalStore(options.rootDirectory)
    this.checkpoints = new HuntCheckpointStore(options.rootDirectory)
  }

  submit(input: SubmitHuntInput): HuntRunRecord {
    const now = this.#now()
    const runId = `${now.replace(/[:.]/g, "-")}-${safeId(input.threat.id)}-${randomUUID().slice(0, 8)}`
    this.#assertModeAllowed(input.approvalMode ?? "manual")
    let run = this.runs.create({
      runId,
      threat: input.threat,
      startedBy: input.startedBy,
      planner: input.planner,
      ...(input.noExclusionsJustification === undefined
        ? {}
        : { noExclusionsJustification: input.noExclusionsJustification }),
      ...(input.approvalMode === undefined
        ? {}
        : { approvalMode: input.approvalMode, approvalModeSetBy: input.startedBy }),
      ...(input.seeds === undefined ? {} : { seeds: input.seeds }),
      startedAt: now,
      state: "queued",
      status: "queued — preparing a reviewable hunt plan",
    })
    this.#emit(runId, "run.created", {
      threatId: input.threat.id,
      title: input.threat.title,
      startedBy: input.startedBy,
    })
    return this.#readThenPlan(run, input.briefReading)
  }

  /**
   * Reads the brief, keeps the reading on the run, then asks for the plan. A
   * reader that answers at once is applied at once; one that must wait (a model,
   * the database) leaves the run queued and asks for the plan when it answers.
   * A reader that fails leaves no reading (the hunt reads the brief with the
   * table, as before); a run cancelled meanwhile stays cancelled.
   */
  #readThenPlan(current: HuntRunRecord, given?: BriefReading): HuntRunRecord {
    const reader = this.#options.briefReader
    const plan = (run: HuntRunRecord, reading: BriefReading | undefined): HuntRunRecord => {
      if (reading !== undefined) {
        run = this.runs.update(run.runId, run.revision, (value) => ({ ...value, briefReading: reading, updatedAt: this.#now() }))
        this.#emit(run.runId, "brief.read", reading as unknown as JsonValue)
      }
      run = this.#requestPlanApproval(run)
      return this.#acceptPendingAutomatically(run) ?? run
    }
    if (given !== undefined) return plan(current, given)
    if (reader === undefined) return plan(current, undefined)
    if (this.#reading.has(current.runId)) return current
    const controller = new AbortController()
    let answer: BriefReading | Promise<BriefReading> | undefined
    try {
      answer = reader(current, controller.signal)
    } catch {
      answer = undefined
    }
    if (!(answer instanceof Promise)) return plan(current, answer)
    const waiting = this.runs.update(current.runId, current.revision, (value) => ({ ...value, status: "queued — reading the brief", updatedAt: this.#now() }))
    const promise = answer
      .catch(() => undefined)
      .then((reading) => {
        if (this.#closing || controller.signal.aborted) return
        const run = this.runs.get(current.runId)
        if (run === undefined || run.state !== "queued" || run.pendingApprovalId !== undefined) return
        plan(run, reading)
      })
      .catch(() => {})
      .finally(() => this.#reading.delete(current.runId))
    this.#reading.set(current.runId, { controller, promise })
    return waiting
  }

  /** Resolves once every brief being read has been read (or given up). */
  async briefsRead(): Promise<void> {
    await Promise.allSettled([...this.#reading.values()].map((entry) => entry.promise))
  }

  /**
   * Changes how much a person pre-approves, on behalf of `operatorId`, and
   * applies the new mode to whatever the hunt is waiting on right now.
   */
  setApprovalMode(input: { runId: string; mode: HuntApprovalMode; operatorId: string }): HuntRunRecord {
    const run = this.runs.get(input.runId)
    if (run === undefined) throw new Error(`no such hunt run: ${input.runId}`)
    const operatorId = input.operatorId.trim()
    if (operatorId === "") throw new Error("an approval mode change requires operatorId")
    if (TERMINAL_HUNT_RUN_STATES.has(run.state)) {
      throw new Error(`cannot change the approval mode of a finished hunt (${run.state})`)
    }
    this.#assertModeAllowed(input.mode)
    const previous = run.approvalMode ?? "manual"
    if (previous === input.mode) return run
    const next = this.runs.update(run.runId, run.revision, (value) => ({
      ...value,
      approvalMode: input.mode,
      approvalModeSetBy: operatorId,
      updatedAt: this.#now(),
    }))
    this.#emit(run.runId, "approval-mode.changed", { from: previous, to: input.mode, operatorId })
    return this.#acceptPendingAutomatically(next) ?? next
  }

  async decideApproval(input: DecideHuntApprovalInput): Promise<HuntRunRecord> {
    const approval = this.approvals.getById(input.approvalId)
    if (approval === undefined) throw new Error(`no such approval: ${input.approvalId}`)
    let run = this.runs.get(approval.runId)
    if (run === undefined) throw new Error(`no such hunt run: ${approval.runId}`)
    // HTTP retries with the same key are success, even when the first request
    // already advanced the run revision. A different decision remains an
    // immutable-decision conflict in ApprovalStore.
    if (approval.decision?.idempotencyKey === input.decision.idempotencyKey) return run
    if (run.revision !== input.expectedRevision) {
      throw new StaleRunRevisionError(input.expectedRevision, run.revision)
    }
    return this.#applyDecision(run, approval, input.decision, input.briefReading)
  }

  /** Records one decision, a person's or the approval mode's, and moves the hunt on. */
  #applyDecision(
    current: HuntRunRecord,
    approval: HuntApprovalRequest,
    decision: HuntApprovalDecision,
    briefReading?: BriefReading,
  ): HuntRunRecord {
    let run = current
    const decided = this.approvals.decide(
      run.runId,
      approval.approvalId,
      approval.runRevision,
      decision,
    )
    this.#emitDecided(approval, decision)

    const waiter = this.#waiters.get(approval.approvalId)
    if (waiter !== undefined) {
      waiter(decision)
      return this.runs.get(run.runId) ?? run
    }

    if (approval.kind === "hunt-plan") {
      if (decided.status === "approved") {
        if (briefReading !== undefined) {
          run = this.runs.update(run.runId, run.revision, (value) => ({ ...value, briefReading, updatedAt: this.#now() }))
          this.#emit(run.runId, "brief.edited", { operatorId: decision.operatorId, reading: briefReading as unknown as JsonValue })
        }
        run = this.#transition(run, "queued", "plan approved — hunt queued", {
          pendingApprovalId: undefined,
        })
        this.start(run.runId)
        return run
      }
      const state: HuntRunState =
        decision.kind === "request-revision" ? "awaiting-soc-context" : "denied"
      return this.#transition(
        run,
        state,
        decision.kind === "request-revision"
          ? "SOC requested a revised plan; add context to continue"
          : "hunt plan denied by SOC",
        { pendingApprovalId: undefined, ...(state === "denied" ? { completedAt: this.#now() } : {}) },
      )
    }

    // After a process restart there is no waiter. Re-run from the durable plan
    // checkpoint; the exact approved evidence digest will be reused below.
    run = this.#transition(run, "queued", "approval recorded — resuming hunt", {
      pendingApprovalId: undefined,
    })
    this.start(run.runId)
    return run
  }

  start(runId: string): void {
    if (this.#active.has(runId)) return
    const run = this.runs.get(runId)
    if (run === undefined) throw new Error(`no such hunt run: ${runId}`)
    const planApproved = this.approvals
      .forRun(runId)
      .some((approval) => approval.kind === "hunt-plan" && approval.status === "approved")
    if (!planApproved) throw new Error("cannot start a hunt before its plan is approved")

    const controller = new AbortController()
    const promise = this.#execute(runId, controller)
      .catch(() => {})
      .finally(() => this.#active.delete(runId))
    this.#active.set(runId, { controller, promise })
  }

  cancel(runId: string, expectedRevision: number, operatorId: string, comment: string): HuntRunRecord {
    const current = this.runs.get(runId)
    if (current === undefined) throw new Error(`no such hunt run: ${runId}`)
    if (current.revision !== expectedRevision) {
      throw new StaleRunRevisionError(expectedRevision, current.revision)
    }
    if (["completed", "denied", "cancelled", "failed", "awaiting-proposal-review"].includes(current.state)) {
      throw new Error(`cannot cancel a hunt in terminal state ${current.state}`)
    }
    const active = this.#active.get(runId)
    active?.controller.abort()
    this.#reading.get(runId)?.controller.abort()
    if (current.pendingApprovalId !== undefined) {
      const approval = this.approvals.get(runId, current.pendingApprovalId)
      if (approval?.status === "pending") this.approvals.supersede(runId, current.pendingApprovalId)
      this.#waiters.get(current.pendingApprovalId)?.({
        kind: "deny",
        operatorId,
        comment: `hunt cancelled: ${comment}`,
        decidedAt: this.#now(),
        idempotencyKey: `cancel-${runId}-${current.revision}`,
      })
    }
    const next = this.#transition(current, "cancelled", `cancelled by ${operatorId}: ${comment}`, {
      completedAt: this.#now(),
      pendingApprovalId: undefined,
      exitCode: 1,
    })
    this.#emit(runId, "run.cancelled", { operatorId, comment })
    return next
  }

  addContext(input: {
    runId: string
    expectedRevision: number
    operatorId: string
    text: string
  }): HuntRunRecord {
    let run = this.runs.get(input.runId)
    if (run === undefined) throw new Error(`no such hunt run: ${input.runId}`)
    if (run.revision !== input.expectedRevision) {
      throw new StaleRunRevisionError(input.expectedRevision, run.revision)
    }
    if (input.operatorId.trim() === "" || input.text.trim() === "") {
      throw new Error("SOC context requires operatorId and non-empty text")
    }
    this.#emit(run.runId, "soc.context-added", {
      operatorId: input.operatorId,
      text: input.text,
    })
    if (run.state === "awaiting-soc-context") {
      run = this.#transition(run, "planning", "SOC context added — revising hunt plan")
      run = this.#requestPlanApproval(run, input.text)
      return this.#acceptPendingAutomatically(run) ?? run
    }
    return this.runs.get(run.runId) ?? run
  }

  recordProgramHandoff(input: {
    runId: string
    expectedRevision: number
    operatorId: string
    disposition: string
  }): HuntRunRecord {
    const run = this.runs.get(input.runId)
    if (run === undefined) throw new Error(`no such hunt run: ${input.runId}`)
    if (run.revision !== input.expectedRevision) {
      throw new StaleRunRevisionError(input.expectedRevision, run.revision)
    }
    if (run.programEligible !== true) throw new Error("hunt has no completed program execution")
    if (run.programRecordedAt !== undefined) return run
    if (input.operatorId.trim() === "" || input.disposition.trim() === "") {
      throw new Error("program handoff requires operatorId and disposition")
    }
    const recordedAt = this.#now()
    const next = this.runs.update(run.runId, run.revision, (value) => ({
      ...value,
      updatedAt: recordedAt,
      programRecordedAt: recordedAt,
      programRecordedBy: input.operatorId.trim(),
      programDisposition: input.disposition.trim(),
    }))
    this.#emit(run.runId, "program.recorded", {
      operatorId: input.operatorId.trim(),
      disposition: input.disposition.trim(),
    })
    return next
  }

  /**
   * Records the analyst's answer to the finding the planner proposed.
   *
   * The answer is kept beside the proposal. It does not change the verdict:
   * what the evidence rules carried stays what they carried.
   */
  recordFindingDecision(input: {
    runId: string
    expectedRevision: number
    reviewerId: string
    decision: FindingDecision
    note?: string
    /** Which finding; may be left out when the hunt proposed only one. */
    entityId?: string
  }): HuntRunRecord {
    const run = this.runs.get(input.runId)
    if (run === undefined) throw new Error(`no such hunt run: ${input.runId}`)
    const summary = summaryOf(this.events.list(run.runId))
    const findings = summary === undefined ? [] : findingsOf(summary)
    const entityId = input.entityId ?? (findings.length === 1 ? findings[0]!.entityId : undefined)
    // Before the revision: a second reviewer on an older page learns whose answer it is, not that the page is old.
    if (entityId !== undefined && findingDecisionOf(run, entityId, findings.length) !== undefined) throw new Error("the finding has already been decided")
    if (run.revision !== input.expectedRevision) {
      throw new StaleRunRevisionError(input.expectedRevision, run.revision)
    }
    if (run.completedAt === undefined) throw new Error("the hunt has not finished")
    if (findings.length === 0) throw new Error("the hunt proposed no finding")
    if (entityId === undefined) throw new Error("the hunt proposed several findings: name the one decided with `entityId`")
    if (!findings.some((finding) => finding.entityId === entityId)) throw new Error(`the hunt proposed no finding on ${entityId}`)
    const reviewerId = input.reviewerId.trim()
    if (reviewerId === "") throw new Error("a finding decision requires a named reviewer")
    if (!(FINDING_DECISIONS as readonly string[]).includes(input.decision)) {
      throw new Error(`a finding decision is one of: ${FINDING_DECISIONS.join(", ")}`)
    }
    const note = redactSecrets(input.note?.trim() ?? "")
    const decidedAt = this.#now()
    const next = this.runs.update(run.runId, run.revision, (value) => ({
      ...value,
      updatedAt: decidedAt,
      findingDecisions: {
        ...(value.findingDecisions ?? {}),
        [entityId]: { decision: input.decision, decidedBy: reviewerId, decidedAt, ...(note === "" ? {} : { note }) },
      },
    }))
    this.#emit(run.runId, "finding.decided", {
      reviewerId,
      decision: input.decision,
      entityId,
      ...(note === "" ? {} : { note }),
    })
    return next
  }

  /**
   * Keeps a routine check an analyst ordered for one entity of a finished run.
   * The run's summary then carries it; the verdict is not changed by it.
   */
  recordRoutineCheck(input: { runId: string; operatorId: string; check: RoutineCheck; searches: number }): void {
    const run = this.runs.get(input.runId)
    if (run === undefined) throw new Error(`no such hunt run: ${input.runId}`)
    this.#emit(run.runId, "routine.checked", {
      kind: "routine",
      operatorId: input.operatorId,
      searches: input.searches,
      check: input.check as unknown as JsonValue,
    })
  }

  /**
   * Records the investigation an analyst ordered for one entity of a finished
   * hunt. The ledger then shows it; the verdict is not changed by it.
   */
  recordInvestigation(input: { runId: string; operatorId: string; investigation: EntityInvestigation }): void {
    const run = this.runs.get(input.runId)
    if (run === undefined) throw new Error(`no such hunt run: ${input.runId}`)
    this.#emit(run.runId, "entity.investigated", {
      kind: "investigation",
      operatorId: input.operatorId,
      investigation: input.investigation as unknown as JsonValue,
    })
  }

  /**
   * Deletes a finished hunt and its records. A hunt still running, or waiting
   * for a decision, is stopped first: deleting it would leave a worker writing
   * into nothing.
   */
  delete(runId: string): void {
    const run = this.runs.get(runId)
    if (run === undefined) throw new Error(`no such hunt run: ${runId}`)
    // Waiting for a proposal review, the worker has finished: only a person's answer is pending.
    if (this.#active.has(runId) || !(TERMINAL_HUNT_RUN_STATES.has(run.state) || run.state === "awaiting-proposal-review")) {
      throw new Error("the hunt has not ended: stop it before deleting it")
    }
    this.runs.remove(runId)
  }

  recover(): void {
    for (const run of this.runs.list()) {
      if (["queued", "planning", "profiling", "investigating", "concluding"].includes(run.state)) {
        const approved = this.approvals
          .forRun(run.runId)
          .some((approval) => approval.kind === "hunt-plan" && approval.status === "approved")
        if (approved) this.start(run.runId)
        // Stopped while its brief was being read: read it again.
        else if (run.state === "queued" && run.pendingApprovalId === undefined && this.approvals.forRun(run.runId).length === 0) {
          this.#readThenPlan(run)
        }
      }
      if (["awaiting-evidence-approval", "awaiting-scope-approval"].includes(run.state) && run.pendingApprovalId !== undefined) {
        const approval = this.approvals.get(run.runId, run.pendingApprovalId)
        if (approval?.status === "approved" || approval?.status === "denied") {
          const resumed = this.#transition(run, "queued", "recovering decided approval", {
            pendingApprovalId: undefined,
          })
          this.start(resumed.runId)
        }
      }
    }
  }

  async close(): Promise<void> {
    this.#closing = true
    for (const active of this.#active.values()) active.controller.abort()
    for (const reading of this.#reading.values()) reading.controller.abort()
    for (const [approvalId, waiter] of this.#waiters) {
      waiter({
        kind: "deny",
        operatorId: "system",
        comment: "server is shutting down",
        decidedAt: this.#now(),
        idempotencyKey: `shutdown-${approvalId}`,
      })
    }
    await Promise.allSettled([...this.#active.values(), ...this.#reading.values()].map((entry) => entry.promise))
  }

  async #execute(runId: string, controller: AbortController): Promise<void> {
    let run = this.runs.get(runId)
    if (run === undefined) return
    run = this.#transition(run, "planning", "approved plan — starting agent hunt")

    const actionExecutor = new ThreatHuntActionExecutor({
      workingDirectory: this.#options.workingDirectory,
      signal: controller.signal,
      sessionId: runId,
      approvedIndexes: this.#options.planIndexes.length > 0 ? this.#options.planIndexes : ["*"],
      executionReceipts: this.checkpoints.get(runId)?.executionReceipts ?? [],
      onExecutionStarted: (receipt) => this.#saveExecutionReceipt(runId, receipt),
      onExecutionFinished: (receipt) => this.#saveExecutionReceipt(runId, receipt),
      now: this.#options.now,
      onApprovalRequired: (prompt) => this.#resolveApproval(runId, prompt),
      onDecision: ({ request, requestDigest, decision, facts }) => {
        if (request.guardedSpl !== undefined) {
          this.#emit(runId, "query.guarded", {
            line: `mcp-spl       ${request.stepId} — ${request.guardedSpl}`,
            guardedSpl: request.guardedSpl,
            operation: request.operation,
            indexes: [...request.indexes],
          }, { stepId: request.stepId, queryId: request.stepId })
        }
        this.#emit(runId, "permission.decided", {
          operation: request.operation,
          decision: decision.kind,
          reason: decision.reason,
          requestDigest: requestDigest ?? null,
          resources: (facts?.resources.length ?? 0),
        }, { stepId: request.stepId })
      },
    })

    try {
      // Worded so the redactor's `Splunk <token>` pattern cannot match it.
      run = this.#transition(run, "profiling", "profiling live telemetry in Splunk")
      const result = await this.#options.runner({
        run,
        signal: controller.signal,
        actionExecutor,
        write: (line, data) => this.#recordLine(runId, line, data),
      })
      if (this.#closing) return
      run = this.runs.get(runId) ?? run
      if (run.state === "cancelled") return
      const state: HuntRunState = result.proposal === undefined ? "completed" : "awaiting-proposal-review"
      // The bundle runs to megabytes: kept beside the run so listing runs never parses it.
      if (result.programExecution !== undefined) this.runs.writeProgramExecution(runId, result.programExecution)
      if (result.ledger !== undefined) this.runs.writeLedger(runId, result.ledger)
      this.#transition(run, state, result.status, {
        completedAt: this.#now(),
        exitCode: result.exitCode,
        ...(result.proposal === undefined ? {} : { proposal: result.proposal }),
        ...(result.programExecution === undefined ? {} : { programEligible: true }),
        pendingApprovalId: undefined,
      })
    } catch (error) {
      if (this.#closing || error instanceof HuntWorkerPausedError) return
      run = this.runs.get(runId) ?? run
      if (run.state === "cancelled") return
      const detail = redactSecrets(error instanceof Error ? error.message : String(error))
      this.#transition(run, "failed", `failed (job-error) — ${detail}`, {
        completedAt: this.#now(),
        exitCode: 1,
        pendingApprovalId: undefined,
      })
      this.#emit(runId, "run.failed", { detail })
    }
  }

  async #resolveApproval(
    runId: string,
    prompt: ThreatHuntApprovalPrompt,
  ): Promise<ThreatHuntApprovalResolution> {
    const existing = this.approvals
      .forRun(runId)
      .find(
        (approval) =>
          approval.kind === prompt.approvalKind && approval.requestDigest === prompt.requestDigest,
      )
    if (existing?.status === "approved" && existing.decision !== undefined) {
      return {
        kind: "approve",
        grant: {
          kind: existing.decision.kind === "allow-scope" ? "allow-scope" : "allow-once",
          requestDigest: prompt.requestDigest,
        },
      }
    }
    if (existing !== undefined && existing.status !== "pending") {
      return { kind: "deny", reason: existing.decision?.comment ?? `approval is ${existing.status}` }
    }

    let run = this.runs.get(runId)
    if (run === undefined) return { kind: "deny", reason: "hunt run no longer exists" }
    let approval = existing
    const approvalId = approval?.approvalId ?? `approval-${randomUUID()}`
    // The mode's verdict reads only the request's kind and risk, and neither
    // depends on the run revision the durable request is stamped with below.
    const verdict = autoAccept(
      this.#modeOf(run),
      approval ?? this.#approvalFromPrompt(run, approvalId, prompt),
    )
    if (approval === undefined && verdict.kind === "accept") {
      // Accepted by the mode. The request is recorded all the same, so the
      // trail shows which exact SPL was accepted and on whose behalf; the hunt
      // never enters a waiting state.
      approval = this.approvals.create(this.#approvalFromPrompt(run, approvalId, prompt))
      this.#emitRequested(approval)
    }
    if (approval === undefined) {
      const waitingState: HuntRunState =
        prompt.approvalKind === "scope-expansion"
          ? "awaiting-scope-approval"
          : "awaiting-evidence-approval"
      run = this.#transition(
        run,
        waitingState,
        prompt.approvalKind === "scope-expansion"
          ? "waiting for SOC scope-expansion approval"
          : "waiting for SOC evidence approval",
        { pendingApprovalId: approvalId },
      )
      approval = this.approvals.create(this.#approvalFromPrompt(run, approvalId, prompt))
      const checkpointRevision = (this.checkpoints.get(runId)?.revision ?? 0) + 1
      this.checkpoints.save({
        version: 1,
        runId,
        revision: checkpointRevision,
        runRevision: run.revision,
        state: run.state,
        nextStep: prompt.request.stepId,
        pendingApprovalId: approvalId,
        plannerState: {},
        controllerState: { restartStrategy: "replay-from-approved-plan" },
        executionReceipts: this.checkpoints.get(runId)?.executionReceipts ?? [],
        updatedAt: this.#now(),
      })
      this.#emitRequested(approval)
    }

    if (verdict.kind === "accept") {
      const decision = this.#automaticDecision(run, approval, verdict.reason)
      this.approvals.decide(runId, approval.approvalId, approval.runRevision, decision)
      this.#emitDecided(approval, decision)
      // Only a request that was already waiting (created before the mode
      // changed, or before a restart) has a waiting state to leave.
      run = this.runs.get(runId) ?? run
      if (run.pendingApprovalId === approval.approvalId) {
        this.#transition(run, "investigating", "accepted by the approval mode — continuing hunt", {
          pendingApprovalId: undefined,
        })
      }
      return { kind: "approve", grant: { kind: "allow-once", requestDigest: prompt.requestDigest } }
    }

    const decision = await new Promise<HuntApprovalDecision>((resolve) => {
      this.#waiters.set(approval!.approvalId, resolve)
    })
    this.#waiters.delete(approval.approvalId)
    if (
      decision.operatorId === "system" &&
      decision.idempotencyKey === `shutdown-${approval.approvalId}`
    ) {
      throw new HuntWorkerPausedError()
    }
    run = this.runs.get(runId) ?? run
    if (run.state !== "cancelled") {
      this.#transition(run, "investigating", "SOC decision recorded — continuing hunt", {
        pendingApprovalId: undefined,
      })
    }
    if (decision.kind === "allow-once" || decision.kind === "allow-scope") {
      return {
        kind: "approve",
        grant: { kind: decision.kind, requestDigest: prompt.requestDigest },
      }
    }
    return { kind: "deny", reason: decision.comment }
  }

  /**
   * Accepts whatever the run is waiting on when its approval mode allows that.
   * Returns the run after the decision, or undefined when a person must decide.
   */
  #acceptPendingAutomatically(run: HuntRunRecord): HuntRunRecord | undefined {
    if (run.pendingApprovalId === undefined) return undefined
    const approval = this.approvals.get(run.runId, run.pendingApprovalId)
    if (approval === undefined || approval.status !== "pending") return undefined
    const verdict = autoAccept(this.#modeOf(run), approval)
    if (verdict.kind !== "accept") return undefined
    return this.#applyDecision(run, approval, this.#automaticDecision(run, approval, verdict.reason))
  }

  /**
   * The mode this run acts in. A run recorded in a higher mode than the
   * deployment now allows acts in the allowed one.
   */
  #modeOf(run: HuntRunRecord): HuntApprovalMode {
    return capMode(run.approvalMode ?? "manual", this.#options.maxApprovalMode ?? "auto")
  }

  #assertModeAllowed(mode: HuntApprovalMode): void {
    const ceiling = this.#options.maxApprovalMode ?? "auto"
    if (capMode(mode, ceiling) !== mode) {
      throw new Error(`approval mode ${mode} is not allowed: this deployment allows at most ${ceiling}`)
    }
  }

  /** The decision the approval mode makes, attributed to whoever set the mode. */
  #automaticDecision(
    run: HuntRunRecord,
    approval: HuntApprovalRequest,
    reason: string,
  ): HuntApprovalDecision {
    const setBy = run.approvalModeSetBy ?? run.startedBy
    return {
      kind: "allow-once",
      operatorId: `auto:${setBy}`,
      comment: `accepted automatically in ${this.#modeOf(run)} mode set by ${setBy}: ${reason}`,
      decidedAt: this.#now(),
      idempotencyKey: `auto-${approval.approvalId}`,
      automatic: true,
    }
  }

  #emitRequested(approval: HuntApprovalRequest): void {
    this.#emit(approval.runId, "approval.requested", {
      approvalId: approval.approvalId,
      kind: approval.kind,
      reason: approval.reason,
      guardedSpl: approval.guardedSpl ?? null,
      indexes: [...approval.indexes],
      sourcetypes: [...approval.sourcetypes],
      lookbackSeconds: approval.lookbackSeconds ?? null,
      risk: approval.risk as unknown as JsonValue,
      budgets: approval.budgets,
      requestDigest: approval.requestDigest,
    }, { approvalId: approval.approvalId, stepId: approval.stepId })
  }

  #emitDecided(approval: HuntApprovalRequest, decision: HuntApprovalDecision): void {
    this.#emit(approval.runId, "approval.decided", {
      approvalId: approval.approvalId,
      kind: decision.kind,
      operatorId: decision.operatorId,
      comment: decision.comment,
      ...(decision.automatic === true ? { automatic: true } : {}),
    }, { approvalId: approval.approvalId, stepId: approval.stepId })
  }

  #requestPlanApproval(run: HuntRunRecord, socContext?: string): HuntRunRecord {
    const approvalId = `approval-${randomUUID()}`
    const next = this.#transition(run, "awaiting-plan-approval", "waiting for SOC plan approval", {
      pendingApprovalId: approvalId,
    })
    const indexes = this.#options.planIndexes.length > 0 ? this.#options.planIndexes : ["*"]
    const digest = digestJson({
      threat: next.threat as unknown as JsonValue,
      indexes: [...indexes],
      planner: next.planner,
      ...(next.briefReading === undefined ? {} : { briefReading: next.briefReading as unknown as JsonValue }),
      authority: ["metadata", "aggregate", "evidence-with-separate-approval"],
      ...(socContext === undefined ? {} : { socContext }),
    })
    const approval: HuntApprovalRequest = {
      version: 1,
      approvalId,
      runId: next.runId,
      runRevision: next.revision,
      stepId: "initial-plan",
      kind: "hunt-plan",
      status: "pending",
      reason: "Approve the threat, index scope and bounded investigation plan before execution.",
      indexes,
      sourcetypes: [],
      risk: emptyRisk(),
      budgets: { remainingSearches: 6 },
      requestDigest: digest,
      createdAt: this.#now(),
    }
    this.approvals.create(approval)
    this.checkpoints.save({
      version: 1,
      runId: next.runId,
      revision: (this.checkpoints.get(next.runId)?.revision ?? 0) + 1,
      runRevision: next.revision,
      state: next.state,
      nextStep: "start-approved-plan",
      pendingApprovalId: approvalId,
      plannerState: {},
      controllerState: { threatId: next.threat.id, indexes: [...indexes] },
      executionReceipts: this.checkpoints.get(next.runId)?.executionReceipts ?? [],
      updatedAt: this.#now(),
    })
    this.#emit(next.runId, "plan.proposed", {
      approvalId,
      threat: { id: next.threat.id, title: next.threat.title, kind: next.threat.kind },
      scope: { indexes: [...indexes] },
      steps: [
        "profile live telemetry",
        "run bounded aggregate searches",
        "request SOC approval before raw evidence",
        "conclude and build a reviewable proposal when admissible",
      ],
      requestDigest: digest,
    }, { approvalId, stepId: "initial-plan" })
    this.#emit(next.runId, "approval.requested", {
      approvalId,
      kind: "hunt-plan",
      reason: approval.reason,
      indexes: [...indexes],
      requestDigest: digest,
    }, { approvalId, stepId: "initial-plan" })
    return next
  }

  #approvalFromPrompt(
    run: HuntRunRecord,
    approvalId: string,
    prompt: ThreatHuntApprovalPrompt,
  ): HuntApprovalRequest {
    const resource = prompt.facts.resources.find((candidate) => candidate.kind === "splunk-search")
    const spl = prompt.request.guardedSpl
    const analysis = spl === undefined ? undefined : analyseSpl(spl, prompt.request.operation)
    return {
      version: 1,
      approvalId,
      runId: run.runId,
      runRevision: run.revision,
      stepId: prompt.request.stepId,
      kind: prompt.approvalKind,
      status: "pending",
      reason:
        prompt.approvalKind === "scope-expansion"
          ? `${prompt.decision.reason}. ${prompt.request.reason}`
          : prompt.request.reason,
      toolName: "authorize_threat_hunt_search",
      operation: prompt.request.operation,
      indexes: resource?.kind === "splunk-search" ? resource.indexes : prompt.request.indexes,
      sourcetypes:
        resource?.kind === "splunk-search" ? (resource.sourcetypes ?? []) : (prompt.request.sourcetypes ?? []),
      ...(prompt.request.lookbackSeconds === undefined
        ? {}
        : { lookbackSeconds: prompt.request.lookbackSeconds }),
      ...(spl === undefined ? {} : { guardedSpl: spl }),
      risk:
        analysis === undefined
          ? emptyRisk()
          : {
              usesAllIndexes: analysis.usesAllIndexes,
              usesTransaction: analysis.usesTransaction,
              usesJoin: analysis.usesJoin,
              usesMap: analysis.usesMap,
              hasExplicitTimeBound: analysis.hasExplicitTimeBound,
              forbiddenCommands: analysis.forbiddenCommands,
              evidence: analysis.evidence,
            },
      budgets: {
        ...(prompt.request.maxResultRows === undefined
          ? {}
          : { maxResultRows: prompt.request.maxResultRows }),
        ...(prompt.request.maxRawEvents === undefined
          ? {}
          : { maxRawEvents: prompt.request.maxRawEvents }),
        remainingSearches: prompt.request.remainingSearches,
      },
      requestDigest: prompt.requestDigest,
      createdAt: this.#now(),
    }
  }

  #recordLine(runId: string, raw: string, data?: HuntTraceData): void {
    if (this.#closing) return
    const line = redactSecrets(raw)
    const current = this.runs.get(runId)
    if (current === undefined || current.state === "cancelled") return
    const lines = [...(current.lines ?? []), line].slice(-500)
    let updated = this.runs.update(runId, current.revision, (value) => ({
      ...value,
      lines,
      updatedAt: this.#now(),
      status: /^verdict\s+/.test(line) ? line.replace(/^verdict\s+/, "") : value.status,
    }))
    if (current.state === "profiling" && /^(action|mcp-query|mcp-spl)\s+/.test(line)) {
      updated = this.#transition(updated, "investigating", "executing the approved investigation plan")
    }
    if (/^verdict\s+/.test(line) && !["cancelled", "failed"].includes(updated.state)) {
      this.#transition(updated, "concluding", "agent concluded — finalizing durable artifacts")
    }

    let type: HuntEventType | undefined
    let refs: { stepId?: string; queryId?: string } = {}
    if (/^action\s+/.test(line)) type = "planner.action"
    else if (/^mcp-spl\s+/.test(line)) {
      const stepId = /^mcp-spl\s+(\S+)/.exec(line)?.[1]
      const alreadyRecorded =
        stepId !== undefined &&
        this.events.list(runId).some((event) => event.type === "query.guarded" && event.stepId === stepId)
      if (!alreadyRecorded) {
        type = "query.guarded"
        if (stepId !== undefined) refs = { stepId, queryId: stepId }
      }
    }
    else if (/^mcp-query\s+/.test(line)) {
      type = "query.started"
      const queryId = /^mcp-query\s+(\S+)/.exec(line)?.[1]
      if (queryId !== undefined) refs = { stepId: queryId, queryId }
    }
    else if (/^mcp-result\s+/.test(line)) {
      type = line.includes("status=error") ? "query.failed" : "query.completed"
      const queryId = /^mcp-result\s+(\S+)/.exec(line)?.[1]
      if (queryId !== undefined) refs = { stepId: queryId, queryId }
    }
    else if (/^analysis\s+/.test(line)) type = "analysis.updated"
    else if (/^summary\s+/.test(line)) type = "run.summarized"
    else if (/^verdict\s+/.test(line)) type = "run.concluded"
    if (type !== undefined) this.#emit(runId, type, { ...data, line }, refs)
  }

  #saveExecutionReceipt(runId: string, receipt: HuntExecutionReceipt): void {
    const run = this.runs.get(runId)
    if (run === undefined) throw new Error(`cannot persist a receipt for missing hunt ${runId}`)
    const current = this.checkpoints.get(runId)
    const receipts = [...(current?.executionReceipts ?? [])]
    const index = receipts.findIndex(
      (candidate) => candidate.idempotencyKey === receipt.idempotencyKey,
    )
    if (index >= 0) {
      const existing = receipts[index]
      if (
        existing?.outcome === receipt.outcome &&
        existing.completedAt === receipt.completedAt
      ) return
      receipts[index] = receipt
    } else {
      receipts.push(receipt)
    }
    this.checkpoints.save({
      version: 1,
      runId,
      revision: (current?.revision ?? 0) + 1,
      runRevision: run.revision,
      state: run.state,
      nextStep: receipt.stepId,
      ...(run.pendingApprovalId === undefined
        ? {}
        : { pendingApprovalId: run.pendingApprovalId }),
      plannerState: current?.plannerState ?? {},
      controllerState: current?.controllerState ?? {},
      executionReceipts: receipts,
      updatedAt: this.#now(),
    })
  }

  #transition(
    current: HuntRunRecord,
    state: HuntRunState,
    status: string,
    patch: {
      pendingApprovalId?: string | undefined
      completedAt?: string
      exitCode?: number
      proposal?: string
      programEligible?: boolean
    } = {},
  ): HuntRunRecord {
    const next = this.runs.update(current.runId, current.revision, (value) => {
      const { pendingApprovalId: _pending, completedAt: _completed, exitCode: _exit, proposal: _proposal, ...base } = value
      return {
        ...base,
        state,
        status,
        updatedAt: this.#now(),
        ...(patch.pendingApprovalId === undefined ? {} : { pendingApprovalId: patch.pendingApprovalId }),
        ...(patch.completedAt === undefined ? {} : { completedAt: patch.completedAt }),
        ...(patch.exitCode === undefined ? {} : { exitCode: patch.exitCode }),
        ...(patch.proposal === undefined ? {} : { proposal: patch.proposal }),
        ...(patch.programEligible === undefined ? {} : { programEligible: patch.programEligible }),
      }
    })
    this.#emit(current.runId, "phase.changed", {
      from: current.state,
      to: state,
      status,
      revision: next.revision,
    })
    return next
  }

  #emit(
    runId: string,
    type: HuntEventType,
    payload: JsonValue,
    refs: { approvalId?: string; stepId?: string; queryId?: string } = {},
  ): void {
    this.events.append(runId, {
      type,
      at: this.#now(),
      payload,
      ...(refs.approvalId === undefined ? {} : { approvalId: refs.approvalId }),
      ...(refs.stepId === undefined ? {} : { stepId: refs.stepId }),
      ...(refs.queryId === undefined ? {} : { queryId: refs.queryId }),
    })
  }

  #now(): string {
    return (this.#options.now ?? (() => new Date()))().toISOString()
  }
}

function safeId(value: string): string {
  const safe = value.replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "")
  return safe === "" ? "hunt" : safe.slice(0, 80)
}

function emptyRisk(): HuntApprovalRequest["risk"] {
  return {
    usesAllIndexes: false,
    usesTransaction: false,
    usesJoin: false,
    usesMap: false,
    hasExplicitTimeBound: false,
    forbiddenCommands: [],
    evidence: [],
  }
}
