import type { BriefReading } from "../planning/brief-reading.ts"
import type { HuntSeed } from "../planning/exploit-observables.ts"
import type { JsonValue } from "../../types/json.ts"
import type { ThreatInput } from "../types/threat.ts"
import type { HuntExecution } from "../types/program.ts"

/** Durable lifecycle. Waiting is a normal state, never an error alias. */
export type HuntRunState =
  | "queued"
  | "planning"
  | "awaiting-plan-approval"
  | "profiling"
  | "investigating"
  | "awaiting-evidence-approval"
  | "awaiting-scope-approval"
  | "awaiting-soc-context"
  | "concluding"
  | "awaiting-proposal-review"
  | "completed"
  | "denied"
  | "cancelled"
  | "failed"

export const TERMINAL_HUNT_RUN_STATES: ReadonlySet<HuntRunState> = new Set([
  "completed",
  "denied",
  "cancelled",
  "failed",
])

/**
 * How much of a hunt a person approves in advance. A closed set:
 *
 * - `manual`: a person decides the plan and every raw-evidence search.
 * - `plan`: a person decides the plan; evidence searches inside it are accepted.
 * - `auto`: the plan and the evidence searches inside it are accepted.
 *
 * In every mode a scope expansion, an unusual query and a detection proposal
 * wait for a person. `approval-mode.ts` holds the rule.
 */
export type HuntApprovalMode = "manual" | "plan" | "auto"

export interface HuntRunLease {
  readonly owner: string
  readonly acquiredAt: string
  readonly expiresAt: string
}

/** The v2 run summary. Detailed history belongs to EventStore. */
export interface HuntRunRecord {
  readonly version: 2
  readonly runId: string
  readonly revision: number
  readonly threat: ThreatInput
  readonly startedBy: string
  readonly planner: string
  readonly noExclusionsJustification?: string
  /** Absent means `manual`. */
  readonly approvalMode?: HuntApprovalMode
  /** Who chose the mode: the person answerable for what it accepts. */
  readonly approvalModeSetBy?: string
  readonly state: HuntRunState
  readonly status: string
  readonly startedAt: string
  readonly updatedAt: string
  readonly completedAt?: string
  readonly exitCode?: number
  readonly proposal?: string
  /**
   * True when the hunt left a program execution (the controller bundle kept
   * for an explicit SOC program handoff). The bundle itself can weigh
   * megabytes, so it lives beside the run (`HuntRunStore.programExecution`)
   * and is read only when the hunt is recorded in the program.
   */
  readonly programEligible?: boolean
  /**
   * What the brief was read as before its plan: concepts, dimensions, side,
   * each with its quote and who read it. Shown at plan approval, possibly
   * edited there, and what the hunt acts on.
   */
  readonly briefReading?: BriefReading
  /** Values the hunt starts from, from an approved observable set: followed as literals into every source. */
  readonly seeds?: readonly HuntSeed[]
  readonly programRecordedAt?: string
  readonly programRecordedBy?: string
  readonly programDisposition?: string
  /**
   * The analyst's answer to each finding the planner proposed, by entity id.
   * Recorded beside the proposals; it never changes the hunt's verdict.
   */
  readonly findingDecisions?: Readonly<Record<string, FindingDecisionRecord>>
  /** Before findings were a list: the answer to the one finding. Read through `findingDecisionOf`. */
  readonly findingDecision?: FindingDecision
  readonly findingDecidedBy?: string
  readonly findingDecidedAt?: string
  readonly findingNote?: string
  readonly pendingApprovalId?: string
  readonly checkpointRevision?: number
  readonly lastEventSequence: number
  readonly lease?: HuntRunLease
  /** Compatibility/debug projection. New UI reads EventStore instead. */
  readonly lines?: readonly string[]
}

/** What an analyst may answer to a proposed finding. A closed set. */
export const FINDING_DECISIONS = ["confirmed", "rejected"] as const
export type FindingDecision = (typeof FINDING_DECISIONS)[number]

export interface FindingDecisionRecord {
  readonly decision: FindingDecision
  readonly decidedBy: string
  readonly decidedAt: string
  readonly note?: string
}

/**
 * The answer recorded for one finding of a run, if any. A run from before
 * findings were a list kept one answer, which belongs to its only finding.
 */
export function findingDecisionOf(
  run: Pick<HuntRunRecord, "findingDecisions" | "findingDecision" | "findingDecidedBy" | "findingDecidedAt" | "findingNote">,
  entityId: string,
  findingCount: number,
): FindingDecisionRecord | undefined {
  const recorded = run.findingDecisions?.[entityId]
  if (recorded !== undefined) return recorded
  if (run.findingDecision === undefined || findingCount !== 1) return undefined
  return {
    decision: run.findingDecision,
    decidedBy: run.findingDecidedBy ?? "",
    decidedAt: run.findingDecidedAt ?? "",
    ...(run.findingNote === undefined ? {} : { note: run.findingNote }),
  }
}

export type HuntEventType =
  | "run.created"
  | "brief.read"
  | "brief.edited"
  | "phase.changed"
  | "plan.proposed"
  | "planner.action"
  | "permission.prepared"
  | "permission.decided"
  | "approval.requested"
  | "approval.decided"
  | "approval-mode.changed"
  | "query.guarded"
  | "query.started"
  | "query.completed"
  | "query.failed"
  | "analysis.updated"
  | "soc.context-added"
  | "program.recorded"
  | "finding.decided"
  | "routine.checked"
  | "entity.investigated"
  | "run.summarized"
  | "run.concluded"
  | "run.failed"
  | "run.cancelled"

/**
 * Structured facts a trace line carries besides its text. The line stays the
 * human-readable record; the data lets a view (the hunt graph) read the same
 * step without parsing prose. `trace-facts.ts` builds the three shapes in use.
 */
export type HuntTraceData = Readonly<Record<string, JsonValue>>

export interface HuntEvent {
  readonly version: 1
  readonly runId: string
  readonly sequence: number
  readonly eventId: string
  readonly type: HuntEventType
  readonly at: string
  readonly stepId?: string
  readonly approvalId?: string
  readonly queryId?: string
  readonly payload: JsonValue
}

export type HuntApprovalKind =
  | "hunt-plan"
  | "evidence-search"
  | "scope-expansion"
  | "soc-context"

export type HuntApprovalStatus =
  | "pending"
  | "approved"
  | "denied"
  | "expired"
  | "superseded"

export interface HuntApprovalRisk {
  readonly usesAllIndexes: boolean
  readonly usesTransaction: boolean
  readonly usesJoin: boolean
  readonly usesMap: boolean
  readonly hasExplicitTimeBound: boolean
  readonly forbiddenCommands: readonly string[]
  readonly evidence: readonly string[]
}

export interface HuntApprovalDecision {
  readonly kind: "allow-once" | "allow-scope" | "deny" | "request-revision"
  readonly operatorId: string
  readonly comment: string
  readonly decidedAt: string
  readonly idempotencyKey: string
  /** Present when the approval mode decided, on behalf of whoever set it. */
  readonly automatic?: true
}

export interface HuntApprovalRequest {
  readonly version: 1
  readonly approvalId: string
  readonly runId: string
  readonly runRevision: number
  readonly stepId: string
  readonly kind: HuntApprovalKind
  readonly status: HuntApprovalStatus
  readonly reason: string
  readonly toolName?: string
  readonly operation?: "metadata" | "aggregate" | "evidence"
  readonly indexes: readonly string[]
  readonly sourcetypes: readonly string[]
  readonly lookbackSeconds?: number
  readonly guardedSpl?: string
  readonly risk: HuntApprovalRisk
  readonly budgets: {
    readonly maxResultRows?: number
    readonly maxRawEvents?: number
    readonly remainingSearches: number
  }
  readonly requestDigest: string
  readonly createdAt: string
  readonly expiresAt?: string
  readonly decision?: HuntApprovalDecision
}

export interface HuntExecutionReceipt {
  readonly idempotencyKey: string
  readonly stepId: string
  readonly queryId?: string
  readonly startedAt: string
  readonly completedAt?: string
  readonly outcome: "started" | "completed" | "failed"
}

/** Serializable state only: no class instances, sockets, promises or signals. */
export interface HuntCheckpoint {
  readonly version: 1
  readonly runId: string
  readonly revision: number
  readonly runRevision: number
  readonly state: HuntRunState
  readonly nextStep: string
  readonly pendingApprovalId?: string
  readonly plannerState: JsonValue
  readonly controllerState: JsonValue
  readonly executionReceipts: readonly HuntExecutionReceipt[]
  readonly updatedAt: string
}

export interface SocContextEntry {
  readonly contextId: string
  readonly runId: string
  readonly runRevision: number
  readonly operatorId: string
  readonly text: string
  readonly createdAt: string
}
