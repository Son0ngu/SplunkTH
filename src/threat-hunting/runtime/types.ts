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
  readonly state: HuntRunState
  readonly status: string
  readonly startedAt: string
  readonly updatedAt: string
  readonly completedAt?: string
  readonly exitCode?: number
  readonly proposal?: string
  /** Derived controller bundle retained for an explicit SOC program handoff. */
  readonly programExecution?: HuntExecution
  readonly programRecordedAt?: string
  readonly programRecordedBy?: string
  readonly programDisposition?: string
  readonly pendingApprovalId?: string
  readonly checkpointRevision?: number
  readonly lastEventSequence: number
  readonly lease?: HuntRunLease
  /** Compatibility/debug projection. New UI reads EventStore instead. */
  readonly lines?: readonly string[]
}

export type HuntEventType =
  | "run.created"
  | "phase.changed"
  | "plan.proposed"
  | "planner.action"
  | "permission.prepared"
  | "permission.decided"
  | "approval.requested"
  | "approval.decided"
  | "query.guarded"
  | "query.started"
  | "query.completed"
  | "query.failed"
  | "analysis.updated"
  | "soc.context-added"
  | "program.recorded"
  | "run.concluded"
  | "run.failed"
  | "run.cancelled"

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
