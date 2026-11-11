import { realpathSync } from "node:fs"
import { randomUUID } from "node:crypto"

import { SessionKernel } from "../../core/session.ts"
import { ToolRuntime, type ToolApprovalGrant } from "../../core/tool-runtime.ts"
import { createPermissionCoordinator } from "../../permissions/coordinator.ts"
import { DenyAllApprovalResolver } from "../../permissions/approval.ts"
import type { JsonValue } from "../../types/json.ts"
import type { ToolUseBlock } from "../../types/message.ts"
import type {
  PermissionDecision,
  PermissionFacts,
  RequestedPermissionFacts,
  RequestedResourceAccess,
} from "../../types/permission.ts"
import type { AnyToolDescriptor, RegisteredTool } from "../../types/tools.ts"
import { digestJson } from "./digest.ts"
import type { HuntExecutionReceipt } from "./types.ts"

export interface ThreatHuntSearchRequest {
  readonly runId: string
  readonly stepId: string
  readonly operation: "metadata" | "aggregate" | "evidence"
  readonly indexes: readonly string[]
  readonly sourcetypes?: readonly string[]
  readonly lookbackSeconds?: number
  readonly guardedSpl?: string
  readonly maxRawEvents?: number
  readonly maxResultRows?: number
  readonly remainingSearches: number
  readonly reason: string
}

export interface ThreatHuntApprovalPrompt {
  readonly approvalKind: "evidence-search" | "scope-expansion"
  readonly request: ThreatHuntSearchRequest
  readonly requestDigest: string
  readonly decision: Extract<PermissionDecision, { kind: "ask" }>
  readonly facts: PermissionFacts
}

export type ThreatHuntApprovalResolution =
  | { readonly kind: "approve"; readonly grant: ToolApprovalGrant }
  | { readonly kind: "deny"; readonly reason: string }

export type ThreatHuntSearchAuthorization =
  | {
      readonly kind: "allowed"
      readonly requestDigest: string
      readonly decision: PermissionDecision
      readonly facts: PermissionFacts
    }
  | {
      readonly kind: "denied"
      readonly reason: string
      readonly requestDigest?: string
      readonly decision: PermissionDecision
      readonly facts?: PermissionFacts
    }

export interface ThreatHuntActionExecutorOptions {
  readonly workingDirectory: string
  readonly signal: AbortSignal
  readonly sessionId: string
  /** Index authority granted by the approved hunt plan. `*` grants all indexes. */
  readonly approvedIndexes?: readonly string[]
  readonly onApprovalRequired?: (
    prompt: ThreatHuntApprovalPrompt,
  ) => Promise<ThreatHuntApprovalResolution>
  readonly onDecision?: (input: {
    request: ThreatHuntSearchRequest
    requestDigest?: string
    decision: PermissionDecision
    facts?: PermissionFacts
  }) => void
  /** Durable receipts already observed for this run. */
  readonly executionReceipts?: readonly HuntExecutionReceipt[]
  /** Must persist synchronously before authorization is returned to the caller. */
  readonly onExecutionStarted?: (receipt: HuntExecutionReceipt) => void
  /** Persists the transport outcome; a missing completion remains deliberately uncertain. */
  readonly onExecutionFinished?: (receipt: HuntExecutionReceipt) => void
  readonly now?: () => Date
}

export interface ThreatHuntActionBoundary {
  authorize(request: ThreatHuntSearchRequest): Promise<ThreatHuntSearchAuthorization>
  completeExecution?(
    requestDigest: string,
    outcome: "completed" | "failed",
  ): void
}

/**
 * The controller keeps its closed action protocol. This executor supplies the
 * shared capability boundary beneath it: every Splunk operation is represented
 * as a typed tool request and evaluated by the generic permission runtime.
 */
export class ThreatHuntActionExecutor {
  readonly kernel: SessionKernel
  readonly runtime: ToolRuntime
  readonly #options: ThreatHuntActionExecutorOptions
  readonly #receipts = new Map<string, HuntExecutionReceipt>()

  constructor(options: ThreatHuntActionExecutorOptions) {
    this.#options = options
    for (const receipt of options.executionReceipts ?? []) {
      this.#receipts.set(receipt.idempotencyKey, receipt)
    }
    const root = realpathSync(options.workingDirectory)
    this.kernel = new SessionKernel(
      {
        sessionId: options.sessionId,
        model: "threat-hunt-controller",
        workingDirectory: root,
        profile: "soc-hunt",
        systemBlocks: [],
        tools: [authorizationTool],
      },
      options.signal,
    )
    this.runtime = new ToolRuntime({
      coordinator: createPermissionCoordinator(),
      approvalResolver: new DenyAllApprovalResolver(),
      preparationContext: this.kernel.preparationContext,
    })
  }

  async authorize(request: ThreatHuntSearchRequest): Promise<ThreatHuntSearchAuthorization> {
    const use: ToolUseBlock = {
      type: "tool_use",
      toolUseId: `authorize-${request.stepId}-${randomUUID()}`,
      name: authorizationTool.descriptor.name,
      input: toInput(request),
    }
    const prepared = await this.runtime.prepare(use, (name) => this.kernel.registry.get(name))
    if (prepared.kind === "denied") {
      this.#options.onDecision?.({ request, decision: prepared.decision })
      return { kind: "denied", reason: prepared.decision.reason, decision: prepared.decision }
    }

    const common = {
      request,
      requestDigest: prepared.requestDigest,
      decision: prepared.decision,
      facts: prepared.prepared.facts,
    }

    const priorReceipt = this.#receipts.get(prepared.requestDigest)
    // A completed read can be replayed while rebuilding deterministic
    // controller state. `started` (and a transport failure, which can be
    // ambiguous after a timeout) must not be replayed automatically.
    if (priorReceipt !== undefined && priorReceipt.outcome !== "completed") {
      this.#options.onDecision?.(common)
      return {
        kind: "denied",
        reason:
          `execution receipt ${priorReceipt.outcome} already exists for this exact request; ` +
          "automatic replay is blocked to prevent a duplicate Splunk query",
        requestDigest: prepared.requestDigest,
        decision: prepared.decision,
        facts: prepared.prepared.facts,
      }
    }

    const outOfScope = this.#outOfScope(request)
    if (outOfScope.length > 0) {
      const decision: Extract<PermissionDecision, { kind: "ask" }> = {
        kind: "ask",
        reason: `requested indexes are outside the approved hunt plan: ${outOfScope.join(", ")}`,
      }
      const requestDigest = digestJson({
        preparedDigest: prepared.requestDigest,
        approvedIndexes: [...(this.#options.approvedIndexes ?? [])],
        requestedIndexes: [...request.indexes],
      })
      this.#options.onDecision?.({
        request,
        requestDigest,
        decision,
        facts: prepared.prepared.facts,
      })
      if (this.#options.onApprovalRequired === undefined) {
        return {
          kind: "denied",
          reason: `${decision.reason}; no SOC approval handler is available`,
          requestDigest,
          decision,
          facts: prepared.prepared.facts,
        }
      }
      const resolution = await this.#options.onApprovalRequired({
        approvalKind: "scope-expansion",
        request,
        requestDigest,
        decision,
        facts: prepared.prepared.facts,
      })
      if (resolution.kind === "deny") {
        return {
          kind: "denied",
          reason: resolution.reason,
          requestDigest,
          decision,
          facts: prepared.prepared.facts,
        }
      }
      // A scope-expansion decision authorizes the plan boundary. Evidence still
      // passes through its separate runtime ASK below.
    } else {
      this.#options.onDecision?.(common)
    }

    if (prepared.kind === "approval-required") {
      if (this.#options.onApprovalRequired === undefined) {
        return {
          kind: "denied",
          reason: "SOC approval is required but no approval handler is available",
          requestDigest: prepared.requestDigest,
          decision: prepared.decision,
          facts: prepared.prepared.facts,
        }
      }
      const resolution = await this.#options.onApprovalRequired({
        approvalKind: "evidence-search",
        request,
        requestDigest: prepared.requestDigest,
        decision: prepared.decision,
        facts: prepared.prepared.facts,
      })
      if (resolution.kind === "deny") {
        return {
          kind: "denied",
          reason: resolution.reason,
          requestDigest: prepared.requestDigest,
          decision: prepared.decision,
          facts: prepared.prepared.facts,
        }
      }
      const result = await this.runtime.executePrepared(
        prepared,
        this.kernel.toolContext(),
        resolution.grant,
      )
      if (result.isError) {
        return {
          kind: "denied",
          reason: String(result.content),
          requestDigest: prepared.requestDigest,
          decision: prepared.decision,
          facts: prepared.prepared.facts,
        }
      }
      this.#startExecutionReceipt(request, prepared.requestDigest)
      return {
        kind: "allowed",
        requestDigest: prepared.requestDigest,
        decision: prepared.decision,
        facts: prepared.prepared.facts,
      }
    }

    const result = await this.runtime.executePrepared(prepared, this.kernel.toolContext())
    if (result.isError) {
      return {
        kind: "denied",
        reason: String(result.content),
        requestDigest: prepared.requestDigest,
        decision: prepared.decision,
        facts: prepared.prepared.facts,
      }
    }
    this.#startExecutionReceipt(request, prepared.requestDigest)
    return {
      kind: "allowed",
      requestDigest: prepared.requestDigest,
      decision: prepared.decision,
      facts: prepared.prepared.facts,
    }
  }

  completeExecution(requestDigest: string, outcome: "completed" | "failed"): void {
    const current = this.#receipts.get(requestDigest)
    if (current === undefined) {
      throw new Error("cannot complete a Splunk execution without its started receipt")
    }
    if (current.outcome !== "started") return
    const receipt: HuntExecutionReceipt = {
      ...current,
      outcome,
      completedAt: this.#now(),
    }
    this.#options.onExecutionFinished?.(receipt)
    this.#receipts.set(requestDigest, receipt)
  }

  #startExecutionReceipt(request: ThreatHuntSearchRequest, requestDigest: string): void {
    const receipt: HuntExecutionReceipt = {
      idempotencyKey: requestDigest,
      stepId: request.stepId,
      queryId: request.stepId,
      startedAt: this.#now(),
      outcome: "started",
    }
    // Persistence deliberately precedes returning `allowed`; the transport is
    // unreachable until the durable uncertainty marker exists.
    this.#options.onExecutionStarted?.(receipt)
    this.#receipts.set(requestDigest, receipt)
  }

  #now(): string {
    return (this.#options.now ?? (() => new Date()))().toISOString()
  }

  #outOfScope(request: ThreatHuntSearchRequest): readonly string[] {
    if (request.operation === "metadata") return []
    const approved = this.#options.approvedIndexes
    if (approved === undefined || approved.length === 0 || approved.includes("*")) return []
    const allowed = new Set(approved.map((index) => index.toLowerCase()))
    return request.indexes.filter(
      (index) => index === "*" || !allowed.has(index.toLowerCase()),
    )
  }
}

const authorizationDescriptor: AnyToolDescriptor = {
  name: "authorize_threat_hunt_search",
  description: "Authorize one exact bounded Splunk operation; performs no search itself.",
  inputSchema: {
    type: "object",
    properties: {
      operation: { type: "string", enum: ["metadata", "aggregate", "evidence"] },
      indexes: { type: "array", items: { type: "string" } },
      sourcetypes: { type: "array", items: { type: "string" } },
      lookbackSeconds: { type: "number" },
      guardedSpl: { type: "string" },
      maxRawEvents: { type: "number" },
      maxResultRows: { type: "number" },
      stepId: { type: "string" },
      scope: { type: "string" },
    },
    required: ["operation", "indexes", "stepId", "scope"],
    additionalProperties: false,
  },
  isReadOnly: () => true,
  isConcurrencySafe: () => true,
  isEnabled: () => true,
  validateInput: (input) => {
    if (!isInput(input)) return { ok: false, message: "invalid threat-hunt search authorization" }
    return { ok: true, value: input }
  },
  execute: async () => ({ kind: "json", value: { authorized: true } }),
}

const authorizationTool: RegisteredTool = {
  descriptor: authorizationDescriptor,
  permission: {
    deriveFacts: async (input): Promise<RequestedPermissionFacts> => {
      const value = input as Record<string, JsonValue>
      const operation = value["operation"] as "metadata" | "aggregate" | "evidence"
      const indexes = value["indexes"] as string[]
      const sourcetypes = value["sourcetypes"] as string[] | undefined
      const resource: RequestedResourceAccess = {
        kind: "splunk-search",
        operation,
        indexes,
        ...(sourcetypes === undefined ? {} : { sourcetypes }),
        ...(typeof value["lookbackSeconds"] === "number"
          ? { lookbackSeconds: value["lookbackSeconds"] }
          : {}),
        ...(typeof value["guardedSpl"] === "string" ? { spl: value["guardedSpl"] } : {}),
        ...(typeof value["maxRawEvents"] === "number"
          ? { maxRawEvents: value["maxRawEvents"] }
          : {}),
        ...(typeof value["maxResultRows"] === "number"
          ? { maxResultRows: value["maxResultRows"] }
          : {}),
      }
      return {
        toolName: authorizationDescriptor.name,
        readOnly: operation !== "evidence",
        resources: [resource],
        scope: String(value["scope"]),
      }
    },
  },
}

function toInput(request: ThreatHuntSearchRequest): JsonValue {
  return {
    operation: request.operation,
    indexes: [...request.indexes],
    ...(request.sourcetypes === undefined ? {} : { sourcetypes: [...request.sourcetypes] }),
    ...(request.lookbackSeconds === undefined ? {} : { lookbackSeconds: request.lookbackSeconds }),
    ...(request.guardedSpl === undefined ? {} : { guardedSpl: request.guardedSpl }),
    ...(request.maxRawEvents === undefined ? {} : { maxRawEvents: request.maxRawEvents }),
    ...(request.maxResultRows === undefined ? {} : { maxResultRows: request.maxResultRows }),
    stepId: request.stepId,
    scope: `hunt:${request.runId}`,
  }
}

function isInput(value: unknown): value is Record<string, JsonValue> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false
  const record = value as Record<string, unknown>
  const operation = record["operation"]
  const indexes = record["indexes"]
  return (
    (operation === "metadata" || operation === "aggregate" || operation === "evidence") &&
    Array.isArray(indexes) &&
    indexes.length > 0 &&
    indexes.every((index) => typeof index === "string" && index !== "") &&
    typeof record["stepId"] === "string" &&
    record["stepId"] !== "" &&
    typeof record["scope"] === "string"
  )
}
