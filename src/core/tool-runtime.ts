/**
 * `ToolRuntime` — design/TOOLS.md §6, design/ARCHITECTURE.md §2.9.
 *
 * Invariants this module is responsible for:
 *   T1/L1  every tool_use yields EXACTLY ONE ToolResult, including denials and crashes
 *   T3     one ToolResultBlock per toolUseId
 *   T4     a denied tool still yields a ToolResultBlock with isError: true
 *   T9     `execute` receives the very object that was evaluated for permission
 *   G2     results are always reassembled in the ORIGINAL tool_use order
 *
 * T1 and T3 matter more than they look: a dangling tool_use/tool_result pair is
 * a state that cannot be reconstructed. This runtime guarantees it never happens.
 * Ordering is enforced by array index, never by completion time.
 */

import type { ToolUseBlock } from "../types/message.ts"
import type { ToolResultBlock } from "../types/message.ts"
import type { RegisteredTool as RegisteredToolShape } from "../types/tools.ts"
import type { ToolContext, ToolOutput } from "../types/tools.ts"
import type {
  ApprovalResolution,
  ApprovalResolver,
  PermissionCoordinator,
  PermissionDecision,
  PermissionPreparationContext,
} from "../types/permission.ts"

export interface ToolRuntimeOptions {
  coordinator: PermissionCoordinator
  approvalResolver: ApprovalResolver
  preparationContext: PermissionPreparationContext
  maxParallel?: number
  /**
   * Sink for the tool's own progress events. `ToolContext.emit` is bound to this.
   */
  onProgress?: (toolUseId: string, message: string) => void
  /**
   * Observer for permission decisions, so the CLI can show the audit trail
   * (goal G5). The runtime does not log to the console itself.
   */
  onDecision?: (
    toolUseId: string,
    toolName: string,
    decision: PermissionDecision,
    resolution?: ApprovalResolution,
  ) => void
}

const DEFAULT_MAX_PARALLEL = 4

/** Serialize a tool output the same way every time (invariant T5). */
function defaultSerializer(output: ToolOutput): ToolResultBlock["content"] {
  switch (output.kind) {
    case "text":
      return output.text
    case "json":
      return JSON.stringify(output.value, null, 2) ?? "null"
    case "blocks":
      return output.blocks
    case "error":
      return output.detail !== undefined ? `${output.message}\n\n${output.detail}` : output.message
  }
}

function applySizeLimit(
  content: ToolResultBlock["content"],
  limit: number | undefined,
): { content: ToolResultBlock["content"]; truncated: boolean; originalSize?: number } {
  if (limit === undefined || typeof content !== "string") {
    return { content, truncated: false }
  }
  const size = Buffer.byteLength(content, "utf8")
  if (size <= limit) return { content, truncated: false }

  // Cut on a byte boundary without splitting a UTF-8 sequence.
  const buffer = Buffer.from(content, "utf8").subarray(0, limit)
  const safe = buffer.toString("utf8").replace(/�$/, "")
  return {
    content: `${safe}\n\n… [${size - limit} bytes truncated]`,
    truncated: true,
    originalSize: size,
  }
}

export class ToolRuntime {
  #options: ToolRuntimeOptions

  constructor(options: ToolRuntimeOptions) {
    this.#options = options
  }

  async executeAll(
    toolUses: readonly ToolUseBlock[],
    toolContext: ToolContext,
    registryLookup: (name: string) => RegisteredToolShape | undefined,
  ): Promise<ToolResultBlock[]> {
    const results: Array<ToolResultBlock | undefined> = new Array(toolUses.length).fill(undefined)

    // Group consecutive concurrency-safe calls into a batch. A call that is NOT
    // concurrency-safe is a barrier that splits the batch.
    let index = 0
    while (index < toolUses.length) {
      const batch: number[] = []
      while (index < toolUses.length) {
        const toolUse = toolUses[index]
        if (toolUse === undefined) break
        const tool = registryLookup(toolUse.name)
        const safe = tool !== undefined && this.#isConcurrencySafe(tool, toolUse)
        if (!safe) break
        batch.push(index)
        index += 1
      }

      if (batch.length > 0) {
        await this.#runBatch(batch, toolUses, results, toolContext, registryLookup)
        continue
      }

      // Not concurrency safe: run alone, in order.
      await this.#runBatch([index], toolUses, results, toolContext, registryLookup)
      index += 1
    }

    // Reassembly is by original index, never by completion order (G2).
    return toolUses.map((toolUse, i) => {
      const result = results[i]
      if (result !== undefined) return result
      // Unreachable by construction; kept so a bug can never leave a dangling
      // tool_use without a result (T1/T3).
      return {
        type: "tool_result",
        toolUseId: toolUse.toolUseId,
        content: "internal error: no result was produced for this tool call",
        isError: true,
      }
    })
  }

  #isConcurrencySafe(tool: RegisteredToolShape, toolUse: ToolUseBlock): boolean {
    try {
      return tool.descriptor.isConcurrencySafe(toolUse.input as never)
    } catch {
      return false
    }
  }

  async #runBatch(
    indices: readonly number[],
    toolUses: readonly ToolUseBlock[],
    results: Array<ToolResultBlock | undefined>,
    toolContext: ToolContext,
    registryLookup: (name: string) => RegisteredToolShape | undefined,
  ): Promise<void> {
    const maxParallel = this.#options.maxParallel ?? DEFAULT_MAX_PARALLEL
    const queue = [...indices]

    const workers: Promise<void>[] = []
    const workerCount = Math.max(1, Math.min(maxParallel, queue.length))

    for (let w = 0; w < workerCount; w += 1) {
      workers.push(
        (async () => {
          for (;;) {
            const index = queue.shift()
            if (index === undefined) return
            const toolUse = toolUses[index]
            if (toolUse === undefined) return
            results[index] = await this.#executeOne(toolUse, toolContext, registryLookup)
          }
        })(),
      )
    }

    // One tool failing never cancels its batch-mates (§6.1 rule 5).
    await Promise.allSettled(workers)
  }

  async #executeOne(
    toolUse: ToolUseBlock,
    toolContext: ToolContext,
    registryLookup: (name: string) => RegisteredToolShape | undefined,
  ): Promise<ToolResultBlock> {
    const startedAt = Date.now()

    const tool = registryLookup(toolUse.name)
    if (tool === undefined) {
      const result = this.#toResultBlock(
        toolUse.toolUseId,
        { kind: "error", message: `unknown or disabled tool: ${toolUse.name}` },
        undefined,
        startedAt,
      )
      this.#options.onDecision?.(
        toolUse.toolUseId,
        toolUse.name,
        { kind: "deny", reason: "tool is not registered or is disabled" },
      )
      return result
    }

    let outcome
    try {
      outcome = await this.#options.coordinator.evaluate(
        tool,
        toolUse.input,
        this.#options.preparationContext,
      )
    } catch (error) {
      // The coordinator is designed never to throw; if it does, fail closed.
      const reason = `permission evaluation crashed: ${errorText(error)}`
      this.#options.onDecision?.(toolUse.toolUseId, toolUse.name, { kind: "deny", reason })
      return this.#toResultBlock(
        toolUse.toolUseId,
        { kind: "error", message: `denied: ${reason}` },
        tool,
        startedAt,
      )
    }

    let effective: PermissionDecision = outcome.decision

    if (outcome.kind === "ask") {
      // The ask branch is only reachable for a REAL ask decision. A preparation
      // failure is already a deny, so it can never reach a prompt.
      const resolution = await this.#options.approvalResolver.resolve(
        outcome.decision as Extract<PermissionDecision, { kind: "ask" }>,
        { facts: outcome.prepared.facts, winner: null },
        this.#options.preparationContext,
      )
      this.#options.onDecision?.(
        toolUse.toolUseId,
        toolUse.name,
        outcome.decision,
        resolution,
      )
      if (resolution.kind === "deny") {
        effective = { kind: "deny", reason: "denied by the user" }
      } else {
        effective = { kind: "allow", reason: `approved (${resolution.kind})` }
      }
    } else {
      this.#options.onDecision?.(toolUse.toolUseId, toolUse.name, outcome.decision)
    }

    if (effective.kind !== "allow") {
      // T4: a denied call STILL produces a ToolResultBlock.
      return this.#toResultBlock(
        toolUse.toolUseId,
        { kind: "error", message: `denied: ${effective.reason}` },
        tool,
        startedAt,
      )
    }

    // T9: the exact frozen object that was evaluated goes to execute().
    const authorizedInput = outcome.prepared.validatedInput

    const boundContext: ToolContext = {
      ...toolContext,
      emit: (event) => {
        if (event.kind === "progress") {
          this.#options.onProgress?.(toolUse.toolUseId, event.message)
        }
      },
      // Reads are recorded here, where the toolUseId is known.
      fileState: toolContext.fileState,
    }

    let output: ToolOutput
    try {
      output = await tool.descriptor.execute(
        authorizedInput as never,
        boundContext,
        this.#options.preparationContext.signal,
      )
    } catch (error) {
      // T3/T5: a crash becomes a synthesized result, never a thrown error.
      output = {
        kind: "error",
        message: `tool crashed: ${errorText(error)}`,
      }
    }

    return this.#toResultBlock(toolUse.toolUseId, output, tool, startedAt)
  }

  #toResultBlock(
    toolUseId: string,
    output: ToolOutput,
    tool: RegisteredToolShape | undefined,
    startedAt: number,
  ): ToolResultBlock {
    const serializer = tool?.descriptor.resultSerializer
    const raw = serializer !== undefined ? serializer(output) : defaultSerializer(output)
    const content = typeof raw === "string" ? raw : raw
    const limited = applySizeLimit(
      content as ToolResultBlock["content"],
      tool?.descriptor.resultSizeLimit,
    )

    const isError = output.kind === "error"
    const block: ToolResultBlock = {
      type: "tool_result",
      toolUseId,
      content: limited.content,
      isError,
    }
    if (limited.truncated) block.truncated = true
    if (limited.originalSize !== undefined) block.originalSize = limited.originalSize

    void startedAt
    return block
  }
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}
