/**
 * `ContextAssembler` — design/ARCHITECTURE.md §2.4.
 *
 * A PURE function of its inputs (invariant I5): same input, same output. It owns
 * no state.
 *
 * `AssemblyReport` is mandatory, not optional — goal G3, the top-priority goal.
 * Transparency beats speed: a harness that can explain what it sent is worth
 * more than one that merely sends it fast.
 *
 * Three parts are CONSTRUCTED rather than harvested, and the report lists exactly
 * that (see docs/IMPLEMENTATION.md "Truthful construction"):
 *   1. the system prompt;
 *   2. user-role messages carrying `tool_result` blocks, which the loop appends
 *      directly because their content exists only at that moment (L4);
 *   3. the compaction range, which at M0–M4 is empty because design/MESSAGE-MODEL.md
 *      §5 `CompactSummary` marks its own boundary with `replacesFromSeq`/
 *      `replacesToSeq` and `CompactionEngine` is not implemented.
 */

import type { AssemblyReport, MessageReport, SystemBlockReport, ToolSchemaReport } from "../types/assembly.ts"
import type { ContentBlock, InternalMessage, SystemInstruction } from "../types/message.ts"
import { estimateRequestTokens, estimateTokens } from "../types/provider.ts"
import type { ProviderCapabilities, ProviderRequest, RequestMetadata } from "../types/provider.ts"
import type { ToolSchema } from "../types/tools.ts"

export interface AssembleInput {
  sessionId: string
  model: string
  /** Model-visible transcript entries, already filtered (invariant M4). */
  messages: readonly InternalMessage[]
  systemBlocks: readonly SystemInstruction[]
  tools: readonly ToolSchema[]
  capabilities: ProviderCapabilities
  turnIndex: number
  requestIndex: number
  purpose?: RequestMetadata["purpose"]
  /** Optional override; clamped to the capability's ceiling. */
  maxTokens?: number
  temperature?: number
}

export interface AssembledRequest {
  request: ProviderRequest
  report: AssemblyReport
}

const MAX_TOOL_RESULT_CHARS = 30_000

/** Deterministic, so the same transcript always yields the same payload. */
function stableUuid(seq: number): string {
  return `msg-${seq}`
}

function blockTokens(block: ContentBlock): number {
  switch (block.type) {
    case "text":
      return estimateTokens(block.text)
    case "thinking":
      return estimateTokens(block.text)
    case "tool_use":
      return estimateTokens(JSON.stringify(block.input) ?? "") + 16
    case "tool_result":
      return typeof block.content === "string"
        ? estimateTokens(block.content)
        : estimateTokens(JSON.stringify(block.content) ?? "")
    case "image":
      return 1024
  }
}

/**
 * Cap a single tool_result. Applied here, after the tool runtime has already
 * applied its own `resultSizeLimit`, because the two limits answer different
 * questions: the tool caps what it produces, the assembler caps what enters the
 * context window.
 */
function capToolResult(block: ContentBlock): { block: ContentBlock; truncated: boolean } {
  if (block.type !== "tool_result") return { block, truncated: false }
  if (typeof block.content !== "string") return { block, truncated: false }
  if (block.content.length <= MAX_TOOL_RESULT_CHARS) return { block, truncated: false }

  const head = block.content.slice(0, MAX_TOOL_RESULT_CHARS)
  const omitted = block.content.length - MAX_TOOL_RESULT_CHARS
  return {
    block: {
      ...block,
      content: `${head}\n\n… [${omitted} characters omitted by ContextAssembler]`,
      truncated: true,
      originalSize: block.content.length,
    },
    truncated: true,
  }
}

export function assembleRequest(input: AssembleInput): AssembledRequest {
  const capabilityNotes: string[] = []

  const messages: InternalMessage[] = input.messages.map((message) => {
    const content = message.content.map(capToolResult).map((r) => r.block)
    if (content.some((block, i) => block !== message.content[i])) {
      capabilityNotes.push(`tool_result truncated in seq ${message.seq}`)
    }
    return { ...message, uuid: message.uuid === "" ? stableUuid(message.seq) : message.uuid, content }
  })

  const system: SystemInstruction[] = [...input.systemBlocks]

  const maxTokens = Math.min(
    input.maxTokens ?? input.capabilities.maxOutputTokens,
    input.capabilities.maxOutputTokens,
  )

  const request: ProviderRequest = {
    model: input.model,
    messages,
    system,
    tools: [...input.tools],
    maxTokens,
    metadata: {
      sessionId: input.sessionId,
      turnIndex: input.turnIndex,
      requestIndex: input.requestIndex,
      purpose: input.purpose ?? "conversation",
    },
  }
  if (input.temperature !== undefined) request.temperature = input.temperature

  // ── the report (G3) ───────────────────────────────────────────────────────
  const systemBlocks: SystemBlockReport[] = system.map((block, index) => ({
    index,
    text: block.text,
    tokens: estimateTokens(block.text),
  }))

  const messageReports: MessageReport[] = messages.map((message) => ({
    seq: message.seq,
    role: message.role,
    visibility: message.visibility,
    origin: message.origin,
    blockKinds: message.content.map((block) => block.type),
    tokens: message.content.reduce((sum, block) => sum + blockTokens(block), 0),
  }))

  const toolReports: ToolSchemaReport[] = input.tools.map((tool) => ({
    name: tool.name,
    tokens:
      estimateTokens(tool.name) +
      estimateTokens(tool.description) +
      32 +
      estimateTokens(JSON.stringify(tool.inputSchema) ?? ""),
  }))

  const hasCountTokens = false
  const method: AssemblyReport["method"] = hasCountTokens ? "provider" : "estimate"
  capabilityNotes.push(`token counts are ${method}s, not exact provider counts`)

  const report: AssemblyReport = {
    model: input.model,
    systemBlocks,
    messages: messageReports,
    tools: toolReports,
    totalInputTokens:
      systemBlocks.reduce((sum, b) => sum + b.tokens, 0) +
      messageReports.reduce((sum, m) => sum + m.tokens, 0) +
      toolReports.reduce((sum, t) => sum + t.tokens, 0),
    method,
    capabilityNotes,
  }

  // Cross-check against the provider-side estimator; a mismatch means the two
  // walk the request differently, which is worth surfacing rather than hiding.
  const providerEstimate = estimateRequestTokens(request)
  if (report.totalInputTokens !== providerEstimate) {
    report.capabilityNotes.push(
      `assembler estimate (${report.totalInputTokens}) differs from provider estimate ` +
        `(${providerEstimate}); both are approximations`,
    )
  }

  return { request, report }
}
