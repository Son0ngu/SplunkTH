/**
 * Provider interface — design/PROVIDER.md.
 *
 * Invariant P1: `AgentLoop` never sees a DeepSeek/OpenAI/Anthropic wire type.
 * `capabilities` is DATA, not behaviour — callers read it, they do not ask the
 * adapter whether it "can" do something.
 */

import type { JsonValue } from "./json.ts"
import type {
  AssistantMessage,
  InternalMessage,
  SystemInstruction,
  Usage,
} from "./message.ts"
import type { ToolSchema } from "./tools.ts"

export interface ProviderCapabilities {
  contextWindow: number
  maxOutputTokens: number
  supportsThinking: boolean
  supportsToolUse: boolean
  supportsParallelToolUse: boolean
  supportsImages: boolean
  supportsPromptCache: boolean
  /** `stop_reason` vocabulary this provider can emit. */
  stopReasons: ReadonlySet<string>
}

export interface ThinkingConfig {
  enabled: boolean
  budgetTokens?: number
  effort?: "low" | "medium" | "high"
}

export interface RequestMetadata {
  sessionId: string
  turnIndex: number
  /** Which provider call this is WITHIN the turn. */
  requestIndex: number
  /** Lets an adapter treat summarization requests differently. */
  purpose: "conversation" | "summarize" | "title"
}

export interface ProviderRequest {
  model: string
  /** Already filtered to visibility = MODEL. */
  messages: readonly InternalMessage[]
  /** Array, not a string — preserves block boundaries for cache hints. */
  system: readonly SystemInstruction[]
  /** Already filtered by permission + enabled state. */
  tools: readonly ToolSchema[]
  thinking?: ThinkingConfig
  maxTokens: number
  temperature?: number
  stopSequences?: readonly string[]
  /** Constrains the reply's shape on servers that support it. */
  responseFormat?: ResponseFormat
  metadata: RequestMetadata
}

export type ResponseFormat =
  | { readonly kind: "json_object" }
  | { readonly kind: "json_schema"; readonly name: string; readonly schema: JsonValue }

// ── events ──────────────────────────────────────────────────────────────────

export type ProviderEvent =
  | { kind: "text_delta"; text: string }
  | { kind: "thinking_delta"; text: string; signature?: string }
  | { kind: "tool_use_start"; id: string; name: string }
  | { kind: "tool_input_delta"; id: string; partialJson: string }
  | { kind: "tool_use_complete"; id: string; input: JsonValue; rawInput: string }
  | { kind: "usage"; usage: Usage }
  | { kind: "message_complete"; message: AssistantMessage }
  | { kind: "provider_error"; error: ProviderError }

export type ProviderErrorKind =
  | "NETWORK"
  | "TIMEOUT"
  | "RATE_LIMITED"
  | "OVERLOADED"
  | "SERVER_ERROR"
  | "AUTH"
  | "BILLING"
  | "MODEL_NOT_FOUND"
  | "INVALID_REQUEST"
  | "CONTEXT_TOO_LONG"
  | "CONTENT_FILTER"
  | "ABORTED"
  | "UNKNOWN"

export interface ProviderError {
  kind: ProviderErrorKind
  message: string
  /** The adapter decides. */
  retryable: boolean
  retryAfterMs?: number
  httpStatus?: number
  providerCode?: string
  requestId?: string
}

export interface TokenCount {
  input: number
  method: "provider" | "estimate"
  confidence: "exact" | "approximate"
}

export interface Provider {
  readonly id: string
  readonly capabilities: ProviderCapabilities
  /**
   * Errors are emitted as a final `provider_error` event, never thrown through
   * the iterator.
   */
  stream(request: ProviderRequest, signal: AbortSignal): AsyncIterable<ProviderEvent>
  /** Optional. Must never throw (invariant P7). */
  countTokens?(request: ProviderRequest): Promise<TokenCount>
}

// ── helpers shared by adapters ──────────────────────────────────────────────

/** Estimate tokens when no tokenizer is available (PROVIDER.md §5). */
export function estimateTokens(text: string): number {
  // Conservative: take the larger of the two heuristics so we under-fill rather
  // than overflow. Latin text ~ chars/4; dense source/code ~ bytes/3.
  const bytes = Buffer.byteLength(text, "utf8")
  return Math.ceil(Math.max(text.length / 4, bytes / 3))
}

export function estimateRequestTokens(request: ProviderRequest): number {
  let total = 0
  for (const block of request.system) total += estimateTokens(block.text)
  for (const message of request.messages) {
    for (const block of message.content) {
      switch (block.type) {
        case "text":
          total += estimateTokens(block.text)
          break
        case "thinking":
          total += estimateTokens(block.text)
          break
        case "tool_use":
          total += estimateTokens(JSON.stringify(block.input) ?? "") + 16
          break
        case "tool_result":
          total +=
            typeof block.content === "string"
              ? estimateTokens(block.content)
              : estimateTokens(JSON.stringify(block.content) ?? "")
          break
        case "image":
          total += 1024
          break
      }
    }
  }
  for (const tool of request.tools) {
    total += estimateTokens(tool.name) + estimateTokens(tool.description) + 32
    total += estimateTokens(JSON.stringify(tool.inputSchema) ?? "")
  }
  return total
}
