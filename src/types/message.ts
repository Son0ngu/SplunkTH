/**
 * Internal message model — design/MESSAGE-MODEL.md.
 *
 * This is the canonical internal representation. Provider adapters translate
 * `InternalMessage` <-> their own wire format. No provider-specific field is
 * permitted here (invariant M7).
 */

import type { JsonValue } from "./json.ts"

export type Seq = number
export type Uuid = string
export type Timestamp = string

export type Role = "USER" | "ASSISTANT" | "SYSTEM"

/**
 * Three values, not two (design/MESSAGE-MODEL.md §2).
 * `MODEL` is sent; `TRANSCRIPT_ONLY` is persisted but never sent; `UI_ONLY` is
 * shown and neither persisted nor sent.
 */
export type Visibility = "MODEL" | "TRANSCRIPT_ONLY" | "UI_ONLY"

export type Origin = "NATIVE" | "SYNTHETIC" | "SUMMARY" | "ATTACHMENT"

export type StopReason =
  | "END_TURN"
  | "MAX_TOKENS"
  | "TOOL_USE"
  | "STOP_SEQUENCE"
  | "CONTENT_FILTER"
  | "ERROR"
  | "ABORTED"
  | "UNKNOWN"

export interface Usage {
  inputTokens: number
  outputTokens: number
  cacheReadTokens?: number
  cacheWriteTokens?: number
  reasoningTokens?: number
}

export interface CacheHint {
  scope: "global" | "session" | "none"
  ttlSeconds?: number
}

// ── content blocks ──────────────────────────────────────────────────────────

export interface TextBlock {
  type: "text"
  text: string
}

export interface ThinkingBlock {
  type: "thinking"
  text: string
  /** Provider-specific, opaque. Never interpreted by the core. */
  signature?: string
  redacted?: boolean
}

export interface ToolUseBlock {
  type: "tool_use"
  /** Stable, unique within the session. */
  toolUseId: string
  name: string
  /** Validated input. */
  input: JsonValue
  /** Original text, kept when parsing was partial (diagnostics / re-parse). */
  rawInput?: string
}

export interface ToolResultBlock {
  type: "tool_result"
  /** Matches the originating ToolUseBlock. */
  toolUseId: string
  content: string | ContentBlock[]
  /** Error state lives here, not in a separate message (principle P6). */
  isError: boolean
  truncated?: boolean
  originalSize?: number
}

export interface ImageBlock {
  type: "image"
  mediaType: string
  data: string
}

export type ContentBlock =
  | TextBlock
  | ThinkingBlock
  | ToolUseBlock
  | ToolResultBlock
  | ImageBlock

// ── entries ─────────────────────────────────────────────────────────────────

export interface InternalMessage {
  seq: Seq
  uuid: Uuid
  role: Role
  content: ContentBlock[]
  timestamp: Timestamp
  visibility: Visibility
  origin: Origin

  /** Model that produced this entry (assistant only). */
  model?: string
  stopReason?: StopReason
  usage?: Usage
  /** Display only — reconstruction uses `seq`. Never used to rebuild state. */
  parentUuid?: Uuid
}

export interface UserMessage extends InternalMessage {
  role: "USER"
}

export interface AssistantMessage extends InternalMessage {
  role: "ASSISTANT"
  model: string
  stopReason: StopReason
}

export interface SystemInstruction {
  seq: Seq
  text: string
  cacheHint?: CacheHint
  visibility: Visibility
}

/** Narrowing helper used by the loop and the assembler. */
export function isToolUseBlock(block: ContentBlock): block is ToolUseBlock {
  return block.type === "tool_use"
}

export function isToolResultBlock(block: ContentBlock): block is ToolResultBlock {
  return block.type === "tool_result"
}

export function isTextBlock(block: ContentBlock): block is TextBlock {
  return block.type === "text"
}

/**
 * The causal ordering rule for a tool call, in ONE place.
 *
 * This is the rule the transcript, the `AgentLoop` and `SessionManager` all
 * obey and assert against. It is pure and lives in the type layer so that the
 * producer and every checker derive from the same definition rather than from
 * three copies that can drift apart.
 *
 * For each tool_use in message order:
 *   1. the `ToolUseBlock` has NOT already been seen;
 *   2. the message carrying it is an ASSISTANT message;
 *   3. every `ToolResultBlock` in the same message is answered *within that
 *      message* — an assistant turn never carries a result.
 *
 * For each tool_result in message order:
 *   4. its `toolUseId` refers to a `ToolUseBlock` seen EARLIER in the sequence;
 *   5. it has not already been answered;
 *   6. the message carrying it is a USER message.
 *
 * A `tool_result` with no earlier `tool_use` is the exact defect this rule
 * exists to make impossible: the model was handed an answer to a question it
 * had not yet asked.
 */
export function firstTranscriptOrderViolation(
  entries: readonly InternalMessage[],
): string | undefined {
  const open = new Set<string>()
  const answered = new Set<string>()

  for (const entry of entries) {
    for (const block of entry.content) {
      if (isToolUseBlock(block)) {
        if (entry.role !== "ASSISTANT") {
          return `tool_use ${block.toolUseId} appears in a ${entry.role} message (seq ${entry.seq})`
        }
        if (open.has(block.toolUseId) || answered.has(block.toolUseId)) {
          return `tool_use ${block.toolUseId} is declared twice (seq ${entry.seq})`
        }
        open.add(block.toolUseId)
        continue
      }

      if (!isToolResultBlock(block)) continue

      if (entry.role !== "USER") {
        return `tool_result ${block.toolUseId} appears in a ${entry.role} message (seq ${entry.seq})`
      }
      if (answered.has(block.toolUseId)) {
        return `tool_result ${block.toolUseId} is answered twice (seq ${entry.seq})`
      }
      if (!open.has(block.toolUseId)) {
        return `tool_result ${block.toolUseId} has no earlier tool_use (seq ${entry.seq})`
      }
      open.delete(block.toolUseId)
      answered.add(block.toolUseId)
    }
  }

  return undefined
}

/** True when the sequence satisfies {@link firstTranscriptOrderViolation}. */
export function isCausallyOrdered(entries: readonly InternalMessage[]): boolean {
  return firstTranscriptOrderViolation(entries) === undefined
}

/** Flatten a tool_result payload to text for the transcript/UI. */
export function toolResultText(block: ToolResultBlock): string {
  if (typeof block.content === "string") return block.content
  return block.content
    .map((b) => (b.type === "text" ? b.text : `[${b.type}]`))
    .join("\n")
}
