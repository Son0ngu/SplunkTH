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

/** Flatten a tool_result payload to text for the transcript/UI. */
export function toolResultText(block: ToolResultBlock): string {
  if (typeof block.content === "string") return block.content
  return block.content
    .map((b) => (b.type === "text" ? b.text : `[${b.type}]`))
    .join("\n")
}
