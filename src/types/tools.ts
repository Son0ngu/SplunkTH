/**
 * Tool contract — design/TOOLS.md.
 *
 * Seven methods on `ToolDescriptor`; six of them are pure. Permission truth is
 * NOT on the descriptor: it comes from a `TrustedToolPermissionAdapter` that the
 * harness registers (see types/permission.ts and invariant T11/T12).
 */

import type { JsonSchema, JsonValue } from "./json.ts"
import type { ContentBlock } from "./message.ts"
import type { PermissionState, TrustedToolPermissionAdapter } from "./permission.ts"

export type ValidationResult =
  | { ok: true; value: JsonValue }
  | { ok: false; message: string; path?: string }

export type ToolOutput =
  | { kind: "text"; text: string }
  | { kind: "blocks"; blocks: ContentBlock[] }
  | { kind: "json"; value: JsonValue }
  | { kind: "error"; message: string; detail?: string }

export interface ToolResult {
  toolUseId: string
  /** Already serialized. */
  content: ContentBlock[]
  isError: boolean
  truncated: boolean
  originalSize?: number
  durationMs: number
  metadata?: Record<string, JsonValue>
}

export interface ToolSchema {
  name: string
  description: string
  inputSchema: JsonSchema
}

/** Read-only view of what this session has read and written. */
export interface FileStateView {
  hasRead(path: string): boolean
  hasWritten(path: string): boolean
  readonly readPaths: readonly string[]
  readonly writtenPaths: readonly string[]
}

export type ToolEvent = {
  kind: "progress"
  toolUseId: string
  message: string
}

export interface ToolContext {
  sessionId: string
  /** Every relative path resolves from here. */
  workingDirectory: string
  signal: AbortSignal
  /** Read-only view; tools never mutate permission state. */
  permissionState: PermissionState
  emit(event: ToolEvent): void
  fileState: FileStateView
}

/**
 * `I` is the tool's own validated input shape. It is deliberately NOT
 * constrained to `JsonValue`: a TS interface has no implicit index signature, so
 * `interface ReadInput extends JsonValue` is not expressible. `validateInput`
 * is what bridges the two — it takes `unknown` and returns a `JsonValue`, which
 * is the representation that actually crosses the permission boundary.
 */
export interface ToolDescriptor<I = JsonValue> {
  /** Unique, matches [a-z_]+ … uppercase names are allowed for the built-ins. */
  readonly name: string
  readonly description: string
  readonly inputSchema: JsonSchema

  // ── static analysis: PURE, no I/O ──
  isReadOnly(input: I): boolean
  isConcurrencySafe(input: I): boolean
  isEnabled(context: ToolContext): boolean

  // ── validation: PURE, no I/O ──
  validateInput(input: unknown): ValidationResult

  // ── execution: I/O ──
  execute(input: I, context: ToolContext, signal: AbortSignal): Promise<ToolOutput>

  // ── optional ──
  resultSerializer?(output: ToolOutput): ContentBlock[]
  /** Bytes; exceeding it truncates AFTER `resultSerializer` (invariant T5). */
  resultSizeLimit?: number
}

/**
 * A descriptor with its input type erased.
 *
 * The registry dispatches dynamically from parsed JSON, so it genuinely cannot
 * know each tool's input shape. `any` here is the honest type for that erasure —
 * the typed `I` still applies inside each tool's own module, and `validateInput`
 * is the single place where `unknown` becomes a checked value.
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type AnyToolDescriptor = ToolDescriptor<any>

export interface RegisteredTool {
  descriptor: AnyToolDescriptor
  /**
   * Supplied by the HARNESS. There is no code path that registers a bare
   * descriptor (invariant T12).
   */
  permission: TrustedToolPermissionAdapter
}

export interface ToolRegistry {
  register(tool: RegisteredTool): void
  registerLazy(name: string, factory: () => Promise<RegisteredTool>): void
  get(name: string): RegisteredTool | undefined
  enabled(context: ToolContext): RegisteredTool[]
  schemas(context: ToolContext): ToolSchema[]
}
