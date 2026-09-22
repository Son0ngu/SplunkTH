/**
 * `AssemblyReport` is REQUIRED, not optional — goal G3.
 * It is what `/context --dump` prints so the exact model payload is visible.
 */

import type { Role } from "./message.ts"

export interface SystemBlockReport {
  index: number
  text: string
  tokens: number
}

export interface MessageReport {
  seq: number
  role: Role
  visibility: string
  origin: string
  blockKinds: string[]
  tokens: number
}

export interface ToolSchemaReport {
  name: string
  tokens: number
}

export interface AssemblyReport {
  model: string
  systemBlocks: SystemBlockReport[]
  messages: MessageReport[]
  tools: ToolSchemaReport[]
  totalInputTokens: number
  /** `estimate` unless the provider implements countTokens. */
  method: "provider" | "estimate"
  capabilityNotes: string[]
}
