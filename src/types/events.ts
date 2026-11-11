/**
 * Events emitted by the loop and the tool runtime.
 *
 * The CLI subscribes; `AgentLoop` never writes to stdout itself (invariant I3).
 */

import type { AssemblyReport } from "./assembly.ts"
import type { AssistantMessage, ToolResultBlock } from "./message.ts"
import type {
  ApprovalResolution,
  PermissionDecision,
} from "./permission.ts"
import type { RetryCause, Transition } from "./agent.ts"
import type { ToolResult } from "./tools.ts"

export interface AgentErrorInfo {
  message: string
  /** Which layer produced it. */
  layer: "provider" | "tool" | "loop" | "assembly"
  retryable: boolean
  detail?: string
}

export type AgentEvent =
  | { kind: "turn_started"; turnIndex: number }
  | { kind: "request_assembled"; report: AssemblyReport }
  | { kind: "assistant_text"; delta: string }
  | { kind: "assistant_thinking"; delta: string }
  | { kind: "assistant_message"; message: AssistantMessage }
  | { kind: "tool_requested"; toolUseId: string; name: string }
  | {
      kind: "permission_decided"
      toolUseId: string
      toolName: string
      decision: PermissionDecision
      resolution?: ApprovalResolution
    }
  | { kind: "tool_progress"; toolUseId: string; message: string }
  | { kind: "tool_completed"; result: ToolResult }
  | { kind: "retry_scheduled"; cause: RetryCause; attempt: number; delayMs: number }
  | { kind: "agent_error"; error: AgentErrorInfo }
  | { kind: "agent_finished"; transition: Transition; reason?: string }

export type { ToolResultBlock }
