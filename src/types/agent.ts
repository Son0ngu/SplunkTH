/**
 * Agent loop vocabulary — design/AGENT-LOOP.md.
 */

/** The transition vocabulary stays SMALL: six values. */
export type Transition =
  | "NEXT_TURN"
  | "COMPLETE"
  | "ABORT"
  | "RETRY"
  | "COMPACT"
  | "ERROR"

export type RetryCause =
  | "API_UNAVAILABLE"
  | "RATE_LIMITED"
  | "OUTPUT_LIMIT"
  | "MALFORMED_TOOL_USE"
  | "UNCLASSIFIED"

export function sourceRank(source: string): number {
  switch (source) {
    case "CLI":
      return 5
    case "SESSION":
      return 4
    case "PERSISTED":
      return 3
    case "PROFILE":
      return 2
    case "BUILTIN":
      return 1
    default:
      return 0
  }
}

export function decisionRank(decision: "allow" | "ask" | "deny"): number {
  switch (decision) {
    case "deny":
      return 3
    case "ask":
      return 2
    case "allow":
      return 1
  }
}
