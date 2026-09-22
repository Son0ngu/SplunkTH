/**
 * `PermissionEngine` — ABSOLUTELY PURE (design/PERMISSIONS.md §11).
 *
 * This module must not import `node:fs`, `node:child_process`, or any module
 * that reaches the filesystem, the network, the terminal or a clock. It must
 * never branch on a tool's name or on a descriptor-declared read-only flag —
 * that is, no comparison of an identifier against a literal built-in tool name
 * may decide anything here.
 *
 * A test asserts the import boundary. Do not weaken it.
 */

import type {
  PermissionDecision,
  PermissionEngine,
  PermissionEvaluationRequest,
} from "../types/permission.ts"
import { allMatchingRules, selectWinner } from "./rules.ts"

export function createPermissionEngine(): PermissionEngine {
  return {
    evaluate(request: PermissionEvaluationRequest): PermissionDecision {
      const { facts, rules, hint } = request

      // ── 1. Trusted hint (already past hard constraints in the coordinator) ──
      //
      // The coordinator is responsible for NOT setting `hint` when
      // toolOrigin !== "harness". The engine trusts `request.hint`
      // unconditionally, because it is a pure function of a prepared request.
      if (hint !== undefined && hint.requiresPermission === false) {
        return { kind: "allow", reason: hint.reason }
      }

      // ── 2. Rule matching ────────────────────────────────────────────────────
      const matched = allMatchingRules(rules, facts)
      const winner = selectWinner(matched)

      // ── 3. Conclude ─────────────────────────────────────────────────────────
      if (winner !== null) {
        switch (winner.decision) {
          case "allow":
            return { kind: "allow", reason: winner.reason, matchedRule: winner }
          case "deny":
            return { kind: "deny", reason: winner.reason, matchedRule: winner }
          case "ask":
            // `suggestedRule` is built by the ApprovalResolver, not here (§13).
            return { kind: "ask", reason: winner.reason }
        }
      }

      return { kind: "ask", reason: "no permission rule matched" }
    },
  }
}
