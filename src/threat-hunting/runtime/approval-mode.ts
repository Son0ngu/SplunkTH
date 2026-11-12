/**
 * The approval mode's one rule: may this request be accepted without a person?
 *
 * A mode never widens what a hunt may do. The query guard, the index scope and
 * the budgets apply to every search in every mode; a mode only removes the
 * click for requests that are ordinary. Anything outside the ordinary (another
 * index, a join, a wildcard index) is handed to a person whatever the mode is.
 */

import type { HuntApprovalKind, HuntApprovalMode, HuntApprovalRisk } from "./types.ts"

export const HUNT_APPROVAL_MODES: readonly HuntApprovalMode[] = ["manual", "plan", "auto"]

export function parseApprovalMode(value: unknown): HuntApprovalMode | undefined {
  return HUNT_APPROVAL_MODES.find((mode) => mode === value)
}

/** A deployment's ceiling on the mode. Unset means every mode is allowed. */
export function parseMaxApprovalMode(value: string | undefined): HuntApprovalMode {
  if (value === undefined || value.trim() === "") return "auto"
  const mode = parseApprovalMode(value.trim())
  if (mode === undefined) throw new Error("SPLUNKTH_MAX_APPROVAL_MODE must be manual, plan or auto")
  return mode
}

/** The lesser of a mode and the deployment's ceiling. */
export function capMode(mode: HuntApprovalMode, ceiling: HuntApprovalMode): HuntApprovalMode {
  return HUNT_APPROVAL_MODES.indexOf(mode) <= HUNT_APPROVAL_MODES.indexOf(ceiling) ? mode : ceiling
}

export type AutoAcceptVerdict =
  | { readonly kind: "accept"; readonly reason: string }
  | { readonly kind: "ask"; readonly reason: string }

/** What makes a query unusual enough that a person must read it. */
function unusual(risk: HuntApprovalRisk): string[] {
  return [
    ...(risk.usesAllIndexes ? ["a wildcard index"] : []),
    ...(risk.usesTransaction ? ["the transaction command"] : []),
    ...(risk.usesJoin ? ["the join command"] : []),
    ...(risk.usesMap ? ["the map command"] : []),
    ...risk.forbiddenCommands.map((command) => `the forbidden command ${command}`),
  ]
}

export function autoAccept(
  mode: HuntApprovalMode,
  request: { readonly kind: HuntApprovalKind; readonly risk: HuntApprovalRisk },
): AutoAcceptVerdict {
  if (request.kind === "scope-expansion") {
    return { kind: "ask", reason: "an index outside the approved plan is always decided by a person" }
  }
  if (request.kind === "soc-context") {
    return { kind: "ask", reason: "only a person can supply SOC context" }
  }
  if (mode === "manual") return { kind: "ask", reason: "manual mode: a person decides every checkpoint" }
  if (request.kind === "hunt-plan") {
    return mode === "auto"
      ? { kind: "accept", reason: "the plan stays inside the deployment's index allowlist" }
      : { kind: "ask", reason: "plan mode: a person decides the plan" }
  }
  const reasons = unusual(request.risk)
  if (reasons.length > 0) {
    return { kind: "ask", reason: `the query uses ${reasons.join(", ")}, which a person must read` }
  }
  return { kind: "accept", reason: "a guarded evidence search inside the approved plan" }
}
