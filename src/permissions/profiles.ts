/**
 * Permission profiles — design/PERMISSIONS.md §10.
 *
 * Profiles are DATA: presets, no functions, no `if`. Even `trusted` — the
 * strongest profile — works purely by supplying a rule, which is why the engine
 * never needs to know that profile names exist.
 */

import type {
  PermissionProfile,
  PermissionRule,
  ProfileName,
} from "../types/permission.ts"
import { assertNoDuplicateIds, validateRule } from "./rules.ts"

/** Placeholder substituted at compile time with the workspace real path. */
export const WORKSPACE_TOKEN = "<ws>"

function rule(
  id: string,
  decision: PermissionRule["decision"],
  match: PermissionRule["match"],
  reason: string,
): PermissionRule {
  return { id, decision, match, source: "PROFILE", priority: 0, reason }
}

const PROFILES: Record<ProfileName, PermissionProfile> = {
  ask: {
    name: "ask",
    rules: [
      rule("R-ask-1", "allow", { readOnlyOnly: true }, "read-only operation"),
      rule("R-ask-2", "ask", {}, "ask before changing anything"),
    ],
  },
  "allow-edits": {
    name: "allow-edits",
    rules: [
      rule("R-ae-1", "allow", { readOnlyOnly: true }, "read-only operation"),
      rule(
        "R-ae-2",
        "allow",
        { pathPattern: `${WORKSPACE_TOKEN}/**` },
        "edit inside the workspace",
      ),
      rule("R-ae-3", "ask", {}, "everything else"),
    ],
  },
  plan: {
    name: "plan",
    rules: [
      rule("R-pl-1", "allow", { readOnlyOnly: true }, "read-only operation"),
      rule("R-pl-2", "deny", {}, "plan mode changes nothing"),
    ],
  },
  // CI / unattended runs: block instead of prompting.
  "deny-prompts": {
    name: "deny-prompts",
    rules: [
      rule("R-dp-1", "allow", { readOnlyOnly: true }, "safe read"),
      rule("R-dp-2", "deny", {}, "everything else: block, never ask"),
    ],
  },
  // Formerly "bypass". Does NOT bypass hard constraints (§10.3).
  trusted: {
    name: "trusted",
    rules: [
      rule("R-tr-1", "allow", {}, "allowed after passing hard constraints"),
    ],
  },
  // Closed threat-hunting registry: summaries may run unattended, raw evidence
  // still falls through to ASK because `readOnlyOnly` excludes operations for
  // which `requiresApproval` is true.
  "soc-hunt": {
    name: "soc-hunt",
    rules: [
      rule("R-soc-1", "allow", { readOnlyOnly: true }, "bounded SOC hunt read"),
      rule("R-soc-2", "ask", {}, "SOC approval required for sensitive hunt capability"),
    ],
  },
}

export const PROFILE_NAMES: readonly ProfileName[] = [
  "ask",
  "allow-edits",
  "plan",
  "deny-prompts",
  "trusted",
  "soc-hunt",
]

export function isProfileName(value: string): value is ProfileName {
  return (PROFILE_NAMES as readonly string[]).includes(value)
}

export function getProfile(name: ProfileName): PermissionProfile {
  return PROFILES[name]
}

export interface ProfileVars {
  workspaceRootRealPath: string
}

/**
 * `compile` — concat + substitute + validate. It does NOT sort and does NOT
 * filter (§10.2): all arbitration lives in `selectWinner`. Two places deciding
 * is exactly what this architecture avoids.
 *
 * The `vars` parameter is required because profile rules are data containing the
 * `<ws>` token, which cannot be resolved without the session's workspace root.
 */
export function compileProfile(
  profile: PermissionProfile,
  overrides: readonly PermissionRule[],
  vars: ProfileVars,
): PermissionRule[] {
  const substituted = profile.rules.map((r) => substituteWorkspace(r, vars))
  const rules = [...substituted, ...overrides]

  assertNoDuplicateIds(rules)
  for (const r of rules) validateRule(r)

  return rules
}

function substituteWorkspace(rule: PermissionRule, vars: ProfileVars): PermissionRule {
  const pattern = rule.match.pathPattern
  if (pattern === undefined || !pattern.includes(WORKSPACE_TOKEN)) return rule
  return {
    ...rule,
    match: {
      ...rule.match,
      pathPattern: pattern.split(WORKSPACE_TOKEN).join(vars.workspaceRootRealPath),
    },
  }
}
