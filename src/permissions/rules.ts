/**
 * Rule matching and winner selection — design/PERMISSIONS.md §8 and §9.
 *
 * Everything here is PURE and independently testable. Nothing reads
 * `facts.toolName` or `facts.readOnly` for a security decision (invariant P11).
 */

import { decisionRank, sourceRank } from "../types/agent.ts"
import type { PermissionFacts, PermissionRule, RuleMatch } from "../types/permission.ts"
import { isMutating, requiresApproval } from "../types/permission.ts"
import { globMatch, isLiteralPattern } from "../util/glob.ts"

export class RuleValidationError extends Error {
  override readonly name = "RuleValidationError"
}

/**
 * Reject rules the MVP cannot honour, instead of letting them silently
 * mis-match.
 */
export function validateRule(rule: PermissionRule): void {
  if (rule.id.trim() === "") {
    throw new RuleValidationError("rule id must not be empty")
  }

  if (rule.match.tool !== undefined) {
    // PERMISSIONS.md §8.5 recommends dropping tool-name matching; §5.3 and
    // invariant P11 forbid using `facts.toolName` for security logic. A `tool`
    // matcher IS toolName-based security logic, so it is refused here rather
    // than accepted and ignored. Matching on resources is strictly stronger.
    throw new RuleValidationError(
      `rule "${rule.id}": match.tool is not supported — match on resources ` +
        `(readOnlyOnly / pathPattern) instead. See PERMISSIONS.md §8.5.`,
    )
  }

  if (rule.match.command !== undefined && rule.match.command.kind !== "exact") {
    // §15.2: exact-only at v0.1. argv-prefix is DEFERRED (OD-4).
    throw new RuleValidationError(
      `rule "${rule.id}": only command matcher {kind:"exact"} is supported at v0.1`,
    )
  }
}

export function assertNoDuplicateIds(rules: readonly PermissionRule[]): void {
  const seen = new Set<string>()
  for (const rule of rules) {
    if (seen.has(rule.id)) {
      throw new RuleValidationError(`duplicate rule id "${rule.id}"`)
    }
    seen.add(rule.id)
  }
}

/**
 * Specificity on a DISCRETE scale, 0..4 (PERMISSIONS.md §9.3).
 *
 * Takes the MAX of the present criteria, never their sum. Summing would let a
 * rule matching two weak criteria outrank a rule matching one strong criterion,
 * which is hard to explain to a user.
 */
export function specificity(match: RuleMatch): number {
  const levels: number[] = []
  if (match.pathPattern !== undefined) {
    levels.push(isLiteralPattern(match.pathPattern) ? 4 : 3)
  }
  if (match.command !== undefined) levels.push(4)
  if (match.readOnlyOnly === true) levels.push(2)
  if (match.scope !== undefined) levels.push(2)
  if (match.tool !== undefined) levels.push(1)
  if (levels.length === 0) return 0
  return Math.max(...levels)
}

/**
 * Is this fact set read-only?
 *
 * Derived from `resources` — the single source of truth — NOT from the
 * `facts.readOnly` hint. PERMISSIONS.md §10.1 uses `readOnlyOnly` in every
 * profile, while §5.3 forbids reading `readOnly` for security logic. Deriving
 * it from `resources` satisfies both: identical profile semantics, and the
 * display-only hint is never consulted.
 */
export function isReadOnlyFactSet(facts: PermissionFacts): boolean {
  return !facts.resources.some(isMutating)
}

/**
 * May a profile's blanket allow-rule cover this fact set?
 *
 * NOT the same question as `isReadOnlyFactSet`, and conflating the two is what
 * left §18's evidence -> ASK mapping unenforced. An evidence retrieval IS
 * read-only; §18 asks about it anyway. So the gate `readOnlyOnly` needs has two
 * clauses: nothing MUTATES, and nothing is an operation the brief requires a
 * human to approve.
 *
 * With only the first clause, `isMutating` is false for every `splunk-search`
 * resource, so this was true for raw-evidence retrieval and for a whole hunt,
 * and every profile's `readOnlyOnly` allow-rule (specificity 2) beat its
 * empty-match ask/deny rule (specificity 0) — ALLOW under all five profiles,
 * `plan` and `deny-prompts` included.
 */
export function isUnattendedSafe(facts: PermissionFacts): boolean {
  return (
    isReadOnlyFactSet(facts) &&
    !facts.resources.some(requiresApproval) &&
    // A process/execute resource is not a mutation of the filesystem, but it is
    // also not something a profile may run without anyone looking: `rm -rf` and
    // `ls` are the same resource shape. §7's profiles use `readOnlyOnly` to mean
    // "may run unattended", and no process qualifies.
    !facts.resources.some((resource) => resource.kind === "process")
  )
}

export function matchesRule(rule: PermissionRule, facts: PermissionFacts): boolean {
  const match = rule.match

  if (match.readOnlyOnly === true && !isUnattendedSafe(facts)) return false

  if (match.pathPattern !== undefined) {
    // §15.6: pathPattern applies ONLY to filesystem resources. A Bash call has
    // none, so a path rule never matches it — deliberately, so that a rule
    // which looks like it guards writes cannot silently claim to guard Bash.
    const filePaths = facts.resources
      .filter((r) => r.kind === "filesystem")
      .map((r) => r.resolvedPath)
    if (filePaths.length === 0) return false
    if (!filePaths.some((path) => globMatch(path, match.pathPattern!))) return false
  }

  if (match.command !== undefined) {
    if (facts.command === undefined) return false
    if (match.command.kind === "exact") {
      if (facts.command.exactText !== match.command.text) return false
    } else {
      return false
    }
  }

  if (match.scope !== undefined && facts.scope !== match.scope) return false

  return true
}

export function allMatchingRules(
  rules: readonly PermissionRule[],
  facts: PermissionFacts,
): PermissionRule[] {
  return rules.filter((rule) => matchesRule(rule, facts))
}

/**
 * `selectWinner` — five tiers, NO early exit (PERMISSIONS.md §9.4).
 *
 * Exiting early on DENY would let a low-priority DENY beat a high-priority
 * ALLOW, and would make this function untestable in isolation.
 */
export function selectWinner(matched: readonly PermissionRule[]): PermissionRule | null {
  if (matched.length === 0) return null
  let candidates = [...matched]

  // Tier 1 — source precedence: CLI > SESSION > PERSISTED > PROFILE > BUILTIN
  const topSource = Math.max(...candidates.map((r) => sourceRank(r.source)))
  candidates = candidates.filter((r) => sourceRank(r.source) === topSource)

  // Tier 2 — numeric priority, higher wins
  const topPriority = Math.max(...candidates.map((r) => r.priority))
  candidates = candidates.filter((r) => r.priority === topPriority)

  // Tier 3 — matcher specificity
  const topSpecificity = Math.max(...candidates.map((r) => specificity(r.match)))
  candidates = candidates.filter((r) => specificity(r.match) === topSpecificity)

  // Tier 4 — fail-closed: DENY > ASK > ALLOW
  const topDecision = Math.max(...candidates.map((r) => decisionRank(r.decision)))
  candidates = candidates.filter((r) => decisionRank(r.decision) === topDecision)

  // Tier 5 — rule id, only for determinism
  candidates.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))

  return candidates[0] ?? null
}

/** The winning rule for a fact set, or null. Pure convenience for the coordinator. */
export function winnerFor(
  rules: readonly PermissionRule[],
  facts: PermissionFacts,
): PermissionRule | null {
  return selectWinner(allMatchingRules(rules, facts))
}
