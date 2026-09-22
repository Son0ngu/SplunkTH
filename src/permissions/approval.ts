/**
 * `ApprovalResolver` — design/PERMISSIONS.md §13.
 *
 * The ONLY place that knows about the terminal, the prompt, the EventBus or the
 * user. Swappable for an automated version (tests) or one that refuses
 * everything (`deny-prompts`, CI).
 *
 * There is NO persistent rule store yet, and nothing auto-approves. The default
 * resolver refuses.
 */

import { createInterface } from "node:readline/promises"

import type {
  ApprovalResolution,
  ApprovalResolver,
  AskDecision,
  PermissionFacts,
  PermissionRequest,
  PermissionRule,
  RuleStore,
} from "../types/permission.ts"

/** Refuses everything. The safe default when there is nobody to ask. */
export class DenyAllApprovalResolver implements ApprovalResolver {
  async resolve(): Promise<ApprovalResolution> {
    return { kind: "deny" }
  }
}

/** A scripted queue of answers, for tests. */
export class ScriptedApprovalResolver implements ApprovalResolver {
  readonly seen: AskDecision[] = []
  #queue: ApprovalResolution[]

  constructor(answers: readonly ApprovalResolution[]) {
    this.#queue = [...answers]
  }

  async resolve(ask: AskDecision): Promise<ApprovalResolution> {
    this.seen.push(ask)
    return this.#queue.shift() ?? { kind: "deny" }
  }
}

/** In-memory only — §16 `RuleStore`. Nothing is written to disk yet. */
export class InMemoryRuleStore implements RuleStore {
  #rules: PermissionRule[] = []

  add(rule: PermissionRule): void {
    if (this.#rules.some((r) => r.id === rule.id)) return
    this.#rules.push(rule)
  }

  remove(id: string): void {
    this.#rules = this.#rules.filter((r) => r.id !== id)
  }

  all(): readonly PermissionRule[] {
    return this.#rules
  }
}

export interface TerminalPrompt {
  ask(question: string): Promise<string>
  close(): void
}

export function createTerminalPrompt(): TerminalPrompt {
  const rl = createInterface({ input: process.stdin, output: process.stdout })
  return {
    ask: (question: string) => rl.question(question),
    close: () => rl.close(),
  }
}

export interface PromptApprovalOptions {
  prompt: TerminalPrompt
  /**
   * Show the FULL text, never an elided version (PERMISSIONS.md §15.5). A
   * command the user cannot fully read is a command they cannot meaningfully
   * approve.
   */
  describe(facts: PermissionFacts, ask: AskDecision): string
  ruleStore?: RuleStore
  onRuleSaved?: (rule: PermissionRule) => void
}

export class PromptApprovalResolver implements ApprovalResolver {
  #options: PromptApprovalOptions
  #counter = 0

  constructor(options: PromptApprovalOptions) {
    this.#options = options
  }

  async resolve(
    ask: AskDecision,
    request: PermissionRequest,
  ): Promise<ApprovalResolution> {
    const { prompt, describe, ruleStore, onRuleSaved } = this.#options

    const suggested = buildSuggestedRule(ask, request, () => {
      this.#counter += 1
      return this.#counter
    })

    const lines = [
      "",
      "── permission request ──────────────────────────────",
      describe(request.facts, ask),
      `reason: ${ask.reason}`,
    ]
    if (suggested !== null) {
      lines.push(`remember as: ${describeRule(suggested)}`)
      lines.push("  [y] allow once   [a] allow and remember   [n] deny")
    } else {
      lines.push("  [y] allow once   [n] deny")
    }
    lines.push("────────────────────────────────────────────────────")

    const answer = (await prompt.ask(`${lines.join("\n")}\n> `)).trim().toLowerCase()

    if (answer === "a" && suggested !== null) {
      ruleStore?.add(suggested)
      onRuleSaved?.(suggested)
      return { kind: "allow-and-save", rule: suggested }
    }
    if (answer === "y") return { kind: "allow-once" }
    return { kind: "deny" }
  }
}

/**
 * Build a rule that would remember this approval (§13.1).
 *
 * Returns null when no useful generalization exists — and, critically, when the
 * command appears to carry a secret. That check runs BEFORE the rule is built,
 * not at write time (§15.5).
 */
export function buildSuggestedRule(
  ask: AskDecision,
  request: PermissionRequest,
  nextId: () => number,
): PermissionRule | null {
  if (ask.suggestedRule !== undefined) return ask.suggestedRule

  const facts = request.facts
  const id = `S-suggested-${nextId()}`

  if (facts.command !== undefined) {
    if (looksSecretBearing(facts.command.exactText)) return null
    return {
      id,
      decision: "allow",
      match: { command: { kind: "exact", text: facts.command.exactText } },
      source: "SESSION",
      priority: 0,
      reason: `remembered command: ${facts.command.exactText}`,
    }
  }

  const files = facts.resources.filter((r) => r.kind === "filesystem")
  if (files.length > 0) {
    const paths = files.map((r) => r.resolvedPath)
    // Only a single explicit path generalizes usefully; a multi-path call has
    // no honest single-path rule.
    if (paths.length === 1 && paths[0] !== undefined) {
      if (looksSecretBearing(paths[0])) return null
      return {
        id,
        decision: "allow",
        match: { pathPattern: paths[0] },
        source: "SESSION",
        priority: 0,
        reason: `remembered path: ${paths[0]}`,
      }
    }
  }

  return null
}

const SECRET_PATTERNS: readonly RegExp[] = [
  /\b(?:password|passwd|pwd)\s*[:=]/i,
  /\b(?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret)\b/i,
  /\bsecret\b\s*[:=]/i,
  /\bBearer\s+[A-Za-z0-9._~+/-]{8,}/,
  /\bAuthorization\s*:/i,
  /\bsplunk[_-]?(?:token|hec)\b/i,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  /\b[A-Fa-f0-9]{32,}\b/,
]

/** Heuristic only. Used to SUPPRESS a suggested rule, never to authorize. */
export function looksSecretBearing(text: string): boolean {
  return SECRET_PATTERNS.some((pattern) => pattern.test(text))
}

function describeRule(rule: PermissionRule): string {
  const parts: string[] = []
  if (rule.match.command !== undefined && rule.match.command.kind === "exact") {
    parts.push(`command == ${JSON.stringify(rule.match.command.text)}`)
  }
  if (rule.match.pathPattern !== undefined) {
    parts.push(`path ~ ${rule.match.pathPattern}`)
  }
  if (rule.match.readOnlyOnly === true) parts.push("read-only only")
  return parts.length > 0 ? parts.join(" and ") : "everything"
}
