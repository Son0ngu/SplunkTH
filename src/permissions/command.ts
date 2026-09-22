/**
 * Command text helpers — design/PERMISSIONS.md §15.
 *
 * Both are PURE. `normalizeCommandText` produces the rule-matching key;
 * `detectShellSyntax` is INFORMATIONAL ONLY and never gates authorization
 * (§15.3) — exact matching is already safe against `&&`, because
 * "git status && rm -rf ~" is simply a different string from "git status".
 */

/**
 * Minimal normalization: trim, collapse runs of whitespace.
 *
 * Do NOT touch quoting, reorder tokens, or drop anything (§15.4). Aggressive
 * normalization would make two semantically different commands share one rule.
 */
export function normalizeCommandText(commandText: string): string {
  return commandText.trim().replace(/\s+/g, " ")
}

const SHELL_METACHARACTERS = /[;&|<>$`(){}[\]*?~!\n\r]|\|\||&&/

export function detectShellSyntax(commandText: string): boolean {
  return SHELL_METACHARACTERS.test(commandText)
}

/** Token 0. Display only — never a security boundary (§15.1). */
export function firstToken(commandText: string): string | undefined {
  const normalized = normalizeCommandText(commandText)
  if (normalized === "") return undefined
  const token = normalized.split(" ")[0]
  return token === "" ? undefined : token
}
