/**
 * SPL risk analysis — PURE, no I/O.
 *
 * This module exists because of the trust rule the file/process split already
 * established: an adapter declares what it WANTS, and the coordinator computes
 * what is TRUE. A planner that hands over a candidate SPL and also asserts
 * `usesAllIndexes: false` is making a claim about its own query — exactly the
 * kind of self-certification the adapter trust boundary forbids.
 *
 * So the flags policy is judged on are derived HERE, from the query text, and
 * the planner's own opinion is never consulted.
 *
 * It is a SCANNER, not a parser. It must be honest about that: it looks for
 * constructs, it does not understand SPL semantics. That is sufficient for the
 * job because every check it feeds is a DENY-or-REWRITE gate where a false
 * positive costs a rewrite and a false negative would cost safety — so it is
 * written to over-report rather than to miss. Comments and quoted strings are
 * stripped first so that `... | where comment="transaction"` does not trip the
 * transaction check.
 */

import type { SplunkSearchOperation } from "../types/permission.ts"

export interface SplRiskAnalysis {
  /** `index=*` or a bare `index` wildcard appears as a search term. */
  usesAllIndexes: boolean
  usesTransaction: boolean
  usesJoin: boolean
  usesMap: boolean
  /** Indexes literally named in `index=` terms, in first-seen order. */
  declaredIndexes: string[]
  /** Sourcetypes literally named in `sourcetype=` terms. */
  declaredSourcetypes: string[]
  /** `earliest=`/`latest=` literals found, for reporting. NOT authoritative. */
  hasExplicitTimeBound: boolean
  /** The constructs that triggered each flag, for a reviewable reason string. */
  evidence: string[]
  /** Command-position tokens that write, exfiltrate, or execute. */
  forbiddenCommands: string[]
}

const EXPENSIVE_COMMANDS = ["transaction", "join", "map"] as const

/**
 * Commands that WRITE, EXFILTRATE, or EXECUTE on the backend. They are never
 * emitted by this repository's composers, so seeing one means the SPL reached
 * the transport by a path the pipeline does not own.
 */
const FORBIDDEN_COMMANDS = [
  "delete",
  "collect",
  "outputlookup",
  "outputcsv",
  "sendemail",
  "script",
  "run",
  "rest",
  "append",
  "appendcols",
  "tscollect",
  "mcollect",
  "dbxquery",
] as const

/**
 * Remove quoted strings and comments so a construct named inside DATA is not
 * read as a construct. SPL strings are single- or double-quoted; comments start
 * with a backtick-to-end-of-line.
 */
function stripLiterals(spl: string): string {
  let out = ""
  let quote: string | undefined
  for (let i = 0; i < spl.length; i += 1) {
    const ch = spl[i]
    if (quote !== undefined) {
      if (ch === "\\") {
        i += 1
        continue
      }
      if (ch === quote) quote = undefined
      continue
    }
    if (ch === "'" || ch === '"') {
      quote = ch
      continue
    }
    if (ch === "`") {
      // Comment to end of line.
      while (i < spl.length && spl[i] !== "\n") i += 1
      continue
    }
    out += ch
  }
  return out
}

/** Extract the values of `key=value` search terms, unquoted, in order. */
function termValues(spl: string, key: string): string[] {
  const values: string[] = []
  const pattern = new RegExp(`(?:^|[\\s|([])${key}\\s*=\\s*("[^"]*"|'[^']*'|[^\\s|)\\]"]+)`, "gi")
  for (const match of spl.matchAll(pattern)) {
    const raw = match[1]
    if (raw === undefined) continue
    values.push(raw.replace(/^["']|["']$/g, ""))
  }
  return values
}

/**
 * Analyse a candidate SPL for the constructs policy cares about.
 *
 * `operation` is accepted so the caller can assert the analysis matches the
 * declared operation; the analysis itself does not depend on it.
 */
export function analyseSpl(spl: string, operation: SplunkSearchOperation): SplRiskAnalysis {
  const evidence: string[] = []
  const scanned = stripLiterals(spl)

  // ── index=* / index=*something ────────────────────────────────────────────
  const indexes = termValues(scanned, "index")
  const wildcardIndexes = indexes.filter((value) => value.includes("*"))
  const usesAllIndexes = wildcardIndexes.length > 0
  if (usesAllIndexes) {
    evidence.push(`index wildcard: ${wildcardIndexes.map((i) => `index=${i}`).join(", ")}`)
  }

  // ── sourcetypes (no wildcard treatment; reported for the audit trail) ─────
  const sourcetypes = termValues(scanned, "sourcetype")

  // ── expensive commands, as command-position tokens ───────────────────────
  // Matched after a pipe so `... | stats count(transaction)` is not a hit.
  const commandTokens = [...scanned.matchAll(/\|\s*([a-zA-Z_][a-zA-Z0-9_]*)/g)].map((m) =>
    (m[1] ?? "").toLowerCase(),
  )
  const flags: Record<string, boolean> = {}
  for (const command of EXPENSIVE_COMMANDS) {
    const hit = commandTokens.includes(command)
    flags[command] = hit
    if (hit) evidence.push(`expensive command: ${command}`)
  }

  const forbiddenCommands = commandTokens.filter((command) =>
    (FORBIDDEN_COMMANDS as readonly string[]).includes(command),
  )
  for (const command of forbiddenCommands) {
    evidence.push(`forbidden command: ${command}`)
  }

  // ── time bounds ───────────────────────────────────────────────────────────
  const hasEarliest = /\b(earliest|earliest_time)\s*=/.test(scanned)
  const hasLatest = /\b(latest|latest_time)\s*=/.test(scanned)
  const hasExplicitTimeBound = hasEarliest || hasLatest

  // `metadata` reads no events, so it is never a raw-event request.
  const rawEventRequest = operation === "evidence"

  return {
    usesAllIndexes,
    usesTransaction: flags["transaction"] === true,
    usesJoin: flags["join"] === true,
    usesMap: flags["map"] === true,
    declaredIndexes: indexes.filter((value) => !value.includes("*")),
    declaredSourcetypes: sourcetypes,
    hasExplicitTimeBound,
    evidence,
    forbiddenCommands,
  }
}
