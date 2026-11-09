/**
 * `DetectionIR` — the parsed form of a `DetectionCandidate`'s rule.
 *
 * DET-01 §2. The design constraint that shapes every line of this file:
 *
 *   **The IR is inert data.** It is a description of a rule, not a rule. There
 *   is no method here that runs anything, and the module does not import a
 *   provider. A parsed rule that could execute would BECOME the QueryGuard
 *   bypass — not by anyone's decision, but by accident, because the backtester
 *   that consumes this IR legitimately executes queries and would simply have
 *   been handed a second way to do it.
 *
 * So `parseDetection` takes a candidate and returns a plain object. Every gate
 * downstream reads the object; none of them re-reads the SPL string.
 *
 * WHY A STRUCTURED IR RATHER THAN REGEXES AT EACH GATE
 *
 * Three separate components need to know "does this rule scope an index", "does
 * it bound time", "does it use `transaction`". If each one parses the string
 * itself they will disagree — not immediately, and rarely on the rules anyone
 * looks at, but on the one rule whose clause spacing differed. The IR is the
 * single parse, so a disagreement becomes impossible rather than unlikely.
 *
 * WHAT "unparsed" IS FOR
 *
 * A clause this grammar does not recognise is RETAINED, not dropped. The failure
 * that prevents: a parser that silently discards what it does not understand
 * produces an IR describing a different rule than the candidate carries, and
 * every downstream gate then reasons about the wrong rule while reporting on the
 * right one. `DetectionValidator` refuses outright when `unparsed` is non-empty,
 * which makes the grammar's coverage an enforced precondition rather than a
 * hope.
 */

import type { DetectionCandidate } from "../types/detection.ts"

/** Comparison of a field against a value, in the rule's discriminating condition. */
export interface IRPredicate {
  field: string
  operator: "equals" | "contains" | "matches" | "in"
  value: string
  /** The clause as written, so a reviewer can check the parse against the rule. */
  clause: string
}

/** A value the rule EXCLUDES — the difference between the rule and its hunt. */
export interface IRExclusion {
  field: string
  pattern: string
  literal: string
}

/**
 * How a command behaves, in the vocabulary `QueryGuard` already uses.
 *
 * `legacy` is not this module's opinion. The guard's `EXPENSIVE_COMMANDS` table
 * is where `transaction` / `join` / `map` are named, and `DetectionValidator`
 * asserts the two agree rather than trusting that they were written from the
 * same belief.
 */
export interface IRCommand {
  name: string
  classification: "streaming" | "aggregating" | "legacy"
}

/** A clause the grammar could not describe. Non-empty ⇒ the validator refuses. */
export interface IRUnparsedClause {
  text: string
  /** Index into `sourceSpl`, so the clause can be located in the rule. */
  offset: number
}

export interface DetectionIRSearch {
  indexes: readonly string[]
  sourcetypes: readonly string[]
  /** True when the rule scopes to every readable index — a refusal, not a warning. */
  unscopedIndex: boolean
}

/**
 * §2: the parsed rule.
 *
 * Every field is readonly and every value is data. There is deliberately no
 * `execute`, no `toSearch`, no provider reference — see the module header.
 */
export interface DetectionIR {
  /** `ir-<candidate.id>`, so an IR is attributable to the rule it describes. */
  id: string
  candidateId: string
  /** Retained verbatim. The IR describes this string; it never replaces it. */
  sourceSpl: string
  search: DetectionIRSearch
  predicates: readonly IRPredicate[]
  fieldsRead: readonly string[]
  fieldsProjected: readonly string[]
  exclusions: readonly IRExclusion[]
  commands: readonly IRCommand[]
  /**
   * A hunt query bounds its time range; a production rule must not. Which one
   * this is belongs here so no gate re-derives it from the text.
   */
  timeSemantics: "open" | "bounded"
  declaredLookbackSeconds?: number
  unparsed: readonly IRUnparsedClause[]
}

/** Commands whose classification is determined by name rather than by position. */
const AGGREGATING_COMMANDS = new Set([
  "stats",
  "eventstats",
  "streamstats",
  "chart",
  "timechart",
  "top",
  "rare",
  "sistats",
  "tstats",
])

const STREAMING_COMMANDS = new Set([
  "where",
  "eval",
  "fields",
  "table",
  "rename",
  "rex",
  "search",
  "dedup",
  "sort",
  "head",
  "tail",
  "fillnull",
  "lookup",
  "regex",
  "convert",
  "bin",
  "format",
  "replace",
  "reverse",
  "fieldformat",
  "mvexpand",
  "spath",
  "iplocation",
])

/**
 * §3 / §16: the commands that make a rule unshippable.
 *
 * This set is not a policy. The policy is `QueryGuard`'s `EXPENSIVE_COMMANDS`,
 * which decides severity and remedy. This set exists so the IR can DESCRIBE a
 * rule faithfully — including describing a rule the guard will refuse — and
 * `DetectionValidator` asserts the two agree, so the description cannot drift
 * from the decision.
 */
const LEGACY_COMMANDS = new Set(["transaction", "join", "map", "append", "appendcols", "selfjoin"])

/**
 * §2: parse a candidate's rule into inert data.
 *
 * Deterministic: the same candidate produces a deeply equal IR on every run, and
 * changing one clause changes only the fields that clause determines. That
 * second property is what makes an IR diffable, and an undiffable IR cannot be
 * reviewed by a human — which would defeat the point of having one.
 */
export function parseDetection(candidate: DetectionCandidate): DetectionIR {
  const spl = candidate.spl
  const clauses = splitClauses(spl)

  const indexes: string[] = []
  const sourcetypes: string[] = []
  const predicates: IRPredicate[] = []
  const exclusions: IRExclusion[] = []
  const fieldsRead: string[] = []
  const fieldsProjected: string[] = []
  const commands: IRCommand[] = []
  const unparsed: IRUnparsedClause[] = []
  let unscopedIndex = false
  let declaredLookbackSeconds: number | undefined

  for (const clause of clauses) {
    const at = clause.offset
    const text = clause.text.trim()
    if (text.length === 0) continue

    // ── base search: index / sourcetype scope ────────────────────────────────
    if (text === "search" || text.startsWith("search ")) {
      const terms = splitTerms(text.replace(/^search\s*/, ""))
      const pendingPredicates: IRPredicate[] = []
      for (let index = 0; index < terms.length; index += 1) {
        const term = terms[index]!
        if (term === "(") continue
        if (term === ")") {
          predicates.push(...pendingPredicates)
          pendingPredicates.length = 0
          continue
        }
        // A base-search `NOT` is an EXCLUSION, and the builder puts it here
        // rather than after a pipe. Reading its literals as predicates would
        // describe the rule as requiring the benign behaviour it exists to
        // exclude — the inversion this branch prevents.
        if (term === "NOT") {
          const consumed = readNotClause(terms, index)
          const parsed = parseExclusion(consumed.text)
          if (parsed.length === 0) {
            unparsed.push({ text: consumed.text, offset: at + text.indexOf(term) })
          } else {
            exclusions.push(...parsed)
          }
          index = consumed.nextIndex
          continue
        }
        // An OR joins two spellings of the SAME condition. The builder emits
        // `(f="*A*" OR f="*B*")`, and recording `OR` as a clause would describe
        // the rule's structure as syntax the grammar failed to understand.
        if (term === "OR") continue
        const index_ = /^index=(.*)$/.exec(term)
        if (index_ !== null) {
          const value = unquote(index_![1]!)
          if (value === "*") unscopedIndex = true
          else if (value.length > 0) push(indexes, value)
          continue
        }
        const sourcetype = /^sourcetype=(.*)$/.exec(term)
        if (sourcetype !== null) {
          push(sourcetypes, unquote(sourcetype[1]!))
          continue
        }
        const lookback = /^(?:earliest|latest)=(-?\d+)([smhd])$/.exec(term)
        if (lookback !== null) {
          const seconds =
            Number(lookback[1]) * { s: 1, m: 60, h: 3600, d: 86400 }[lookback[2] as "s" | "m" | "h" | "d"]
          // `earliest=-30d` is a lookback; `earliest=0` is an absolute point and
          // does not describe how far back the rule reaches, so only a negative
          // relative term sets the bound.
          if (seconds < 0) declaredLookbackSeconds = Math.max(declaredLookbackSeconds ?? 0, Math.abs(seconds))
          continue
        }
        const predicate = asPredicate(term)
        if (predicate !== undefined) {
          pendingPredicates.push(predicate)
          push(fieldsRead, predicate.field)
          continue
        }
        unparsed.push({ text: term, offset: at + text.indexOf(term) })
      }
      // An unclosed group still records its conditions; the parenthesis is
      // structure, and losing a condition over a missing `)` would understate
      // what the rule matches — the direction that matters.
      predicates.push(...pendingPredicates)
      continue
    }

    // ── pipe commands ────────────────────────────────────────────────────────
    const [name, ...rest] = splitTerms(text).filter((term) => term !== "(" && term !== ")")
    if (name === undefined) continue

    if (name === "NOT") {
      const exclusionsHere = parseExclusion(text)
      if (exclusionsHere.length === 0) {
        unparsed.push({ text, offset: at })
      } else {
        exclusions.push(...exclusionsHere)
      }
      continue
    }

    if (name === "fields") {
      // `fields host_name` PROJECTS; `fields - a b` REMOVES, which also means the
      // rule reads them. Both matter, and conflating them would describe a rule
      // as outputting a field it deletes.
      const removing = rest[0] === "-" || rest[0] === "+"
      for (const field of rest.slice(removing ? 1 : 0)) {
        if (/^[A-Za-z_][\w.]*$/.test(field)) {
          push(fieldsProjected, field)
          push(fieldsRead, field)
        }
      }
      commands.push({ name, classification: "streaming" })
      continue
    }

    const classification = LEGACY_COMMANDS.has(name)
      ? "legacy"
      : AGGREGATING_COMMANDS.has(name)
        ? "aggregating"
        : STREAMING_COMMANDS.has(name)
          ? "streaming"
          : undefined

    if (classification === undefined) {
      unparsed.push({ text, offset: at })
      continue
    }
    commands.push({ name, classification })

    if (classification === "aggregating") {
      const byIndex = rest.indexOf("by")
      for (const field of byIndex >= 0 ? rest.slice(byIndex + 1) : rest) {
        if (/^[A-Za-z_][\w.]*$/.test(field)) push(fieldsProjected, field)
      }
    }

    // Fields named in predicates and functions anywhere in the pipeline are
    // READ, whichever command they appear under.
    for (const term of rest) {
      const predicate = asComparison(term)
      if (predicate !== undefined) {
        push(fieldsRead, predicate.field)
        // A predicate in a funnel is also part of the rule's discriminating
        // condition, not merely a field usage — a rule narrowed by a `where` is
        // narrowed, and the validator judges the narrowings wherever they sit.
        predicates.push(predicate)
      }
      for (const match of term.matchAll(/([A-Za-z_][\w.]*)\s*\(/g)) {
        const field = match[1]!
        if (!["max", "min", "count", "sum", "avg", "dc", "values", "if", "case", "match", "coalesce"].includes(field)) {
          push(fieldsRead, field)
        }
      }
    }
  }

  return {
    id: `ir-${candidate.id}`,
    candidateId: candidate.id,
    sourceSpl: spl,
    search: {
      indexes,
      sourcetypes,
      unscopedIndex,
    },
    predicates,
    fieldsRead,
    fieldsProjected,
    exclusions,
    commands,
    timeSemantics: declaredLookbackSeconds === undefined ? "open" : "bounded",
    ...(declaredLookbackSeconds === undefined ? {} : { declaredLookbackSeconds }),
    unparsed,
  }
}

// ── internals ───────────────────────────────────────────────────────────────

interface Clause {
  text: string
  offset: number
}

/**
 * Split on pipes, tracking offsets, and honouring quotes.
 *
 * A pipe inside a quoted value is not a pipe. Splitting naively on `|` is the
 * classic way a parser reports a clause that does not exist and then reports
 * itself as failing to understand the rule.
 */
function splitClauses(spl: string): readonly Clause[] {
  const clauses: Clause[] = []
  let start = 0
  let quote: string | undefined
  for (let index = 0; index < spl.length; index += 1) {
    const character = spl[index]!
    if (quote !== undefined) {
      if (character === quote) quote = undefined
      continue
    }
    if (character === '"' || character === "'") {
      quote = character
      continue
    }
    if (character === "|") {
      clauses.push({ text: spl.slice(start, index), offset: start })
      start = index + 1
    }
  }
  clauses.push({ text: spl.slice(start), offset: start })
  return clauses
}

/**
 * Split on whitespace, honouring quotes, with parentheses as their own terms.
 *
 * Parentheses are structural: the builder emits `(f="*A*" OR f="*B*")`, and a
 * tokenizer that glued `"*IEX*")` together would report the rule's own grouping
 * as a clause the grammar cannot describe — which is the parser failing at its
 * one job, reported as a defect in the rule.
 */
function splitTerms(text: string): readonly string[] {
  const terms: string[] = []
  let current = ""
  let quote: string | undefined
  const flush = () => {
    if (current.length > 0) terms.push(current)
    current = ""
  }
  for (const character of text) {
    if (quote !== undefined) {
      current += character
      if (character === quote) quote = undefined
      continue
    }
    if (character === '"' || character === "'") {
      quote = character
      current += character
      continue
    }
    if (character === "(" || character === ")") {
      flush()
      terms.push(character)
      continue
    }
    if (/\s/.test(character)) {
      flush()
      continue
    }
    current += character
  }
  flush()
  return terms
}

function unquote(value: string): string {
  return value.replace(/^["']|["']$/g, "")
}

/** A bare field comparison, in the `field=value` form Splunk uses. */
function asPredicate(term: string): IRPredicate | undefined {
  const comparison = asComparison(term)
  if (comparison !== undefined) return comparison
  // `NOT field=value` and `field!=value` are exclusions in a base search; the
  // parser records those through `NOT`/`!=` handling rather than here.
  return undefined
}

const COMPARISON = /^([A-Za-z_][\w.]*)\s*(!=|=|>=|<=|>|<)\s*(.+)$/

function asComparison(term: string): IRPredicate | undefined {
  const match = COMPARISON.exec(term)
  if (match === null) return undefined
  const [, field, operator, rawValue] = match
  const value = unquote(rawValue!)
  const hasWildcard = value.includes("*")
  return {
    field: field!,
    operator: operator === "=" ? (hasWildcard ? "matches" : "equals") : hasWildcard ? "contains" : "equals",
    value,
    clause: term,
  }
}

/**
 * Collect the terms a base-search `NOT` negates.
 *
 * `NOT (a="x" OR b="y")` is consumed to its matching close parenthesis so no
 * term inside becomes a positive predicate. `NOT a="x"` consumes one term.
 * A `NOT` with nothing parseable after it consumes only itself, leaving the
 * caller to record it as unparsed rather than inventing an exclusion.
 */
function readNotClause(
  terms: readonly string[],
  index: number,
): { text: string; nextIndex: number } {
  if (terms[index + 1] === "(") {
    let depth = 0
    for (let cursor = index + 1; cursor < terms.length; cursor += 1) {
      if (terms[cursor] === "(") depth += 1
      else if (terms[cursor] === ")") {
        depth -= 1
        if (depth === 0) {
          return {
            text: terms.slice(index, cursor + 1).join(" "),
            nextIndex: cursor,
          }
        }
      }
    }
    // An unclosed group still describes what follows it; dropping those
    // exclusions would lose the part of the rule that matters most.
    return { text: terms.slice(index).join(" "), nextIndex: terms.length - 1 }
  }
  if (index + 1 >= terms.length) return { text: terms[index]!, nextIndex: index }
  return {
    text: `${terms[index]!} ${terms[index + 1]!}`,
    nextIndex: index + 1,
  }
}

/**
 * `NOT (...)` and `NOT field=value`, as structured exclusions.
 *
 * Exclusions are what stop a rule firing on the benign behaviour the hunt's
 * fixture deliberately includes. Leaving them inside a substring would mean the
 * one part of the rule that distinguishes it from its hunt is the part nothing
 * downstream can see.
 */
function parseExclusion(text: string): readonly IRExclusion[] {
  const body = text.replace(/^NOT\s*/, "").trim()
  const inner = body.startsWith("(") && body.endsWith(")") ? body.slice(1, -1) : body
  const conditions = inner.split(/\s+OR\s+/)
  const exclusions: IRExclusion[] = []
  for (const condition of conditions) {
    const negated = /^NOT\s+/.test(condition)
    const withoutNot = condition.replace(/^NOT\s+/, "").trim()
    for (const term of splitTerms(withoutNot)) {
      const comparison = COMPARISON.exec(term)
      if (comparison === null) continue
      const [, field, operator, rawValue] = comparison
      const literal = unquote(rawValue!)
      // `!=` inside a NOT, and `=` inside a NOT, both exclude. The operator's
      // sense is inverted by the enclosing NOT, and recording the literal is
      // what matters for review.
      void operator
      void negated
      exclusions.push({ field: field!, pattern: literal, literal })
    }
  }
  return exclusions
}

function push(list: string[], value: string): void {
  if (!list.includes(value)) list.push(value)
}
