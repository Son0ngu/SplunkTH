/**
 * SPL as TEXT — the shared, quote-aware reader.
 *
 * WHY THIS EXISTS RATHER THAN A REGEX
 *
 * Every question this repository asks about SPL text is really a question about
 * its TERMS: which index does it name, does it carry a time bound, does it ask
 * for raw events. The tempting implementation is one regex per question, and it
 * is wrong for one reason that keeps recurring: a quoted value may contain
 * anything, including something that looks exactly like the thing being
 * searched for.
 *
 *     process_command_line="*earliest=-30d*"
 *
 * A regex over the raw string reads that as a 30-day bound. The query has no
 * time bound at all, and a guard that believes otherwise admits an unbounded
 * scan while reporting a bounded one. The same shape appears in the backtest
 * rebinding (`process_command_line="*IEX*"` must survive having a time term
 * removed from beside it) and in subsearch detection.
 *
 * So the splitter is the primitive, and it is ONE function rather than one per
 * caller, because two copies of it can drift — and a splitter that has drifted
 * is a guard that admits what its sibling refuses.
 *
 * It was private in `detection/backtest-query-adapter.ts` and is promoted here
 * unchanged, so that the guard and the adapter cannot disagree about where a
 * term ends.
 */

/**
 * Split SPL into whitespace-separated terms, treating a quoted run as ONE term.
 *
 * Both quote characters are honoured, and they do not nest. Inside a quoted
 * run a backslash takes the next character with it, as Splunk reads it and as
 * the one builder writes it (`escapeSplValue`): `"a\"b"` is one value holding
 * a quote, and `"a\\"` one ending in a backslash. Reading the escaped quote
 * as the end of the value split a value that holds a quote in two and swallowed
 * the rest of the search, time bound included, into a run that never closed:
 * every search naming such a value was refused.
 *
 * An unterminated quote consumes the rest of the string as one term. That is the
 * fail-closed reading — the alternative, treating the opening quote as literal,
 * would let a value's contents become terms, which is the failure this exists to
 * prevent.
 */
export function termsOutsideQuotes(text: string): readonly string[] {
  const terms: string[] = []
  let current = ""
  let quote: string | undefined
  let escaped = false
  for (const character of text) {
    if (quote !== undefined) {
      current += character
      if (escaped) escaped = false
      else if (character === "\\") escaped = true
      else if (character === quote) quote = undefined
      continue
    }
    if (character === '"' || character === "'") {
      quote = character
      current += character
      continue
    }
    if (/\s/.test(character)) {
      if (current.length > 0) terms.push(current)
      current = ""
      continue
    }
    current += character
  }
  if (current.length > 0) terms.push(current)
  return terms
}

/**
 * Whether the SPL contains a subsearch.
 *
 * A subsearch is a bracketed SPL fragment Splunk runs to produce arguments for
 * the outer search. `QueryGuard` cannot prove a bound on one: the inner search
 * has its own time semantics, its result feeds the outer search's terms, and a
 * parser that modelled all of that would be a second SPL implementation. The
 * repository generates none (grep of every composer: no `[`), so the honest
 * policy is to refuse them rather than to guess.
 *
 * Brackets inside a quoted value are not subsearches — `process_command_line=
 * "*[System.IO.File]*"` names a literal — which is why this reads terms rather
 * than the raw string.
 */
export function hasSubsearch(spl: string): boolean {
  return termsOutsideQuotes(spl).some((term) => {
    // A term is a subsearch if it carries a bracket OUTSIDE any quoted run
    // within it, which is the same question one level down.
    let quote: string | undefined
    let escaped = false
    for (const character of term) {
      if (quote !== undefined) {
        if (escaped) escaped = false
        else if (character === "\\") escaped = true
        else if (character === quote) quote = undefined
        continue
      }
      if (character === '"' || character === "'") {
        quote = character
        continue
      }
      if (character === "[" || character === "]") return true
    }
    return false
  })
}

/**
 * A term with the punctuation a term can wear stripped from its ends.
 *
 * `(earliest=-30d` and `earliest=-30d)` are the same term as `earliest=-30d`.
 * Splunk's grammar does not allow a time modifier inside parentheses in
 * practice, but a caller may write one, and reading it as a *different* term
 * would report the query as unbounded — a false DENY on a query that is in fact
 * bounded, which is the one direction of error this must not make silently.
 *
 * Only leading `(`/`|` and trailing `)`/`|` are removed. A trailing quote is
 * NOT removed, because a quote is how a value is delimited and stripping it here
 * would make `"1470009600"` and `1470009600` indistinguishable before the reader
 * that is supposed to tell them apart.
 */
export function bareTerm(term: string): string {
  return term.replace(/^[(|]+/, "").replace(/[)|]+$/, "")
}

/**
 * Whether a string can appear as a bare SPL FIELD term.
 *
 * Dots and hyphens are allowed (field names may contain them); colons are not
 * valid in a field name. The point is not to model every legal field name but
 * to exclude the punctuation that would end a term or start a command: a value
 * containing whitespace, `|`, `=`, quotes or backticks is a different query.
 */
export function isBareFieldIdentifier(value: string): boolean {
  // `{}` marks a multivalue or nested field as the platform names it
  // (`part_filename{}`, `answers{}.name`). A pair of braces with nothing
  // between them ends no term and starts no command.
  return /^[A-Za-z_][A-Za-z0-9_.-]*(\{\}[A-Za-z0-9_.-]*)*$/.test(value)
}

/**
 * Whether a string can appear as a bare index or sourcetype name.
 * Sourcetypes legitimately contain colons (`WinEventLog:Security`).
 */
export function isSafeIndexOrSourcetype(value: string): boolean {
  return /^[A-Za-z0-9_][A-Za-z0-9_.:-]*$/.test(value)
}
