/**
 * What kind of value a field holds, and which sources a brief is about.
 *
 * Two questions an estate with hundreds of sourcetypes makes unavoidable, and
 * that field NAMES cannot answer (every product spells them its own way):
 *
 * - which fields of different sources hold the same kind of thing, so a value
 *   seen in one can be looked for in another;
 * - which sources are worth showing a planner for this brief, so its prompt
 *   holds a handful of field lists and not every one.
 *
 * Both are answered from what was observed: sample values for the first,
 * the words of the brief against the names the estate itself uses for the
 * second. Nothing here names a product or a dataset.
 */

/** The kinds of value a field can be recognised as holding. */
export type FieldKind = "address" | "domain" | "url" | "path" | "hash" | "email" | "time" | "number"

const SHAPES: readonly [FieldKind, RegExp][] = [
  ["address", /^(?:\d{1,3}\.){3}\d{1,3}$|^(?=.*:)[0-9a-f:]{3,39}$/i],
  ["email", /^[^\s@]+@[^\s@]+\.[a-z]{2,}$/i],
  ["url", /^[a-z][a-z0-9+.-]*:\/\/\S+$/i],
  ["hash", /^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$/i],
  ["time", /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}/],
  ["number", /^-?\d+(?:\.\d+)?$/],
  ["path", /^(?:[a-z]:\\|\\\\|\/)\S*$/i],
  ["domain", /^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9])?\.)+[a-z]{2,}$/i],
]

/**
 * The kind every sample agrees on, or none. One sample that does not fit
 * means the field is not reliably of that kind, and saying nothing is the
 * honest answer.
 */
export function fieldKind(samples: readonly string[]): FieldKind | undefined {
  const values = samples.map((sample) => sample.trim()).filter((sample) => sample !== "")
  if (values.length === 0) return undefined
  return SHAPES.find(([, shape]) => values.every((value) => shape.test(value)))?.[0]
}

/** The words of a text that can match a name: lowercase, three letters or more, plural folded. */
export function words(text: string): Set<string> {
  const found = new Set<string>()
  for (const raw of text
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)) {
    if (raw.length < 3) continue
    found.add(/(?:ss|x|z|ch|sh)es$/.test(raw) ? raw.slice(0, -2) : raw.length > 4 && raw.endsWith("s") && !raw.endsWith("ss") ? raw.slice(0, -1) : raw)
  }
  return found
}

/**
 * How much a source's own names have in common with a brief: a word of the
 * brief found in the source's name counts three times a word found in a field
 * name. A crude measure on purpose: it ranks, it does not decide. A source
 * left out by it can still be opened by naming it.
 */
export function sourceRelevance(brief: ReadonlySet<string>, source: { readonly name: string; readonly fields: readonly string[] }): number {
  const inName = words(source.name)
  const inFields = new Set(source.fields.flatMap((field) => [...words(field)]))
  let score = 0
  for (const word of brief) score += inName.has(word) ? 3 : inFields.has(word) ? 1 : 0
  return score
}
