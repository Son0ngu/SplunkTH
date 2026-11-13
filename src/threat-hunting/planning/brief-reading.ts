/**
 * What a brief claims, read from its words: the telemetry concepts it needs,
 * the dimensions it says stand out, and the side the acting source is on.
 *
 * Three readers, in order: the built-in table, the vocabulary analysts have
 * approved, and a model when those two leave the brief unread. Whatever reads
 * it, the reading selects only from the closed lists below and every item
 * cites the words of the brief it came from. A model's item whose words are not
 * in the brief, or whose value is not on a list, is dropped. The reading is
 * shown at plan approval, where an analyst may change it, and the hunt acts on
 * the approved one: it decides what is searched and what `supported` requires.
 */

import { CONCEPT, normaliseBrief, tableReading } from "./threat-interpreter.ts"

export const BRIEF_CONCEPTS: readonly string[] = Object.values(CONCEPT)
export const BRIEF_DIMENSIONS = ["volume", "breadth", "length", "linkage"] as const
export const BRIEF_SCOPES = ["external", "internal"] as const
export const VOCABULARY_KINDS = ["concept", "dimension", "scope"] as const

export type BriefDimension = (typeof BRIEF_DIMENSIONS)[number]
export type BriefScope = (typeof BRIEF_SCOPES)[number]
export type VocabularyKind = (typeof VOCABULARY_KINDS)[number]
export type BriefOrigin = "table" | "vocabulary" | "model" | "analyst"

export interface BriefItem<T extends string = string> {
  readonly value: T
  /** The words of the brief this item was read from, normalised (and masked when a model read them). */
  readonly quote: string
  readonly origin: BriefOrigin
}

export interface BriefReading {
  readonly concepts: readonly BriefItem[]
  readonly dimensions: readonly BriefItem<BriefDimension>[]
  readonly scope?: BriefItem<BriefScope>
  /** What could not be settled, for the analyst: a model that failed, two readers that disagree. */
  readonly uncertainty: readonly string[]
  /** Needs no concept on the list covers (out of memory, say): reported, never searched. */
  readonly unsupported: readonly { readonly need: string; readonly quote: string }[]
  /** The model that read it, when one did. */
  readonly model?: string
}

/** A phrase that means one member of a closed list. */
export interface VocabularyEntry {
  readonly phrase: string
  readonly kind: VocabularyKind
  readonly value: string
}

export interface ProposedPhrase extends VocabularyEntry {
  readonly quote: string
}

export const MAX_PHRASE_WORDS = 4
const MAX_MODEL_CONCEPTS = 8
const MAX_MODEL_PHRASES = 10
const MAX_MODEL_NEEDS = 5
const MAX_QUOTE_CHARS = 200
const MAX_NEED_CHARS = 60

/** Whether `value` is on the closed list for `kind`. */
export function onList(kind: VocabularyKind, value: string): boolean {
  if (kind === "concept") return BRIEF_CONCEPTS.includes(value)
  if (kind === "dimension") return (BRIEF_DIMENSIONS as readonly string[]).includes(value)
  return (BRIEF_SCOPES as readonly string[]).includes(value)
}

/** A phrase as it is kept and matched: normalised, 1 to 4 words, no placeholder, no bare punctuation. */
export function phraseOf(raw: string): string | undefined {
  const phrase = normaliseBrief(raw)
  const words = phrase.split(" ").filter((word) => word !== "")
  if (phrase.length < 3 || words.length === 0 || words.length > MAX_PHRASE_WORDS) return undefined
  if (phrase.includes("<") || !/[\p{L}\p{N}]/u.test(phrase)) return undefined
  return phrase
}

/** Whether a normalised brief contains the phrase as whole words. */
export function containsPhrase(normalised: string, phrase: string): boolean {
  const escaped = phrase.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
  return new RegExp(`(?<![\\p{L}\\p{N}])${escaped}(?![\\p{L}\\p{N}])`, "u").test(normalised)
}

export function emptyReading(): BriefReading {
  return { concepts: [], dimensions: [], uncertainty: [], unsupported: [] }
}

/** The table's reading plus the approved vocabulary's: no model, the same answer every time. */
export function readDeterministic(brief: string, vocabulary: readonly VocabularyEntry[]): BriefReading {
  const normalised = normaliseBrief(brief)
  const table = tableReading(normalised)
  const concepts: BriefItem[] = table.concepts.map((item) => ({ ...item, origin: "table" }))
  const dimensions: BriefItem<BriefDimension>[] = table.dimensions
    .filter((item): item is { value: BriefDimension; quote: string } => (BRIEF_DIMENSIONS as readonly string[]).includes(item.value))
    .map((item) => ({ ...item, origin: "table" }))
  const scopes: BriefItem<BriefScope>[] = table.scope === undefined ? [] : [{ ...table.scope, origin: "table" }]
  for (const entry of vocabulary) {
    if (!onList(entry.kind, entry.value) || !containsPhrase(normalised, entry.phrase)) continue
    const item = { value: entry.value, quote: entry.phrase, origin: "vocabulary" as const }
    if (entry.kind === "concept" && !concepts.some((known) => known.value === entry.value)) concepts.push(item)
    if (entry.kind === "dimension" && !dimensions.some((known) => known.value === entry.value)) dimensions.push(item as BriefItem<BriefDimension>)
    if (entry.kind === "scope" && !scopes.some((known) => known.value === entry.value)) scopes.push(item as BriefItem<BriefScope>)
  }
  const distinctScopes = [...new Set(scopes.map((scope) => scope.value))]
  return {
    concepts,
    dimensions,
    ...(distinctScopes.length === 1 ? { scope: scopes[0]! } : {}),
    uncertainty: distinctScopes.length > 1 ? ["The brief places the acting source both inside and outside the estate; no side is assumed."] : [],
    unsupported: [],
  }
}
/** Whether a reading leaves the brief unread enough to ask a model: no concept, or no dimension. */
export function needsModel(reading: BriefReading): boolean {
  return reading.concepts.length === 0 || reading.dimensions.length === 0
}

/**
 * A model's answer, kept only where it holds: values on the lists, quotes that
 * are words of the (masked) brief, phrases inside the quote of an item they
 * mean. Everything else is dropped without a word to the model.
 */
export function validateModelReading(
  raw: Readonly<Record<string, unknown>>,
  maskedBrief: string,
  model: string,
): { readonly reading: BriefReading; readonly phrases: readonly ProposedPhrase[] } {
  const brief = normaliseBrief(maskedBrief)
  const quoted = (value: unknown): string | undefined => {
    if (typeof value !== "string") return undefined
    const quote = normaliseBrief(value).slice(0, MAX_QUOTE_CHARS)
    return quote !== "" && brief.includes(quote) ? quote : undefined
  }
  const items = (key: string, kind: VocabularyKind): BriefItem[] => {
    const list = Array.isArray(raw[key]) ? (raw[key] as unknown[]) : []
    const kept: BriefItem[] = []
    for (const entry of list) {
      if (entry === null || typeof entry !== "object") continue
      const value = (entry as Record<string, unknown>)["value"]
      const quote = quoted((entry as Record<string, unknown>)["quote"])
      if (typeof value !== "string" || quote === undefined || !onList(kind, value)) continue
      if (!kept.some((known) => known.value === value)) kept.push({ value, quote, origin: "model" })
    }
    return kept
  }
  const concepts = items("concepts", "concept").slice(0, MAX_MODEL_CONCEPTS)
  const dimensions = items("dimensions", "dimension").slice(0, BRIEF_DIMENSIONS.length) as BriefItem<BriefDimension>[]
  // One side or none: `scope` is a single item, or null.
  const scopeRaw = raw["scope"]
  const scopeRecord = scopeRaw !== null && typeof scopeRaw === "object" && !Array.isArray(scopeRaw) ? (scopeRaw as Record<string, unknown>) : undefined
  const scopeValue = scopeRecord?.["value"]
  const scopeQuote = quoted(scopeRecord?.["quote"])
  const scope: BriefItem<BriefScope> | undefined =
    typeof scopeValue === "string" && scopeQuote !== undefined && onList("scope", scopeValue)
      ? { value: scopeValue as BriefScope, quote: scopeQuote, origin: "model" }
      : undefined

  const byKind: Record<VocabularyKind, readonly BriefItem[]> = { concept: concepts, dimension: dimensions, scope: scope === undefined ? [] : [scope] }
  const phrases: ProposedPhrase[] = []
  for (const entry of Array.isArray(raw["vocabulary"]) ? (raw["vocabulary"] as unknown[]) : []) {
    if (entry === null || typeof entry !== "object") continue
    const record = entry as Record<string, unknown>
    const kind = record["kind"]
    const value = record["value"]
    const phrase = typeof record["phrase"] === "string" ? phraseOf(record["phrase"]) : undefined
    if (phrase === undefined || typeof value !== "string" || !(VOCABULARY_KINDS as readonly unknown[]).includes(kind)) continue
    const host = byKind[kind as VocabularyKind].find((item) => item.value === value && containsPhrase(item.quote, phrase))
    if (host === undefined) continue
    if (!phrases.some((known) => known.phrase === phrase && known.kind === kind && known.value === value)) {
      phrases.push({ phrase, kind: kind as VocabularyKind, value, quote: host.quote })
    }
  }

  const unsupported: { need: string; quote: string }[] = []
  for (const entry of Array.isArray(raw["unsupported"]) ? (raw["unsupported"] as unknown[]) : []) {
    if (entry === null || typeof entry !== "object") continue
    const need = (entry as Record<string, unknown>)["need"]
    const quote = quoted((entry as Record<string, unknown>)["quote"])
    if (typeof need !== "string" || quote === undefined) continue
    const label = normaliseBrief(need).slice(0, MAX_NEED_CHARS)
    if (label !== "" && !label.includes("<") && !unsupported.some((known) => known.need === label)) unsupported.push({ need: label, quote })
  }

  return {
    reading: { concepts, dimensions, ...(scope === undefined ? {} : { scope }), uncertainty: [], unsupported: unsupported.slice(0, MAX_MODEL_NEEDS), model },
    phrases: phrases.slice(0, MAX_MODEL_PHRASES),
  }
}

/**
 * The deterministic reading with a model's added: concepts and dimensions are
 * the union; a side is kept only when the readers agree or one is silent.
 */
export function mergeReadings(first: BriefReading, model: BriefReading): BriefReading {
  const union = <T extends string>(left: readonly BriefItem<T>[], right: readonly BriefItem<T>[]) => [
    ...left,
    ...right.filter((item) => !left.some((known) => known.value === item.value)),
  ]
  const conflict = first.scope !== undefined && model.scope !== undefined && first.scope.value !== model.scope.value
  const scope = conflict ? undefined : (first.scope ?? model.scope)
  return {
    concepts: union(first.concepts, model.concepts),
    dimensions: union(first.dimensions, model.dimensions),
    ...(scope === undefined ? {} : { scope }),
    uncertainty: [
      ...first.uncertainty,
      ...model.uncertainty,
      ...(conflict ? [`The table read the acting source as ${first.scope!.value} ("${first.scope!.quote}") and the model as ${model.scope!.value} ("${model.scope!.quote}"); no side is assumed.`] : []),
    ],
    unsupported: [...first.unsupported, ...model.unsupported],
    ...(model.model === undefined ? {} : { model: model.model }),
  }
}

/**
 * An analyst's reading from the plan approval: values on the lists only, each
 * kept with the quote of the item it replaces when there is one.
 */
export function analystReading(
  previous: BriefReading,
  chosen: { readonly concepts: readonly string[]; readonly dimensions: readonly string[]; readonly scope?: string | null },
): BriefReading {
  const keep = (kind: VocabularyKind, values: readonly string[], items: readonly BriefItem[]): BriefItem[] => {
    const unique = [...new Set(values)]
    const off = unique.filter((value) => !onList(kind, value))
    if (off.length > 0) throw new Error(`not a ${kind}: ${off.join(", ")}`)
    return unique.map((value) => items.find((item) => item.value === value) ?? { value, quote: "", origin: "analyst" })
  }
  if (chosen.scope !== undefined && chosen.scope !== null && !onList("scope", chosen.scope)) throw new Error(`not a scope: ${chosen.scope}`)
  const scope =
    chosen.scope === undefined || chosen.scope === null
      ? undefined
      : previous.scope?.value === chosen.scope
        ? previous.scope
        : ({ value: chosen.scope as BriefScope, quote: "", origin: "analyst" } satisfies BriefItem<BriefScope>)
  return {
    concepts: keep("concept", chosen.concepts, previous.concepts),
    dimensions: keep("dimension", chosen.dimensions, previous.dimensions) as BriefItem<BriefDimension>[],
    ...(scope === undefined ? {} : { scope }),
    uncertainty: previous.uncertainty,
    unsupported: previous.unsupported,
    ...(previous.model === undefined ? {} : { model: previous.model }),
  }
}
