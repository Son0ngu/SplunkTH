/**
 * Response parsers — brief TH6B §6, §8, §9.
 *
 * The single job here: convert `unknown` from the transport into typed facts, or
 * refuse. §9: "Malformed or incomplete responses must not silently become valid
 * facts."
 *
 * WHY VALIDATION IS THIS STRICT
 *
 * These parsers are the ONLY place a provider's narrative becomes something the
 * hunt pipeline believes. A parser that coerced generously — defaulting a missing
 * `sourcetype` to `""`, treating a missing confidence as `1.0` — would turn a
 * half-formed response into a confident fact, and nothing downstream could tell.
 * So a fact missing a required coordinate is DROPPED and the retrieval is marked
 * `partial`, which is a statement someone can act on.
 *
 * WHAT IS NEVER FABRICATED (§6, §8)
 *
 *   - a missing citation stays missing; the fact is recorded as uncited
 *   - a missing source title stays missing
 *   - a missing confidence is NOT defaulted to a high value
 */

import { knowledge } from "../../types/provenance.ts"
import {
  boundExcerpt,
  knowledgeFactId,
  type KnowledgeCitation,
  type KnowledgeFactRecord,
  type KnowledgeRetrievalResult,
  type KnowledgeRetrievalStatus,
} from "./facts.ts"
import type { KnowledgeOperation } from "./transport.ts"

/**
 * §10: the ceiling on knowledge confidence from a retrieval.
 *
 * Knowledge confidence must never reach the level of direct live observation, so
 * the ceiling is strictly below 1 and is applied to every parsed fact. A provider
 * that says "I am certain" gets 0.9, not 1.0 — because it is certain about a
 * DOCUMENT, and the document may be stale.
 */
const KNOWLEDGE_CONFIDENCE_CEILING = 0.9

export interface ParseContext {
  operation: KnowledgeOperation
  subject: string
  /** Which provider answered, for provenance (§7). */
  provider: string
  /**
   * NOTE: there is deliberately no `serverId` here — see `BuildContext` in
   * builders.ts. `sourceId` is provider#coordinates and nothing else (§21).
   */
  /** ISO 8601, stamped once per retrieval so every fact in it agrees. */
  retrievedAt: string
}

/** A raw fact as the provider presents it, before validation. */
interface RawFact {
  citations?: readonly RawCitation[]
  confidence?: number
  [key: string]: unknown
}

interface RawCitation {
  sourceId?: unknown
  title?: unknown
  location?: unknown
  excerpt?: unknown
}

/** The overall envelope a provider may return. */
interface RawEnvelope {
  facts?: unknown
  citations?: unknown
  status?: unknown
  note?: unknown
  notFound?: unknown
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

function asString(value: unknown): string | undefined {
  return typeof value === "string" && value.trim().length > 0 ? value.trim() : undefined
}

/** §10: clamp, and clamp DOWN — a claimed 1.0 is not a live observation. */
function clampConfidence(value: unknown): number {
  if (typeof value !== "number" || Number.isNaN(value)) return 0
  const bounded = value <= 0 ? 0 : value > 1 ? 1 : value
  return Math.min(bounded, KNOWLEDGE_CONFIDENCE_CEILING)
}

/**
 * Parse one citation, keeping only what was actually present (§8).
 *
 * `factIds` is filled by the caller once the facts are known, because a citation
 * binds to facts rather than to subjects (correction 3).
 */
function parseCitation(raw: unknown): Omit<KnowledgeCitation, "factIds"> | undefined {
  if (!isRecord(raw)) return undefined
  const sourceId = asString(raw["sourceId"])
  // A citation with no source identity is not a citation. Inventing one would be
  // worse than recording the fact as uncited.
  if (sourceId === undefined) return undefined
  const title = asString(raw["title"])
  const location = asString(raw["location"])
  const excerpt = asString(raw["excerpt"])
  return {
    sourceId,
    ...(title !== undefined ? { title } : {}),
    ...(location !== undefined ? { location } : {}),
    ...(excerpt !== undefined ? { excerpt: boundExcerpt(excerpt) } : {}),
  }
}

/**
 * Build a typed fact record from a raw entry.
 *
 * Returns `undefined` when the entry lacks the coordinates that make it a fact at
 * all — the caller counts these and marks the retrieval `partial`.
 */
function buildFact(
  raw: unknown,
  context: ParseContext,
  coordinates: readonly (string | number | boolean)[],
  makePayload: (fact: RawFact) => unknown | undefined,
): KnowledgeFactRecord | undefined {
  if (!isRecord(raw)) return undefined
  const fact: RawFact = raw

  const payload = makePayload(fact)
  // The operation's own required shape decides. A field with no name, a detection
  // with no id — dropping these is the honest outcome (§9).
  if (payload === undefined) return undefined

  const confidence = clampConfidence(fact.confidence)

  const citations: KnowledgeCitation[] = []
  const rawCitations = Array.isArray(fact.citations) ? fact.citations : []
  for (const candidate of rawCitations) {
    const parsed = parseCitation(candidate)
    if (parsed !== undefined) citations.push({ ...parsed, factIds: [] })
  }

  return {
    knowledgeFactId: knowledgeFactId(context.operation, context.subject, coordinates),
    kind: context.operation,
    subject: context.subject,
    provenance: {
      ...knowledge(
        `${context.provider}#${context.operation}.${context.subject}`,
        confidence,
        context.retrievedAt,
      ),
      // §7: which provider this came from, kept distinct from `sourceId`.
      provider: context.provider,
      retrievedAt: context.retrievedAt,
    },
    payload,
    citations,
  }
}

/**
 * §8, correction 3: bind every citation to the fact ids it supports.
 *
 * The binding rule is deliberately simple and inspectable: a citation returned
 * ALONGSIDE a fact supports that fact. A citation returned at the ENVELOPE level
 * (about the response as a whole) supports every fact in it, because that is the
 * only claim the provider actually made. Neither case invents a relation.
 */
function bindCitations(
  facts: readonly KnowledgeFactRecord[],
  envelopeCitations: readonly Omit<KnowledgeCitation, "factIds">[],
): { facts: KnowledgeFactRecord[]; citations: KnowledgeCitation[] } {
  const all: KnowledgeCitation[] = []
  const rebound: KnowledgeFactRecord[] = []

  for (const fact of facts) {
    if (fact.citations.length === 0) {
      rebound.push(fact)
      continue
    }
    const bound = fact.citations.map((citation) => ({
      ...citation,
      factIds: [fact.knowledgeFactId],
    }))
    for (const citation of bound) all.push(citation)
    rebound.push({ ...fact, citations: bound })
  }

  // Envelope-level citations support the whole response.
  const allFactIds = facts.map((fact) => fact.knowledgeFactId)
  for (const citation of envelopeCitations) {
    all.push({ ...citation, factIds: allFactIds })
  }

  return { facts: rebound, citations: dedupeCitations(all) }
}

/** Two citations of the same span are one citation. */
function dedupeCitations(citations: readonly KnowledgeCitation[]): KnowledgeCitation[] {
  const seen = new Map<string, KnowledgeCitation>()
  for (const citation of citations) {
    const key = [citation.sourceId, citation.location ?? "", citation.excerpt ?? ""].join("\u0000")
    const existing = seen.get(key)
    if (existing === undefined) {
      seen.set(key, citation)
      continue
    }
    // Merge the fact bindings rather than dropping one of them.
    seen.set(key, {
      ...existing,
      factIds: [...new Set([...existing.factIds, ...citation.factIds])],
    })
  }
  return [...seen.values()]
}

export interface ParseOptions {
  /** Builds the typed domain value, or returns `undefined` to reject the entry. */
  makePayload: (fact: Record<string, unknown>) => unknown | undefined
  /** Which field holds the fact's identity coordinates, for the stable id. */
  coordinatesOf: (fact: Record<string, unknown>) => readonly (string | number | boolean)[]
}

/**
 * §9: the shared parse pipeline.
 *
 * Status resolution, in order:
 *
 *   - a non-object response, or one with no `facts` array, is `invalid`
 *   - an explicit `notFound` flag is `not-found`
 *   - every entry parsed and no notes were raised  -> success
 *   - some entries parsed, or some were dropped    -> partial
 *   - nothing parsed at all                        -> invalid
 *
 * An empty `facts` array with no `notFound` flag is `not-found`: the provider
 * answered, and the answer was "nothing on this". That is distinct from an error,
 * which never reaches this function.
 */
export function parseFacts(
  response: unknown,
  context: ParseContext,
  options: ParseOptions,
): KnowledgeRetrievalResult {
  if (!isRecord(response)) {
    return { status: "invalid", facts: [], citations: [], notes: ["the response was not an object"] }
  }
  const envelope: RawEnvelope = response

  if (envelope.notFound === true) {
    return { status: "not-found", facts: [], citations: [] }
  }

  const rawFacts = envelope.facts
  if (!Array.isArray(rawFacts)) {
    return {
      status: "invalid",
      facts: [],
      citations: [],
      notes: ["the response carried no `facts` array"],
    }
  }

  const notes: string[] = []
  const parsed: KnowledgeFactRecord[] = []
  let dropped = 0

  for (const entry of rawFacts) {
    if (!isRecord(entry)) {
      dropped += 1
      continue
    }
    const fact = buildFact(
      entry,
      context,
      options.coordinatesOf(entry),
      (candidate) => options.makePayload(candidate),
    )
    if (fact === undefined) {
      dropped += 1
      continue
    }
    parsed.push(fact)
  }

  if (dropped > 0) {
    notes.push(`${dropped} entr${dropped === 1 ? "y" : "ies"} could not be normalized`)
  }

  const envelopeCitations: Omit<KnowledgeCitation, "factIds">[] = []
  if (Array.isArray(envelope.citations)) {
    for (const candidate of envelope.citations) {
      const citation = parseCitation(candidate)
      if (citation !== undefined) envelopeCitations.push(citation)
    }
  }

  const { facts, citations } = bindCitations(parsed, envelopeCitations)

  let status: KnowledgeRetrievalStatus
  if (facts.length === 0) {
    status = rawFacts.length === 0 ? "not-found" : "invalid"
    if (rawFacts.length > 0) notes.push("no entry in the response could be normalized")
  } else {
    status = dropped > 0 ? "partial" : "success"
  }

  // §8: a retrieval that produced uncited facts says so, so a reader is never
  // left assuming a source exists.
  const uncited = facts.filter((fact) => fact.citations.length === 0).length
  if (uncited > 0 && status !== "invalid") {
    notes.push(`${uncited} fact(s) arrived without a citation`)
  }

  return {
    status,
    facts,
    citations,
    ...(notes.length > 0 ? { notes } : {}),
  }
}

/** Exposed so the schema-locating helpers below stay testable. */
export { isRecord, asString, clampConfidence, KNOWLEDGE_CONFIDENCE_CEILING }
