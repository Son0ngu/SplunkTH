/**
 * Structured knowledge facts and citations — brief TH6B §6, §8, §9.
 *
 * §6: "NotebookLM responses may be narrative. Do not pass arbitrary narrative
 * text deeper into the hunt pipeline."
 *
 * So there is exactly one shape crossing this boundary: a typed fact with
 * provenance. A narrative answer that cannot be parsed into one is INVALID — it
 * becomes a recorded failure, never a fact.
 *
 * §8: "CITATIONS ARE FIRST-CLASS." The failure mode being prevented is flattening
 * a sourced claim into an uncited string, so the model later reports
 * "process_command_line exists" with no way to ask WHICH document said so. Every
 * citation therefore carries the ids of the facts it supports.
 */

import type { Provenance } from "../../types/provenance.ts"
import type { KnowledgeOperation } from "./transport.ts"

/**
 * A stable identity for one knowledge fact (§6, correction 3).
 *
 * Deterministic over the fact's COORDINATES — operation, subject, and the values
 * that make it that fact — so the same fact retrieved twice, or served from
 * cache, produces the SAME id. That is what makes citations stable across a
 * session: a citation written on the first retrieval still resolves on the tenth.
 *
 * Why this exists rather than binding citations to subject strings: a subject is
 * not an identity. "acme:process" names a sourcetype AND is the subject of
 * several unrelated facts about it, so a citation bound to the subject alone
 * would appear to support every claim ever made about that sourcetype.
 */
export function knowledgeFactId(
  operation: KnowledgeOperation,
  subject: string,
  coordinates: readonly (string | number | boolean)[],
): string {
  const payload = [operation, subject, ...coordinates.map(String)].join("\u0000")
  return `kf-${fnv1a(payload)}`
}

/**
 * FNV-1a, 32-bit, rendered as hex.
 *
 * Chosen because it is short, deterministic, dependency-free and has no
 * cryptographic claim attached to it — this is an IDENTITY, not a security
 * boundary, and using a hash function with security connotations here would
 * invite someone to treat it as one.
 */
function fnv1a(input: string): string {
  let hash = 0x811c9dc5
  for (let index = 0; index < input.length; index += 1) {
    hash ^= input.charCodeAt(index)
    hash = Math.imul(hash, 0x01000193) >>> 0
  }
  return hash.toString(16).padStart(8, "0")
}

/**
 * §8: a citation, bound to the facts it actually supports.
 *
 * `excerpt` is BOUNDED at parse time — never a document copy. The point of a
 * citation is to let a reader find the source, not to relocate it into a ledger.
 */
export interface KnowledgeCitation {
  /** Which document/notebook/source this came from. Opaque to the domain. */
  sourceId: string
  /**
   * The fact ids this citation supports (§8, correction 3).
   *
   * Empty means UNCITED: the response carried no source metadata for those facts.
   * That is recorded honestly rather than papered over with an invented citation.
   */
  factIds: readonly string[]
  title?: string
  /** Where in the source — a section, page, or anchor. */
  location?: string
  /** A short verbatim span. Truncated at parse time. */
  excerpt?: string
}

/** §8: the bound on an excerpt. Long enough to be evidence, short enough not to be a copy. */
export const MAX_EXCERPT_LENGTH = 280

export function boundExcerpt(text: string): string {
  const collapsed = text.replace(/\s+/g, " ").trim()
  return collapsed.length <= MAX_EXCERPT_LENGTH
    ? collapsed
    : `${collapsed.slice(0, MAX_EXCERPT_LENGTH - 1)}…`
}

/** The kind of typed fact, which is also the operation that produced it. */
export type KnowledgeFactKind = KnowledgeOperation

/**
 * §6: one normalized fact, with its identity, its provenance and its citation.
 *
 * `payload` is deliberately opaque here. The typed domain shapes
 * (`FieldKnowledge`, `ExistingDetection`, …) are built from it by the provider,
 * so this module does not have to duplicate five domain types — and, more
 * importantly, the domain types stay untouched (§3: do not widen them).
 */
export interface KnowledgeFactRecord {
  /** §6, correction 3: stable across retrievals and cache hits. */
  knowledgeFactId: string
  kind: KnowledgeFactKind
  /** The subject the fact is about — a sourcetype, model name, or concept key. */
  subject: string
  provenance: Provenance
  /** The typed domain value, built by the provider's own mappers. */
  payload: unknown
  /** Citations supporting THIS fact. Empty means uncited (§8). */
  citations: readonly KnowledgeCitation[]
}

/**
 * §9: the normalization result, as a discriminated union.
 *
 * `not-found` and `provider-error` are separate cases on purpose. Collapsing them
 * is the §9 failure: "NotebookLM gave no answer" would become "the enterprise has
 * no such telemetry", and absence of knowledge would read as evidence of absence.
 */
export type KnowledgeRetrievalStatus =
  | "success"        // parsed cleanly, facts present
  | "partial"        // parsed, but some requested parts were missing or malformed
  | "invalid"        // the response did not have the expected shape at all
  | "not-found"      // the provider answered clearly that it has nothing on this
  | "provider-error" // the call failed
  | "timeout"        // the call did not complete in the allowed window

/** The statuses that are an OUTAGE rather than an answer — never cached (§15). */
export const TRANSIENT_STATUSES: readonly KnowledgeRetrievalStatus[] = [
  "provider-error",
  "timeout",
  "invalid",
]

/**
 * §9: the parser's output. Facts plus the status that produced them.
 *
 * `notes` carries why a `partial` is partial, so a reader can tell which part was
 * missing without re-running the retrieval.
 */
export interface KnowledgeRetrievalResult {
  status: KnowledgeRetrievalStatus
  facts: readonly KnowledgeFactRecord[]
  citations: readonly KnowledgeCitation[]
  notes?: readonly string[]
}
