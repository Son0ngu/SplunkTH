/**
 * Provenance — brief §3.
 *
 * "Provenance mandatory: never silently turn NotebookLM documentation into live
 * fact."
 *
 * This file is small on purpose and load-bearing out of proportion to its size.
 * The whole knowledge/evidence split (§2) collapses if a fact can lose track of
 * where it came from, because the two planes answer different questions:
 *
 *   KNOWLEDGE says WHERE and HOW to look  — advisory, human-curated, may be stale.
 *   EVIDENCE  says WHAT exists right now  — authoritative, observed, may contradict.
 *
 * A single untyped "context" blob would make "we looked in `index=endpoint`
 * because the runbook says so" indistinguishable from "we looked in
 * `index=endpoint` because we listed the indexes and it is there". The first is
 * a hypothesis; the second is a measurement. Only one of them may be used to
 * justify a detection.
 */

/**
 * Where a fact came from.
 *
 * `derived` is deliberately NOT a synonym for "trustworthy" — it means the fact
 * was COMPUTED from other facts (a count, a percentage, a verdict), so its
 * confidence is bounded by theirs. It is included so that computed values have
 * an honest label rather than being silently attributed to their input.
 */
export type EvidenceSource = "knowledge" | "live-splunk" | "user" | "derived"

export interface Provenance {
  source: EvidenceSource
  /** Stable id of the thing consulted — a doc id, a search id, a hypothesis id. */
  sourceId?: string
  /** ISO 8601. When the fact was OBSERVED, not when it was recorded. */
  observedAt?: string
  /**
   * 0..1. Never absent, never a placeholder: `1` means "observed directly and
   * will not change without an environmental change", which is why most
   * knowledge-plane facts should NOT be 1.
   */
  confidence: number
  /**
   * §7 (TH6B): which PROVIDER produced a knowledge fact, e.g. `"notebooklm"`.
   *
   * Additive and optional so every existing fact — evidence plane included —
   * is unaffected. It is kept distinct from `sourceId` on purpose: `sourceId`
   * names the DOCUMENT, and one provider serves many documents. Collapsing them
   * would make "which runbook said this" and "which system did we ask"
   * the same question.
   */
  provider?: string
  /**
   * §7 (TH6B): when a knowledge fact was RETRIEVED, as distinct from when the
   * source was written.
   *
   * The two are different claims and the difference is the useful part: a fact
   * retrieved today from a document reviewed in 2024 is stale in a way that
   * `observedAt` alone cannot express.
   */
  retrievedAt?: string
}

export interface Provenanced<T> {
  value: T
  provenance: Provenance
}

export function knowledge(
  sourceId: string,
  confidence: number,
  observedAt?: string,
): Provenance {
  return observedAt === undefined
    ? { source: "knowledge", sourceId, confidence }
    : { source: "knowledge", sourceId, observedAt, confidence }
}

export function live(
  sourceId: string,
  confidence: number,
  observedAt?: string,
): Provenance {
  return observedAt === undefined
    ? { source: "live-splunk", sourceId, confidence }
    : { source: "live-splunk", sourceId, observedAt, confidence }
}

export function derived(sourceId: string, confidence: number): Provenance {
  return { source: "derived", sourceId, confidence }
}

export function userFact(sourceId: string, confidence = 1): Provenance {
  return { source: "user", sourceId, confidence }
}

/**
 * The conflict rule from §10, as a function rather than as prose.
 *
 * "If live evidence disagrees with knowledge: live evidence wins FOR QUERY
 * EXECUTION, but record the disagreement. Do not overwrite or delete the
 * knowledge fact."
 *
 * So this returns the value to USE and never mutates the losing fact. The
 * knowledge fact stays in the ledger with its original provenance, which is what
 * makes it possible to report "our runbook is stale about `process_name`" —
 * a finding about the enterprise's documentation, not just about one query.
 */
export interface Disagreement {
  /** What the dispute was about — a field name, an index, a data model. */
  subject: string
  /** The value the knowledge plane asserted. */
  knowledgeSays: string
  /** The value live observation produced. */
  liveSays: string
  /** Always `"live-splunk"` — live wins for execution. Kept explicit, not implied. */
  resolvedBy: EvidenceSource
  /** Why live won, in a form that can appear in a hunt report. */
  reason: string
}

export function resolvePreference<T>(
  subject: string,
  knowledgeValue: Provenanced<T>,
  liveValue: Provenanced<T>,
): { value: T; provenance: Provenance; disagreement: Disagreement } {
  return {
    value: liveValue.value,
    provenance: liveValue.provenance,
    disagreement: {
      subject,
      knowledgeSays: String(knowledgeValue.value),
      liveSays: String(liveValue.value),
      resolvedBy: "live-splunk",
      reason:
        "live observation is authoritative for query execution; the knowledge " +
        "fact is retained, not overwritten",
    },
  }
}
