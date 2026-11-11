/**
 * The knowledge plane contract — brief §7.
 *
 * WHAT THIS FILE IS CAREFUL ABOUT
 *
 * §28 requires that a future `NotebookLMKnowledgeProvider` implement this
 * exactly. The way that requirement fails in practice is leakage: an interface
 * that exposes "document ids", "notebook ids" or a citation object shaped like
 * one vendor's response forces every other implementation to fake that vendor's
 * concepts. So nothing here is NotebookLM-specific — `sourceId` is an opaque
 * string, and the citation shape is the domain's own.
 *
 * The second thing: these methods are QUERIES, not fetches. Each takes the thing
 * being asked about and returns the knowledge, so an implementation is free to
 * be a static table (the fake), a search over documents, or a network call.
 */

import type {
  DataModelKnowledge,
  ExistingDetection,
  FieldKnowledge,
  IndexKnowledge,
  SourcetypeKnowledge,
  SearchGuideline,
} from "../types/telemetry.ts"

/**
 * §7: "lookupTelemetry" — which indexes and sourcetypes the enterprise believes
 * it has.
 *
 * Returns both together because the knowledge plane's most common useful answer
 * is a PAIRING ("process telemetry lives in `endpoint` as `acme:process`"), and
 * splitting them into two calls would let a caller join them wrongly.
 */
export interface KnowledgeTelemetryLookup {
  indexes: readonly IndexKnowledge[]
  sourcetypes: readonly SourcetypeKnowledge[]
}

export interface KnowledgeProvider {
  /** A stable id for this knowledge source, for provenance. */
  readonly sourceId: string

  /**
   * §7: telemetry the enterprise believes exists. ADVISORY.
   *
   * `concepts` are behaviour concepts from `ThreatBehavior` — "process
   * creation", "network connection". Passing them lets an implementation that
   * ranks or searches do so meaningfully; an implementation that ignores the
   * argument is still correct.
   */
  lookupTelemetry(
    concepts: readonly string[],
  ): Promise<KnowledgeTelemetryLookup>

  /**
   * §7: field dictionary for a sourcetype or data model.
   *
   * Returns knowledge-plane facts only. Whether the field EXISTS is an evidence
   * question (§8 `profileFields`), and this method must not answer it.
   */
  lookupFields(subject: string): Promise<readonly FieldKnowledge[]>

  /** §7: the enterprise's own search conventions. */
  lookupSearchGuidelines(
    topic?: string,
  ): Promise<readonly SearchGuideline[]>

  /**
   * §7 and §24: existing detections, so a candidate can be checked for overlap.
   *
   * `concepts` narrows the search. An implementation that returns everything is
   * still correct — the caller performs the overlap judgement.
   */
  lookupExistingDetections(
    concepts: readonly string[],
  ): Promise<readonly ExistingDetection[]>

  /** §7: accelerated data models. Decides whether `tstats` is available (§14). */
  lookupDataModels(
    subject?: string,
  ): Promise<readonly DataModelKnowledge[]>
}
