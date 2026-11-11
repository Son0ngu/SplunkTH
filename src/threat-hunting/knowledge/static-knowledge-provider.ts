/**
 * A knowledge plane read from a static, reviewed pack.
 *
 * WHY THIS EXISTS
 *
 * `FakeKnowledgeProvider` describes the synthetic ACME estate; it is a test
 * fixture, not a fact about the estate a hunt is running against. A real
 * integration may not have a live NotebookLM/API yet (LIVE-02), but it can
 * still state the enterprise's layout as a reviewed document: index names,
 * sourcetypes, which concepts each sourcetype carries, and the field dictionary.
 *
 * The provider is deliberately dumb: it answers from the pack and performs no
 * lookup, ranking or inference. Everything that turns a document into a query
 * lives above it, exactly as the NotebookLM adapter's boundary requires.
 *
 * DETECTIONS ARE A SEPARATE QUESTION. A pack that did not collect the existing
 * detections sets `existingDetectionsKnown: false`; the lookup then THROWS so
 * the controller records `unknown`, not `gap`. Returning an empty list would
 * claim "nothing here detects this behaviour", which the pack did not establish.
 */

import type {
  DataModelKnowledge,
  ExistingDetection,
  FieldKnowledge,
  IndexKnowledge,
  SearchGuideline,
  SourcetypeKnowledge,
} from "../types/telemetry.ts"
import type { KnowledgeProvider, KnowledgeTelemetryLookup } from "./knowledge-provider.ts"

export interface StaticKnowledgeConfig {
  readonly sourceId: string
  readonly indexes: readonly IndexKnowledge[]
  readonly sourcetypes: readonly SourcetypeKnowledge[]
  readonly fields: readonly FieldKnowledge[]
  readonly dataModels?: readonly DataModelKnowledge[]
  readonly guidelines?: readonly SearchGuideline[]
  readonly existingDetections?: readonly ExistingDetection[]
  /**
   * False when the pack did not collect existing detections. The lookup then
   * throws, because "we did not look" is not "nothing exists".
   */
  readonly existingDetectionsKnown?: boolean
}

export class StaticKnowledgeProvider implements KnowledgeProvider {
  readonly sourceId: string
  readonly #config: StaticKnowledgeConfig

  constructor(config: StaticKnowledgeConfig) {
    this.#config = config
    this.sourceId = config.sourceId
  }

  async lookupTelemetry(
    concepts: readonly string[],
  ): Promise<KnowledgeTelemetryLookup> {
    // The mapper uses `coversConcepts` to choose; the pack returns its full
    // inventory, exactly as an enterprise's index list does not change by query.
    void concepts
    return {
      indexes: this.#config.indexes,
      sourcetypes: this.#config.sourcetypes,
    }
  }

  async lookupFields(subject: string): Promise<readonly FieldKnowledge[]> {
    return this.#config.fields.filter((field) => field.of === subject)
  }

  async lookupSearchGuidelines(topic?: string): Promise<readonly SearchGuideline[]> {
    const all = this.#config.guidelines ?? []
    if (topic === undefined) return all
    const needle = topic.toLowerCase()
    return all.filter(
      (guideline) =>
        guideline.statement.toLowerCase().includes(needle) ||
        guideline.kind.includes(needle),
    )
  }

  async lookupExistingDetections(
    concepts: readonly string[],
  ): Promise<readonly ExistingDetection[]> {
    if (this.#config.existingDetectionsKnown === false) {
      throw new Error(
        `the knowledge pack "${this.sourceId}" did not collect existing detections, ` +
          "so the overlap is UNKNOWN rather than a coverage gap",
      )
    }
    const all = this.#config.existingDetections ?? []
    if (concepts.length === 0) return all
    return all.filter((detection) =>
      detection.coversTelemetryConcepts.some((concept) =>
        concepts.some((wanted) => wanted.toLowerCase() === concept.toLowerCase()),
      ),
    )
  }

  async lookupDataModels(subject?: string): Promise<readonly DataModelKnowledge[]> {
    const all = this.#config.dataModels ?? []
    if (subject === undefined) return all
    const needle = subject.toLowerCase()
    return all.filter(
      (model) =>
        model.name.toLowerCase() === needle ||
        model.model.toLowerCase() === needle ||
        model.fields.some((field) => field.toLowerCase() === needle),
    )
  }
}
