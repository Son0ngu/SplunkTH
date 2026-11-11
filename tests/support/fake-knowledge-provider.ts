/**
 * `FakeKnowledgeProvider` — brief §7, offline.
 *
 * The knowledge plane as an enterprise's documentation actually is: mostly
 * right, confidently stated, occasionally stale, and silent about things nobody
 * wrote down. It is backed by `synthetic-environment.ts` so that the SAME
 * enterprise is described by both planes and the §10 disagreement logic has
 * something real to work on.
 *
 * WHAT IT DELIBERATELY GETS WRONG
 *
 * `parent_process_name` is listed with confidence 0.9 as a field of
 * `Endpoint.Processes`. Live observation puts it at 12% coverage on
 * `acme:process`. That is the §10 mismatch, and it is the interesting kind: the
 * field EXISTS, so an existence check passes and only a COVERAGE check catches
 * it. A fake that was simply right everywhere would make the disagreement path
 * untestable.
 *
 * `signature_status` is listed and does not exist at all — the §10 `absent` case.
 */

import type {
  DataModelKnowledge,
  ExistingDetection,
  FieldKnowledge,
  IndexKnowledge,
  SearchGuideline,
  SourcetypeKnowledge,
} from "../../src/threat-hunting/types/telemetry.ts"
import { knowledge } from "../../src/threat-hunting/types/provenance.ts"
import type {
  KnowledgeProvider,
  KnowledgeTelemetryLookup,
} from "../../src/threat-hunting/knowledge/knowledge-provider.ts"
import {
  SYNTHETIC_DATA_MODELS,
  SYNTHETIC_EXISTING_DETECTIONS,
  SYNTHETIC_FIELDS,
  SYNTHETIC_GUIDELINES,
  SYNTHETIC_INDEXES,
  SYNTHETIC_SOURCE_ID,
  SYNTHETIC_SOURCETYPES,
} from "./synthetic-environment.ts"

/**
 * Where the knowledge plane was last reviewed. Deliberately in the past — a
 * knowledge fact with an observation date is one whose staleness is visible, and
 * `observedAt` on every provenance record is what makes "this runbook predates
 * the agent rollout" a statement the system can make.
 */
const REVIEWED_AT = "2026-03-15T00:00:00.000Z"

export interface FakeKnowledgeProviderOptions {
  /** Override the source id, e.g. to simulate a second knowledge source. */
  sourceId?: string
  /**
   * Force every lookup to fail. Used to prove the pipeline degrades to
   * evidence-only rather than crashing when the knowledge plane is unavailable
   * — which is the realistic state of a NotebookLM integration on a bad day.
   */
  unavailable?: boolean
}

export class FakeKnowledgeProvider implements KnowledgeProvider {
  readonly sourceId: string
  #unavailable: boolean

  constructor(options: FakeKnowledgeProviderOptions = {}) {
    this.sourceId = options.sourceId ?? SYNTHETIC_SOURCE_ID
    this.#unavailable = options.unavailable ?? false
  }

  async lookupTelemetry(
    concepts: readonly string[],
  ): Promise<KnowledgeTelemetryLookup> {
    this.#guard()
    // The fake ignores `concepts`: an enterprise's index list does not change
    // depending on what you are hunting for. The argument exists so a searchable
    // implementation can rank; an implementation that ignores it is correct.
    void concepts
    return {
      indexes: this.#indexes(),
      sourcetypes: this.#sourcetypes(),
    }
  }

  async lookupFields(subject: string): Promise<readonly FieldKnowledge[]> {
    this.#guard()
    // Only fields OF the subject. Returning the whole dictionary would let the
    // mapper find a `process_command_line` claim while resolving a FILE concept,
    // which is how a field from one sourcetype ends up in another's mapping.
    return SYNTHETIC_FIELDS.filter((field) => this.#subjectMatches(field, subject)).map(
      (field) => this.#field(field),
    )
  }

  async lookupSearchGuidelines(
    topic?: string,
  ): Promise<readonly SearchGuideline[]> {
    this.#guard()
    const all = this.#guidelines()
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
    this.#guard()
    const all = this.#detections()
    if (concepts.length === 0) return all
    // Return detections that share ANY concept. Overlapping rather than
    // exact-matching on purpose: §24 asks whether a candidate is covered, and
    // partial overlap is the case that needs a judgement rather than a lookup.
    return all.filter((detection) =>
      detection.coversTelemetryConcepts.some((concept) =>
        concepts.some(
          (wanted) => wanted.toLowerCase() === concept.toLowerCase(),
        ),
      ),
    )
  }

  async lookupDataModels(
    subject?: string,
  ): Promise<readonly DataModelKnowledge[]> {
    this.#guard()
    const all = this.#dataModels()
    if (subject === undefined) return all
    const needle = subject.toLowerCase()
    return all.filter(
      (model) =>
        model.model.toLowerCase() === needle ||
        model.name.toLowerCase().includes(needle) ||
        model.fields.some((field) => field.toLowerCase() === needle),
    )
  }

  // ── internals ───────────────────────────────────────────────────────────

  #guard(): void {
    if (this.#unavailable) {
      throw new Error(`knowledge source unavailable: ${this.sourceId}`)
    }
  }

  #subjectMatches(
    field: (typeof SYNTHETIC_FIELDS)[number],
    subject: string,
  ): boolean {
    if (field.sourcetype === subject) return true
    // A data model subject matches when the model exposes the field.
    return SYNTHETIC_DATA_MODELS.some(
      (model) =>
        (model.name === subject || model.model === subject) &&
        (model.fields as readonly string[]).includes(field.name),
    )
  }

  #indexes(): readonly IndexKnowledge[] {
    return SYNTHETIC_INDEXES.map((index) => ({
      name: index.name,
      description: index.description,
      provenance: knowledge(`${this.sourceId}#index.${index.name}`, 0.9, REVIEWED_AT),
    }))
  }

  #sourcetypes(): readonly SourcetypeKnowledge[] {
    return SYNTHETIC_SOURCETYPES.map((sourcetype) => ({
      name: sourcetype.name,
      index: sourcetype.index,
      description: sourcetype.description,
      ...(sourcetype.coversConcepts !== undefined
        ? { coversConcepts: sourcetype.coversConcepts }
        : {}),
      provenance: knowledge(
        `${this.sourceId}#sourcetype.${sourcetype.name}`,
        0.9,
        REVIEWED_AT,
      ),
    }))
  }

  #field(field: (typeof SYNTHETIC_FIELDS)[number]): FieldKnowledge {
    return {
      name: field.name,
      of: field.sourcetype,
      ...(field.knowledgeType !== undefined ? { type: field.knowledgeType } : {}),
      // TH6C §8: passed through so the §16 "policy in code" rule has a DECLARED
      // relation to act on. Both synthetic knowledge sources carry the same
      // rename, because they describe the same enterprise — the reconciler must
      // reach the same verdict whichever plane answered the question.
      ...(field.renamedTo !== undefined ? { renamedTo: field.renamedTo } : {}),
      notes: field.onlyKnowledge
        ? "Documented in the telemetry dictionary; coverage has not been re-checked since the agent rollout."
        : undefined,
      provenance: knowledge(
        `${this.sourceId}#field.${field.sourcetype}.${field.name}`,
        field.knowledgeConfidence ?? 0.6,
        REVIEWED_AT,
      ),
    }
  }

  #guidelines(): readonly SearchGuideline[] {
    return SYNTHETIC_GUIDELINES.map((guideline) => ({
      id: guideline.id,
      kind: guideline.kind as SearchGuideline["kind"],
      statement: guideline.statement,
      ...("dataModel" in guideline && guideline.dataModel !== undefined
        ? { dataModel: guideline.dataModel }
        : {}),
      provenance: knowledge(`${this.sourceId}#guideline.${guideline.id}`, 0.95, REVIEWED_AT),
    }))
  }

  #detections(): readonly ExistingDetection[] {
    return SYNTHETIC_EXISTING_DETECTIONS.map((detection) => ({
      id: detection.id,
      name: detection.name,
      description: detection.description,
      spl: detection.spl,
      indexes: [...detection.indexes],
      coversTelemetryConcepts: [...detection.coversTelemetryConcepts],
      ...("falsePositiveNotes" in detection &&
      detection.falsePositiveNotes !== undefined
        ? { falsePositiveNotes: detection.falsePositiveNotes }
        : {}),
      provenance: knowledge(`${this.sourceId}#detection.${detection.id}`, 0.9, REVIEWED_AT),
    }))
  }

  #dataModels(): readonly DataModelKnowledge[] {
    return SYNTHETIC_DATA_MODELS.map((model) => ({
      name: model.name,
      model: model.model,
      accelerated: model.accelerated,
      fields: [...model.fields],
      provenance: knowledge(`${this.sourceId}#datamodel.${model.name}`, 0.85, REVIEWED_AT),
    }))
  }
}
