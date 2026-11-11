/**
 * An explicit absence of enterprise knowledge.
 *
 * Production must never borrow the synthetic ACME corpus when no knowledge
 * source is configured. Throwing from every lookup lets the hunt ledgers record
 * the plane as unavailable, which is materially different from returning an
 * empty list and claiming that the enterprise has no documentation or existing
 * detections.
 */

import type {
  DataModelKnowledge,
  ExistingDetection,
  FieldKnowledge,
  SearchGuideline,
} from "../types/telemetry.ts"
import type { KnowledgeProvider, KnowledgeTelemetryLookup } from "./knowledge-provider.ts"

export class UnavailableKnowledgeProvider implements KnowledgeProvider {
  readonly sourceId = "knowledge-unavailable"
  readonly #reason: string

  constructor(reason = "no reviewed knowledge source is configured for this estate") {
    this.#reason = reason
  }

  async lookupTelemetry(_concepts: readonly string[]): Promise<KnowledgeTelemetryLookup> {
    throw this.#error("telemetry")
  }

  async lookupFields(_subject: string): Promise<readonly FieldKnowledge[]> {
    throw this.#error("fields")
  }

  async lookupSearchGuidelines(_topic?: string): Promise<readonly SearchGuideline[]> {
    throw this.#error("search guidelines")
  }

  async lookupExistingDetections(_concepts: readonly string[]): Promise<readonly ExistingDetection[]> {
    throw this.#error("existing detections")
  }

  async lookupDataModels(_subject?: string): Promise<readonly DataModelKnowledge[]> {
    throw this.#error("data models")
  }

  #error(operation: string): Error {
    return new Error(`knowledge ${operation} unavailable: ${this.#reason}`)
  }
}
