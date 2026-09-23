/**
 * Telemetry types — brief §9 (environment profile), §11 (mapping).
 *
 * These types carry the knowledge/evidence distinction in their SHAPE rather
 * than in a comment. A field profile has both a `source` and a `verifiedAt`,
 * because "the runbook says `process_name` exists" and "we listed the fields on
 * `acme:process` and saw it with 98% coverage" are different claims and the
 * mapper must be able to tell them apart.
 */

import type { Disagreement, Provenance } from "./provenance.ts"

/**
 * The verification state of an individual fact (§10).
 *
 * `unverified` is a real state, not a failure: the mapper may still PROPOSE a
 * field on knowledge alone, but it must say so, and the query that follows
 * carries that uncertainty forward.
 */
export type VerificationStatus =
  | "verified"        // observed live, agrees with knowledge (or knowledge is silent)
  | "mismatch"        // observed live, DISAGREES with knowledge
  | "unverified"      // knowledge only; never checked against the environment
  | "absent"          // live observation positively says it is not there

/** A field as known by the knowledge plane (§7 lookupFields). */
export interface FieldKnowledge {
  name: string
  /** The knowledge plane's claimed type, when it states one. */
  type?: string
  /** Which sourcetype or data model this is a field OF. */
  of: string
  notes?: string
  provenance: Provenance
}

/** A field as observed in the evidence plane (§8 profileFields). */
export interface FieldProfile {
  name: string
  type: string
  /** 0..1. Fraction of sampled events carrying the field. */
  coverage: number
  /** Bounded, redaction-safe examples. Synthetic data in the fake provider. */
  sampleValues: readonly string[]
  /** Which sourcetype this profile was taken from. */
  sourcetype: string
  verifiedAt: string
}

export interface DataModelKnowledge {
  name: string
  /** e.g. "Endpoint". */
  model: string
  /** Is the model ACCELERATED, per the knowledge plane? Decides `tstats`. */
  accelerated: boolean
  /** Fields the model exposes. */
  fields: readonly string[]
  provenance: Provenance
}

export interface IndexKnowledge {
  name: string
  description: string
  provenance: Provenance
}

export interface SourcetypeKnowledge {
  name: string
  /** The index it normally lands in. */
  index: string
  description: string
  provenance: Provenance
}

/**
 * §7: "SPL guidelines". The enterprise's own house rules — the conventions an
 * experienced analyst on THIS team would follow.
 *
 * These are ADVISORY and they are the knowledge plane's most valuable export,
 * because they encode decisions that are not derivable from the data: that
 * `transaction` is banned here for cost reasons, that `Endpoint.Processes` is
 * the accelerated path, that a specific index must always be named explicitly.
 */
export interface SearchGuideline {
  id: string
  /** Machine-readable key the optimizer branches on. Not free text. */
  kind:
    | "scope-index-explicitly"
    | "avoid-transaction"
    | "prefer-data-model"
    | "bound-time-range"
    | "limit-fields"
    | "other"
  /** The house rule, in the enterprise's words. */
  statement: string
  /** Which data model to prefer, when `kind === "prefer-data-model"`. */
  dataModel?: string
  provenance: Provenance
}

/** §7: an existing detection, so a new candidate can be checked against it. */
export interface ExistingDetection {
  id: string
  name: string
  description: string
  /** The rule's SPL — needed for the overlap judgement (§24), not to be reused. */
  spl: string
  /** Indexes it reads. */
  indexes: readonly string[]
  /** Telemetry concepts it covers, in the same vocabulary the hunt uses. */
  coversTelemetryConcepts: readonly string[]
  /** Free-text notes about known noise. */
  falsePositiveNotes?: string
  provenance: Provenance
}

/**
 * §9: the enterprise environment as the KNOWLEDGE plane describes it.
 *
 * This is the output of `KnowledgeProvider` — advisory. It is NOT the
 * environment profile the query pipeline executes against; that is
 * `SplunkEnvironmentProfile` below, which is built from observation.
 */
export interface EnterpriseKnowledge {
  indexes: readonly IndexKnowledge[]
  sourcetypes: readonly SourcetypeKnowledge[]
  fields: readonly FieldKnowledge[]
  dataModels: readonly DataModelKnowledge[]
  guidelines: readonly SearchGuideline[]
  existingDetections: readonly ExistingDetection[]
  /** Which knowledge source this all came from — for the audit trail. */
  sourceId: string
  retrievedAt: string
}

/** An index as observed live (§8 discoverIndexes). */
export interface LiveIndex {
  name: string
  /** Events seen in the discovery window. Synthetic in the fake provider. */
  eventCount: number
  /** Bounded lookback the count was taken over, in seconds. */
  overSeconds: number
}

/** A sourcetype as observed live (§8 discoverSourcetypes). */
export interface LiveSourcetype {
  name: string
  index: string
  eventCount: number
  lastSeen: string
}

/**
 * §9: the environment profile the query pipeline actually runs against.
 *
 * Built from EVIDENCE, with knowledge retained only as an advisory layer — so
 * a fact that came from knowledge and was never verified is still visible as
 * such rather than promoted to truth by inclusion.
 */
export interface SplunkEnvironmentProfile {
  indexes: readonly LiveIndex[]
  sourcetypes: readonly LiveSourcetype[]
  fields: readonly FieldProfile[]
  /** Data models as known — from knowledge, so provenance is preserved (§9). */
  dataModels: readonly DataModelKnowledge[]
  guidelines: readonly SearchGuideline[]
  /** Every knowledge/live conflict found while building this profile (§10). */
  disagreements: readonly Disagreement[]
  lastVerifiedAt: string
}

/**
 * §11: one behaviour observable mapped onto this enterprise's telemetry.
 *
 * `verified` is the field that decides whether a query may be built on this
 * mapping, and `provenance` says why. A mapping that is `unverified` and backed
 * by knowledge alone is not wrong — it is a hypothesis about the data, and the
 * pipeline is allowed to spend a DISCOVERY search to check it before spending
 * an aggregation.
 */
export interface TelemetryMapping {
  id: string
  /** Derived from `HuntingHypothesis.id`. */
  hypothesisId: string
  /** The behaviour observable being mapped, verbatim from the behaviour. */
  observable: string
  /** The telemetry concept it needs. */
  concept: string
  index: string
  /** Exactly one of these is normally set; a mapping may name both. */
  sourcetype?: string
  dataModel?: string
  /** Behaviour concept -> concrete field, e.g. `process name -> process_name`. */
  fieldMapping: Readonly<Record<string, string>>
  confidence: number
  provenance: Provenance
  verification: VerificationStatus
  /**
   * The PRIMARY disagreement for this mapping, kept singular for the common
   * one-problem case. `disagreements` below is the complete set.
   */
  disagreement?: Disagreement
  /**
   * EVERY field-level disagreement found while resolving this mapping.
   *
   * A concept with two bad fields has two separate problems — a low-coverage
   * column and a documented-but-absent one — and reporting only the first
   * silently loses the second. §10 requires the disagreement be recorded, not
   * merely detected, so the full set is what the mapping carries; `disagreement`
   * remains as the head of this list for callers that want one line.
   */
  disagreements?: readonly Disagreement[]
  /** Why this mapping was chosen over alternatives. A reviewable reason. */
  reason: string
}

/** The full mapping result for a hypothesis, including what could not be mapped. */
/**
 * Whether a query may be built on this mapping.
 *
 * `mismatch` IS usable. It means the mapping is degraded — a field resolved
 * below the group-by floor, or a documented field excluded because live
 * telemetry does not have it — and the mapper has already kept the unusable
 * field out of `fieldMapping`. Refusing to plan against it would mean a
 * hypothesis touching one thin field could never be queried at all, and the
 * concept carrying the very evidence being hunted would be skipped in silence.
 *
 * `absent` is not usable: nothing resolved, so there is no question to ask.
 *
 * This lives on the type rather than at each call site because it had already
 * been written twice, and the two copies disagreed on `mismatch` — which is
 * how a mapping ends up plannable in one place and invisible in another.
 */
export function isMappingUsable(mapping: TelemetryMapping): boolean {
  return mapping.verification !== "absent"
}

export interface TelemetryMappingResult {
  hypothesisId: string
  mappings: readonly TelemetryMapping[]
  /**
   * Concepts with no usable telemetry. Kept SEPARATE from `mappings` so a
   * coverage gap cannot be mistaken for a successful mapping that happens to
   * have an empty index — the two lead to different actions (§11, §21).
   */
  unmappedConcepts: readonly {
    concept: string
    reason: string
    /** True when knowledge claims coverage but live observation contradicts it. */
    knowledgeClaimsCoverage: boolean
  }[]
  disagreements: readonly Disagreement[]
  /** §11: whether enough is mapped to plan a query at all. */
  sufficientForQueryPlanning: boolean
}
