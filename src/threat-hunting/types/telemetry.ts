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
  /**
   * TH6C §8: the name that SUPERSEDES this one, when the source says so.
   *
   * Added because schema drift cannot be detected honestly without it. The
   * synthetic corpus carries a migration note deprecating `CommandLine` in
   * favour of `process_command_line`, but a note is prose: before this field,
   * the two names arrived as two independent facts with nothing connecting
   * them, and a reconciler could only have guessed the relation from the shape
   * of the live data. Guessing is what §16 forbids ("encode environment-truth
   * policy in code"), and it would have made the "migration KnowledgeFact" of
   * §8 unidentifiable as such.
   *
   * Declared here, the link is a fact the knowledge plane asserts — which is
   * exactly what it is. Absent on every fact whose source states no migration,
   * so this is additive and no existing construction site changes.
   */
  renamedTo?: string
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
  /**
   * Behaviour concepts this sourcetype is documented to carry.
   *
   * The mapper's candidate list (`acme:process`, `process`, …) is a guess about
   * naming. An enterprise that records its own layout says here that
   * `XmlWinEventLog` carries process creation, so the mapper does not have to
   * match a synthetic spelling. Absent means the source says nothing about
   * concepts, not that it carries none.
   */
  coversConcepts?: readonly string[]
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
 * Correction 1 (TH6B): how much of the knowledge plane actually answered.
 *
 * The knowledge plane degrades rather than aborting (§17) — the hunt continues
 * on evidence alone. That is the right behaviour and it creates exactly one
 * hazard: a hunt that ran with NO documentation is externally indistinguishable
 * from a hunt that ran with all of it, because both produce a verdict.
 *
 *   available   — every lookup answered.
 *   partial     — some answered, some failed. Usable knowledge, incomplete.
 *   unavailable — nothing answered, or the provider is not configured.
 *
 * `partial` and `unavailable` are both "we are missing something", but only
 * `unavailable` means the verdict was reached with no documentation at all.
 */
export type KnowledgeAvailability = "available" | "partial" | "unavailable"

/**
 * TH6C §21: how much of the EVIDENCE plane answered.
 *
 * The mirror of `KnowledgeAvailability`, and needed for the same reason. §21
 * requires that a hunt whose live profiling failed must not turn documentation
 * into current-environment truth — and it cannot even state that claim without
 * a word for "we could not see the environment".
 *
 *   available   — every profiling call answered.
 *   partial     — some answered; the profile is real but incomplete.
 *   unavailable — nothing answered. The profile is empty because we are BLIND,
 *                 not because the environment is empty. §28: those are
 *                 different findings and must not be collapsed.
 */
export type EvidenceAvailability = "available" | "partial" | "unavailable"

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
  /**
   * Correction 1: how much of this is real.
   *
   * Optional on the TYPE so every existing construction site keeps compiling —
   * a synthetic `EnterpriseKnowledge` in a unit test is legitimately
   * `"available"` and need not say so. Absence is read as `"available"` by
   * `knowledgeIsDegraded` below, and the orchestrator — the one place that
   * actually talks to a provider — always sets it explicitly.
   */
  availability?: KnowledgeAvailability
  /**
   * Correction 5: the existing-detection lookup specifically failed.
   *
   * Separate from `availability` because the consequence is different in kind.
   * A failed guidelines lookup makes the hunt less well-informed; a failed
   * detection lookup makes the detection-overlap verdict UNKNOWABLE, and
   * `unknown` is the only honest answer (see `ExistingDetectionRelationship`).
   */
  existingDetectionsUnavailable?: boolean
}

/**
 * Correction 1: whether this knowledge plane was degraded, and how.
 *
 * A function rather than a field read because `availability` is optional and
 * "absent means available" is a policy decision that should be made in one
 * place. Note that `existingDetectionsUnavailable` alone makes this true even
 * when every call succeeded: a hunt that cannot see the enterprise's existing
 * rules has a gap in what it knows, whether or not the transport was healthy.
 */
export function knowledgeIsDegraded(knowledge: EnterpriseKnowledge): boolean {
  return (
    (knowledge.availability ?? "available") !== "available" ||
    knowledge.existingDetectionsUnavailable === true
  )
}

/** An index as observed live (§8 discoverIndexes). */
export interface LiveIndex {
  name: string
  /** Events seen in the discovery window. Synthetic in the fake provider. */
  eventCount: number
  /** Bounded lookback the count was taken over, in seconds. */
  overSeconds: number
  /**
   * TW-01: the extent Splunk reports for this index — the timestamp of its
   * FIRST and LAST event, in ISO 8601 UTC.
   *
   * These are not new information. `list_indexes` already emits them, the
   * transport already parses them (`parseIndexList`, `splunk-mcp-client.ts`),
   * and until TW-01 the provider threw them away one line later — so the
   * pipeline knew when every index began and ended and searched as though it
   * did not, anchoring each window to wall-clock now instead. The fix for that
   * is not a new probe; it is to stop discarding what was already read.
   *
   * ABSENT MEANS UNKNOWN, and unknown is a real state rather than an empty one:
   * `main` and `summary` report no range at all. A reader must render an absent
   * extent as `extent-unknown` — never as zero, and never as a refusal of the
   * estate.
   *
   * The reported `latest` is the instant of the last event and is therefore
   * INCLUSIVE, while a `SearchWindow` is exclusive. Nothing here adjusts for
   * that: the adjustment belongs where a domain is built from this extent, and
   * `estateWindowFromExtent` is the one place that does it.
   */
  earliest?: string
  latest?: string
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
  /**
   * TH6C §10: acceleration, as PROVEN by the running system.
   *
   * `DataModelKnowledge.accelerated` is a documentation claim — the knowledge
   * plane saying a model is accelerated, which is a claim about a configuration
   * someone wrote down and which may since have changed. `SplOptimizer`'s
   * tstats path is only sound over an acceleration that is actually ON, so §10
   * requires the optimizer to choose it from live verification rather than from
   * the document.
   *
   * This field is where live verification goes. Nothing populates it today, and
   * that is the honest state rather than a gap: `SplunkProvider` has no
   * data-model capability probe (its surface is discovery, field profiling and
   * the three search entry points), so no provider can certify acceleration.
   *
   * The alternative — letting the ABSENCE of a probe stand in silently as the
   * verdict — would make the same statement with none of the auditability: a
   * reader could not tell "we verified and it is off" from "we cannot verify".
   * Explicit and empty is the stronger form, and it means the day a probe is
   * added, the optimizer's gate needs no change to become reachable.
   */
  dataModelCapabilities?: readonly DataModelCapability[]
  /**
   * TW-01: THE TIME DOMAIN this estate occupies — configuration, not a query.
   *
   * This is the answer to "what does *now* mean here", and it is the reason
   * `latest=now` was wrong for this repository: BOTSv1's domain ends in August
   * 2016, so a window anchored to wall-clock now is anchored roughly a decade
   * away from the data. It may span weeks, months or years — the whole estate —
   * and it is NEVER itself sent to Splunk and never handed to an SPL composer.
   * A search is built from a `SearchWindow`, which is one query's interval and
   * must lie inside this domain.
   *
   * ABSENT MEANS "the present is the wall clock", which is the honest reading
   * for an estate that is being searched as it is lived in, and is why there is
   * no default value here: a default would silently point somewhere.
   *
   * CARRIED AS `{earliest, latest}` RATHER THAN AS AN `asOf` ANCHOR. An earlier
   * draft of TW-01 put a derived `asOf` on this interface as well. It was
   * dropped because a field that is by construction equal to another field on
   * the same object is a second source of truth waiting to drift — the exact
   * fault TW-01 exists to remove. `estateAnchor()` in `planning/search-window.ts`
   * derives the anchor from this one field, so there is one place to read and
   * nothing to keep in sync.
   */
  estateWindow?: { readonly earliest: string; readonly latest: string }
  guidelines: readonly SearchGuideline[]
  /** Every knowledge/live conflict found while building this profile (§10). */
  disagreements: readonly Disagreement[]
  lastVerifiedAt: string
}

/**
 * TH6C §10: a data model's acceleration as certified by the LIVE system.
 *
 * `verifiedAt` is required and `verifiedLive` is not optional, so an
 * unverified capability cannot be expressed as a value of this type at all.
 * That is deliberate: the type is the claim "something checked this against the
 * running environment", and a value that could carry `verifiedLive: false`
 * would eventually be read as a live observation that acceleration is off —
 * which is a different statement from never having looked.
 */
export interface DataModelCapability {
  /** The data model's name, matching `DataModelKnowledge.name`. */
  name: string
  /** True when the live system reports this model as accelerated. */
  accelerated: boolean
  /** When the live check ran. Required — an undated verification is not one. */
  verifiedAt: string
  provenance: Provenance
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
