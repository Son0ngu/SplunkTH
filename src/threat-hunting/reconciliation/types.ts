/**
 * Reconciled environment types — brief TH6C §2–§4, §13–§15.
 *
 * WHAT THIS IS FOR
 *
 * Two planes describe the same enterprise and are allowed to disagree:
 *
 *   knowledge  what the organisation DOCUMENTS  (advisory, `source: "knowledge"`)
 *   evidence   what Splunk DEMONSTRATES now     (authoritative, `source: "live-splunk"`)
 *
 * Before TH6C they met only inside `TelemetryMapper`, which resolved conflicts
 * inline: live-first, per field, with no record of what it displaced and no way
 * to say "this is documented but not executable". Everything here exists to
 * give that meeting a name, a record and a policy.
 *
 * ── §3: THIS IS NOT A MERGED BLOB ─────────────────────────────────────────
 *
 * `ReconciledEnvironment` WRAPS both planes. It holds the original
 * `EnterpriseKnowledge` and the original `SplunkEnvironmentProfile` untouched,
 * beside per-kind resolved views and the records that explain each resolution.
 *
 * The forbidden thing is a flat row with collapsed provenance:
 *
 *   { field: "process_command_line", confidence: 0.93 }        ← forbidden
 *
 * because once the two sources are averaged into one number, neither can be
 * examined again and no consumer can ask which plane said what. The required
 * shape keeps them addressable:
 *
 *   { concept, knowledge: [...], live: [...],
 *     resolution: { selected, reason, state } }                 ← required
 *
 * `ReconciliationRecord` is that shape. `knowledgeValue` and `liveValue` are
 * both retained as text, and `knowledgeFactIds` / `evidenceFactIds` name the
 * originating records, so a reader can always walk back to the fact each side
 * asserted. Nothing in this module overwrites a knowledge fact to make it look
 * live, or a live fact to make it look documented (§2).
 */

import type {
  EnterpriseKnowledge,
  EvidenceAvailability,
  KnowledgeAvailability,
  SplunkEnvironmentProfile,
} from "../types/telemetry.ts"

/**
 * §4: the closed set of ways two planes can relate for one subject.
 *
 * These are not severities and carry no ordering. `coverage-drift` is not worse
 * than `schema-drift`; they are different findings that call for different
 * handling, and a consumer that needs to rank them must say what it is ranking
 * for.
 */
export type ReconciliationState =
  /** Both planes describe the subject and agree. */
  | "aligned"
  /** Documented, but live observation could not find it. NOT executable (§6). */
  | "knowledge-only"
  /** Observed live with no documentation. NOT an error (§7). */
  | "live-only"
  /** Both describe it, but the document predates the observation. */
  | "knowledge-stale"
  /** The subject was renamed: the knowledge name is gone, a live sibling stands. */
  | "schema-drift"
  /** The field exists but is far less populated than the document implies (§9). */
  | "coverage-drift"
  /** Both planes describe it and contradict each other irreconcilably. */
  | "conflict"
  /** Neither plane answered, so no resolution is possible. */
  | "unresolved"

/**
 * §4: what kind of subject a record is about.
 *
 * The brief is explicit that this must not overfit to fields: the same
 * mechanism has to carry indexes, sourcetypes, data models, retention and
 * detection coverage. The field exists so a consumer can filter records by kind
 * without parsing `subject` strings.
 */
export type ReconciliationSubjectKind =
  | "index"
  | "sourcetype"
  | "field"
  | "data-model"
  | "retention"
  | "detection"

/**
 * §26: the coordinate a fact-id map is keyed by, e.g. `field:acme:process.foo`.
 *
 * Emitted by the engine alongside every record because the engine is the only
 * thing that knows which coordinate it LOOKED UP — reconstructing the key from
 * `subjectKind` + `subject` elsewhere would be a second implementation of the
 * same convention, and the two would drift silently: a mismatched key is a
 * lookup miss, and a miss yields an empty list that reads as "no facts" rather
 * than as an error.
 *
 * `subjectKind` cannot stand in for it. For a field the coordinate is
 * `<sourcetype>.<name>` while `subject` is the field name, so the join needs
 * the sourcetype — which appears only in the coordinate.
 */
export type ReconciliationCoordinate = string

/** §15: the minimum a ledger record must carry, plus the linkage §26 needs. */
export interface ReconciliationRecord {
  /** Minted by the ledger, `rec-<n>`. */
  id: string
  /** Assigned by the ledger at append time, so a record cannot be misfiled. */
  snapshotId: string
  /** The behaviour concept this was reconciled for, or `"environment"`. */
  concept: string
  subjectKind: ReconciliationSubjectKind
  /** e.g. `"acme:process.parent_process_name"`. */
  subject: string
  /**
   * §26: the key this subject's facts are filed under in the fact-id maps
   * (`field:acme:process.parent_process_name`). Emitted by the engine, which
   * performed the lookup and is therefore the only authority on the key.
   */
  coordinate: ReconciliationCoordinate
  /** The knowledge facts that asserted the knowledge side (§26 walk-back). */
  knowledgeFactIds: readonly string[]
  /** The evidence records that backed the live side (§26 walk-back). */
  evidenceFactIds: readonly string[]
  state: ReconciliationState
  /**
   * What execution may use. ABSENT when the subject is not executable.
   *
   * Absent rather than empty-string on purpose: an empty string is a value a
   * query could be built on, and §6 forbids exactly that for a documented-only
   * subject.
   */
  selectedValue?: string
  /** What knowledge said. RETAINED, never overwritten (§2, §5). */
  knowledgeValue?: string
  /** What live observation said. */
  liveValue?: string
  /** §6/§7/§18: the gate. `false` means no QueryIntent may name this subject. */
  executionAllowed: boolean
  /** Deterministic prose produced by code. Never a model's judgement (§16). */
  resolutionReason: string
  timestamp: string
}

/**
 * §11: retention, resolved to a planning bound.
 *
 * Three numbers, kept apart: what knowledge claimed, what live demonstrated,
 * and the bound the planner must respect. The first is never rewritten to match
 * the third — the whole point is that a reader can see the document said 90
 * days while the index only holds 30.
 */
export interface RetentionDecision {
  /** The index name, or `"environment"`. */
  subject: string
  /** What the documentation claims. Absent when it makes no claim. */
  knowledgeRetentionSeconds?: number
  /** The live discovery window. Absent when the index was never observed. */
  liveRetentionSeconds?: number
  /**
   * The bound planning must use — the smaller of the two that exist.
   *
   * `undefined` when neither exists, which is NOT the same as `0` (§28: a
   * missing window is not a zero-length window). A planner receiving `0` would
   * search nothing and report it as an empty environment.
   */
  selectedPlanningBoundSeconds?: number
  state: ReconciliationState
  recordId: string
}

/**
 * §12: how far a documented detection's enablement can honestly be asserted.
 *
 * Deliberately NOT the same vocabulary as `ReconciliationState`. §12's rule is
 * that "documented detection" and "active production detection" must not
 * collapse, and the collapse is prevented by giving enablement its own words.
 */
export type DetectionEnablement =
  /** The documentation describes it. Says nothing about it being ON. */
  | "documented"
  /** A live saved-search inspection confirmed it is enabled. */
  | "live-verified"
  /** Documented, but whether it is currently enabled is UNKNOWN. */
  | "status-unknown"
  /** Its SPL names telemetry live observation positively shows absent. */
  | "stale-documentation"

export interface DetectionReconciliation {
  detectionId: string
  knowledgeFactIds: readonly string[]
  state: ReconciliationState
  enablement: DetectionEnablement
  records: readonly ReconciliationRecord[]
}

export interface DataModelReconciliation {
  name: string
  /** The KNOWLEDGE claim, retained whatever is decided (§2). */
  knowledgeAccelerated?: boolean
  /** Present ONLY when a provider proved it against the running system. */
  liveAccelerated?: boolean
  /**
   * §10: whether acceleration was verified against the live environment.
   *
   * False for every provider that exists today — `SplunkProvider` has no
   * capability probe. The optimizer's tstats gate reads this and nothing else,
   * so an unverifiable claim cannot authorize the optimized path.
   */
  capabilityVerified: boolean
  state: ReconciliationState
  recordId: string
}

/** §4/§17: a field as resolved, for the mapper to consume without re-deriving. */
export interface ReconciledField {
  /** The sourcetype the field belongs to. */
  subject: string
  /** The SELECTED name — may differ from the knowledge name under §8. */
  name: string
  /** The documented name, retained when it differs. */
  knowledgeName?: string
  state: ReconciliationState
  /** Live coverage 0..1, when observed. */
  coverage?: number
  sampleValues: readonly string[]
  type?: string
  verifiedAt?: string
  executionAllowed: boolean
  recordId: string
}

export interface ReconciledIndex {
  name: string
  state: ReconciliationState
  eventCount?: number
  overSeconds?: number
  /** §6: false for a documented index live observation could not find. */
  executionAllowed: boolean
  recordId: string
}

export interface ReconciledSourcetype {
  name: string
  index: string
  state: ReconciliationState
  knowledgeName?: string
  executionAllowed: boolean
  recordId: string
}

/**
 * §2–§4: both planes, retained whole, with the resolutions that relate them.
 *
 * `knowledge` and `profile` are the ORIGINALS — the same objects the hunt
 * loaded and profiled, not copies. Holding them here is what makes "the
 * original facts remain addressable" (§3) true rather than aspirational.
 */
export interface ReconciledEnvironment {
  knowledge: EnterpriseKnowledge
  profile: SplunkEnvironmentProfile
  /** §1: derived from the knowledge ledger, carried through for the snapshot. */
  knowledgeAvailability: KnowledgeAvailability
  /** §21: whether the evidence plane answered, so a degraded hunt can say so. */
  evidenceAvailability: EvidenceAvailability
  fields: readonly ReconciledField[]
  indexes: readonly ReconciledIndex[]
  sourcetypes: readonly ReconciledSourcetype[]
  dataModels: readonly DataModelReconciliation[]
  retention: readonly RetentionDecision[]
  detections: readonly DetectionReconciliation[]
  /** Every resolution, in the order it was decided. §26 walks these. */
  records: readonly ReconciliationRecord[]
  /**
   * §11: the bound `QueryPlanner` must respect.
   *
   * `undefined` when no window is known — the planner keeps its own default
   * rather than being told the environment is zero seconds deep.
   */
  planningBoundSeconds?: number
  snapshotId: string
  createdAt: string
}

/** §23: one drift finding, shaped so TH7 can consume it without re-deriving. */
export interface DriftEntry {
  subject: string
  concept: string
  state: ReconciliationState
  knowledgeSays?: string
  liveSays?: string
  resolutionReason: string
  recordId: string
}

/**
 * §23: drift by category.
 *
 * "This is not just for humans. Later TH7 can use it." So the categories are
 * the contract: each is a named array of the same entry shape, and a consumer
 * asks for the category it cares about rather than filtering a flat list and
 * re-implementing the classification.
 */
export type EnvironmentDriftReport = {
  snapshotId: string
  schemaDrift: readonly DriftEntry[]
  coverageDrift: readonly DriftEntry[]
  knowledgeOnlyTelemetry: readonly DriftEntry[]
  liveOnlyTelemetry: readonly DriftEntry[]
  dataModelDrift: readonly DriftEntry[]
  retentionDrift: readonly DriftEntry[]
  unresolvedConflicts: readonly DriftEntry[]
}
