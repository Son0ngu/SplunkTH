/**
 * PEAK-01: the hunt PROGRAM, as distinct from the hunt.
 *
 * WHY THIS FILE EXISTS
 *
 * Everything under `types/` describes one hunt: a threat input, a hypothesis, a
 * query, the evidence it returned, the detection it produced. That vocabulary is
 * complete, and it is complete for a reason — a hunt is a self-contained act of
 * investigation and each of its artifacts can be judged on its own.
 *
 * What it cannot describe is a PROGRAM: the thing that decides which hunts to
 * run, and what to do with what they collectively learned. Two facts follow from
 * that, and both are load-bearing:
 *
 *   **A hunt's artifacts are discarded when it ends.** Every ledger is built
 *   inside the runner and dies with it. `HuntOrchestrator.run()` returns a
 *   `HuntResult`, `HuntController.run()` returns a `HuntOutcome`, and nothing
 *   retains either. So the pipeline can compute a gap — `ReconciliationEngine`
 *   already emits an `EnvironmentDriftReport` with seven named categories, and
 *   `TelemetryMappingResult` already carries `unmappedConcepts` — but it can
 *   never say the gap RECURRED. "This field is documented and 12% populated" is a
 *   finding. "This field has been documented and 12% populated in each of the
 *   last five hunts" is a work item, and it is the one a hunting program exists
 *   to produce.
 *
 *   **Nothing states what a hunt is FOR before it runs.** `ThreatInput` says
 *   what to interpret; it does not say what claim the hunt intends to test, why
 *   it is worth a turn, or which technique it is about. A hunt without a stated
 *   claim is a browse, and a browse cannot be refuted — which means it cannot
 *   teach anything.
 *
 * This is the vocabulary for the layer that fixes both. It sits ABOVE the
 * pipeline and is written entirely in terms the pipeline already produces; see
 * `program/hunt-program.ts` for the boundary rule that keeps it there.
 *
 * ── PEAK ──────────────────────────────────────────────────────────────────
 *
 * The framing is Splunk's PEAK ("Prepare, Execute, Act with Knowledge", David
 * Bianco / SURGe). SplunkTH already implements Execute more rigorously than PEAK
 * describes it; what it lacked is Prepare (`HuntBacklogItem`) and Act
 * (`GapRecord`, `HuntMetrics`, `HuntReport`). The names here are deliberately
 * PEAK's where PEAK has one, so a reader who knows the framework can find their
 * way around, and deliberately SplunkTH's where the repo already has a sharper
 * word for the same thing.
 *
 * ── WHAT IS NOT HERE ──────────────────────────────────────────────────────
 *
 * No publish, deploy, schedule, enable or save. `DetectionOutputLevel` names
 * PEAK's four output forms, and the top one — `signature` — is reachable only
 * from an `ApprovedDetection`, which only a human can produce (DET-01 §10). The
 * program layer RECORDS approvals; it cannot create one, and there is no field
 * here in which to try.
 */

import type { DetectionCandidate, ExistingDetectionCheck } from "./detection.ts"
import type { ReductionWarning } from "./evidence.ts"
import type { ReconciliationRecord } from "../reconciliation/types.ts"
import type {
  EvidenceAvailability,
  KnowledgeAvailability,
  TelemetryMappingResult,
} from "./telemetry.ts"

// ── PEAK: PREPARE ───────────────────────────────────────────────────────────

/**
 * Where a hunt came from.
 *
 * The first five members are `ThreatInputKind`'s, restated rather than
 * re-exported so this union can grow without widening the type the interpreter
 * accepts. `ThreatInterpreter` takes a `ThreatInput`, and a `baseline-outlier`
 * or `gap` hunt is still fed to it as ordinary text — the source is program
 * metadata, not a new input format. Keeping the two unions separate is what
 * makes that explicit: adding a source here cannot change what the interpreter
 * will parse.
 */
export type HuntSource =
  /** The five the interpreter already accepts. */
  | "idea"
  | "poc"
  | "cve"
  | "threat-intelligence"
  | "existing-rule"
  /**
   * PEAK's second hunt type, deferred to PEAK-02.
   *
   * A member now, with no producer yet, because it is the seam: when the
   * baseline/EDA engine lands it emits `HuntBacklogItem`s through the same
   * queue, and no type here has to change to let it. A union member with no
   * producer is a promise the compiler can hold; a comment saying "we will add
   * this later" is not.
   */
  | "baseline-outlier"
  /**
   * Produced by `HuntProgram.proposeFromGap`. This is PEAK's loop closing:
   * something the enterprise could not see becomes something to hunt for.
   */
  | "gap"
  | "stakeholder-request"

/**
 * The backlog item's lifecycle.
 *
 * `blocked` is separate from `abandoned` and the distinction is the useful part:
 * an abandoned hunt was judged not worth running, while a blocked one is still
 * wanted and cannot proceed — usually because the telemetry it needs is exactly
 * the gap that produced it. A register that merged them would lose the only
 * signal that says "fixing this gap unblocks this hunt".
 */
export type HuntBacklogStatus =
  | "proposed"
  | "approved"
  | "running"
  | "completed"
  | "abandoned"
  | "blocked"

/**
 * PEAK Prepare: a hunt that is wanted and has not been run.
 *
 * `hypothesisToTest` is required, and it is the field that makes this PEAK's
 * artifact rather than a to-do list. PEAK's point is that a hunt is a TEST: it
 * states a falsifiable claim first, and the hunt's result is the claim's fate.
 * A hunt with no stated claim can only ever report "here is what I saw", which
 * is not a result anyone can act on or argue with.
 *
 * `requiredConcepts` is what lets the register connect a gap back to the hunts
 * it blocks — the join that makes `blocked` computable instead of asserted.
 */
export interface HuntBacklogItem {
  id: string
  /** What we intend to establish, in one sentence. */
  objective: string
  source: HuntSource
  /**
   * MITRE ATT&CK technique ids, e.g. `["T1059.001"]`.
   *
   * Carried HERE and nowhere else. `ThreatBehavior` is frozen and deliberately
   * free of external vocabularies — it describes what an adversary DOES, and
   * ATT&CK is a classification of that, which is a different kind of statement
   * made by a different actor. Attaching techniques to the backlog item keeps
   * the classification at the layer where a human is already choosing.
   *
   * Optional because a hunt is often proposed from a gap or a stakeholder
   * question before anyone has classified it, and forcing a technique id would
   * invite a wrong one.
   */
  techniqueIds?: readonly string[]
  priority: "low" | "medium" | "high"
  /**
   * Telemetry concepts the hunt will need.
   *
   * The join key between the backlog and the gap register: a `telemetry-gap` on
   * a concept named here is what makes this item `blocked` rather than merely
   * `proposed`.
   */
  requiredConcepts: readonly string[]
  /** The falsifiable claim, stated BEFORE the hunt. PEAK Prepare. */
  hypothesisToTest: string
  status: HuntBacklogStatus
  /** Why this exists. For a gap-derived item, names the gap id. */
  rationale: string
  createdBy: string
  createdAt: string
}

// ── the fold-in bundle ──────────────────────────────────────────────────────

/**
 * The status a run settled on.
 *
 * Deliberately the SUPERSET of `HypothesisStatus` and `HuntOutcome["finalStatus"]`,
 * because the two runners can express different things. `HuntController` has
 * `insufficient-environment` as its own value; `HuntOrchestrator` reaches the
 * same state through a hypothesis that stays `inconclusive`. The bundle keeps
 * the richer vocabulary and the orchestrator adapter derives the distinction
 * from `mapping.sufficientForQueryPlanning` rather than flattening it — see
 * `executionFromResult`.
 */
export type HuntFinalStatus =
  | "open"
  | "supported"
  | "refuted"
  | "inconclusive"
  | "insufficient-environment"

/**
 * Which gap sources a bundle actually carries.
 *
 * THE DISTINCTION THIS TYPE EXISTS FOR
 *
 * "We could not look" and "we looked and saw nothing" must not arrive as the
 * same value. It is the rule the whole repository is built on — `SAFETY.md`
 * states it for the null-result branch, `reconciliation/types.ts` states it for
 * an unresolved subject — and a program layer that folded gaps from several
 * hunts would be the easiest place in the codebase to violate it, because an
 * absent source and an empty source both contribute zero gaps.
 *
 * So the bundle says which sources it HAS, and a `false` here means the
 * corresponding gap kinds are UNKNOWN for this hunt rather than absent. The
 * register reports that as a gap about the record itself, never as a clean
 * result.
 *
 * The asymmetry is real and is the reason this is a struct rather than a
 * constant: `HuntOrchestrator.run()` returns a `HuntResult` carrying
 * `mapping: TelemetryMappingResult`, while `HuntController.run()` returns a
 * `HuntOutcome` that carries no mapping at all.
 */
export interface GapSourceAvailability {
  /** `TelemetryMappingResult` — `unmappedConcepts` and `disagreements`. */
  mapping: boolean
  /** The reconciliation ledger's records for this snapshot. */
  reconciliation: boolean
  /** `ExistingDetectionCheck` — the detection-overlap reading. */
  overlap: boolean
  /** `ReductionWarning`s from the last search. */
  reduction: boolean
}

/**
 * One hunt, normalised, as the program layer sees it.
 *
 * A pure value: no provider, no ledger, no callback. That is what makes it
 * storable, and it is also what keeps the program layer on its side of the
 * boundary — a bundle cannot reach back into the pipeline even in principle.
 *
 * The ids are the point. Every field here is either an id that resolves against
 * the runner's ledgers or a deterministic value derived from one, so a gap the
 * register reports can be walked back to the reconciliation record that attested
 * it. PEAK's "someone other than you should be able to recreate your results",
 * applied across a program rather than to a single hunt.
 */
export interface HuntExecution {
  huntId: string
  /** Set when the hunt was run from the backlog. Absent for an ad-hoc run. */
  backlogItemId?: string
  objective: string
  startedAt: string
  finishedAt: string
  finalStatus: HuntFinalStatus
  /** Why the loop stopped, in the runner's own vocabulary. */
  termination: string
  knowledgeAvailability: KnowledgeAvailability
  evidenceAvailability: EvidenceAvailability
  /** TH6C §14: the environment snapshot this hunt ran against. */
  snapshotId: string
  /** Present only when the deterministic builder produced one. */
  detection?: DetectionCandidate
  /** The overlap reading, when the runner produced one. */
  overlap?: ExistingDetectionCheck
  /**
   * Present on the orchestrator path only.
   *
   * Its ABSENCE is recorded in `sources.mapping` rather than treated as an empty
   * mapping — a controller-run hunt whose unmapped concepts are unknown must not
   * read as a hunt that mapped everything.
   */
  mapping?: TelemetryMappingResult
  /** Warnings from the last reduction, so truncation survives the run. */
  reductionWarnings: readonly ReductionWarning[]
  /**
   * The reconciliation records for `snapshotId`, copied so the bundle is
   * self-contained.
   *
   * These are the richest gap source in the repository: `ReconciliationRecord`
   * already distinguishes `knowledge-only`, `schema-drift`, `coverage-drift` and
   * `conflict`, each with a `resolutionReason` written by code rather than by a
   * model.
   */
  reconciliationRecords: readonly ReconciliationRecord[]
  sources: GapSourceAvailability
}

// ── PEAK: ACT — the gap register ────────────────────────────────────────────

/**
 * The kinds of thing an enterprise cannot see.
 *
 * Every member is DERIVED from something the pipeline already computes; none of
 * them is a new judgement. The mapping is in `program/gap-register.ts` and is
 * the whole content of that module.
 *
 * `bounding-gap` is deliberately a gap rather than a warning. A result that was
 * truncated is a place where the hunt SAW but did not see all of it, and a
 * program that treated that as a footnote would report "no evidence of X" from a
 * query that had been cut off. It is listed last because it is the only member
 * that is about the hunt rather than about the enterprise.
 */
export type GapKind =
  /** A concept the behaviour needed and the enterprise cannot observe. */
  | "telemetry-gap"
  /** Documentation and live observation disagree — schema drift or conflict. */
  | "documentation-drift"
  /** The field exists but is too sparsely populated to group or filter on. */
  | "coverage-gap"
  /** Existing detections do not cover this behaviour. */
  | "detection-gap"
  /** The evidence plane could not answer. A finding about visibility. */
  | "visibility-gap"
  /** The knowledge plane could not answer. A finding about the runbooks. */
  | "knowledge-gap"
  /**
   * The hunt's view was BOUNDED — it saw part of the picture, in one of two ways.
   *
   * Either the result was truncated (`ReductionWarning`), or a gap source was
   * never in the record at all (`GapSourceAvailability` false). Both are the same
   * finding at different resolutions: something about this hunt's view is
   * UNKNOWN, and unknown is not the same as empty.
   *
   * Deliberately a gap rather than a footnote. A program that treated truncation
   * as a warning would report "no evidence of X" from a query that had been cut
   * off, and one that treated a missing source as silence would report a hunt
   * that mapped everything when it never mapped anything. It is listed last
   * because it is the only member about the hunt rather than about the
   * enterprise — a distinction the report has to render rather than bury.
   */
  | "bounding-gap"

/**
 * The stable identity of a gap: `<kind>:<subject>`.
 *
 * This function is the register's entire mechanism. Recurrence is counted by
 * identity, and identity has to be a function of WHAT the gap is about rather
 * than of when it was found — otherwise every hunt mints a fresh record and the
 * count is always one.
 *
 * `subject` is normalised to lower case and trimmed so that the same subject
 * spelled differently by two sources is one gap rather than two.
 */
export function gapId(kind: GapKind, subject: string): string {
  return `${kind}:${subject.trim().toLowerCase()}`
}

/**
 * One hunt's contribution to a gap.
 *
 * Kept as a list rather than a count because the count is the least interesting
 * part. A reader asking "why does this gap say five?" needs the five hunts, and
 * a register that stored `occurrences: 5` would have thrown away the answer to
 * the only question anyone asks about it.
 */
export interface GapOccurrence {
  huntId: string
  backlogItemId?: string
  snapshotId: string
  at: string
  /** The record's own deterministic detail, carried verbatim. Never rewritten. */
  detail: string
  /**
   * TH6C §26: the ids that attest this occurrence.
   *
   * Reconciliation record ids, query record ids, or both. A gap claim that
   * resolves to nothing is an assertion, and the repository does not ship those.
   */
  attestationIds: readonly string[]
}

/**
 * A gap, accumulated across every hunt that found it.
 *
 * THE FIELD THAT JUSTIFIES THIS TYPE
 *
 * `occurrences` is the whole point. Every gap kind here is already computed by
 * the pipeline for a single hunt and reported in that hunt's own output. What no
 * single hunt can produce is the accumulation — and the difference is not
 * cosmetic. A documented field at 12% coverage found once is a curiosity. Found
 * in five consecutive hunts it is a runbook that needs fixing, and it is the
 * single most actionable artifact a hunting program produces.
 */
export interface GapRecord {
  /** `gapId(kind, subject)` — stable across hunts, which is what makes the count work. */
  id: string
  kind: GapKind
  subject: string
  /** The behaviour concept this gap was found under, when one applies. */
  concept?: string
  /** Every hunt that produced it, oldest first. */
  occurrences: readonly GapOccurrence[]
  firstSeenAt: string
  lastSeenAt: string
  /**
   * What the gap is, in prose.
   *
   * Taken from the FIRST occurrence's own deterministic detail rather than
   * regenerated, so the sentence a reader sees is the one the pipeline wrote at
   * the moment it observed the gap. A register that re-worded it would be
   * interpreting, and this layer does not interpret.
   */
  detail: string
  /**
   * What would close it, when the source said.
   *
   * From `ReconciliationRecord.resolutionReason` where one exists. Absent rather
   * than guessed: a remedy nobody computed is a suggestion, and a register full
   * of suggestions stops being a register.
   */
  remedy?: string
  status: "open" | "closed"
}

// ── PEAK: the hierarchy of detection outputs ────────────────────────────────

/**
 * PEAK's four output forms, ascending automation.
 *
 * The value of the hierarchy is that it forces a finding to say what it is FOR.
 * "We found something" is not an output; a report, a dashboard, a rule in code
 * and a deployed signature are four different things with four different costs
 * and four different maintenance burdens, and a hunt that does not choose is
 * leaving the choice to whoever reads the finding last.
 *
 * What SplunkTH can reach today, honestly:
 *
 *   `report`            — `HuntReport` §2. Always available.
 *   `dashboard`         — NOTHING. There is no dashboard, no saved search and no
 *                         visualization anywhere in this repository, and no field
 *                         here pretends otherwise. A finding that would be best
 *                         served by one says so and stops.
 *   `analytics-in-code` — `DetectionIR` / `DetectionCandidate`. DET-01.
 *   `signature`         — `ApprovedDetection`, and ONLY via a human decision.
 *                         `recordDecision` refuses any reviewer not marked
 *                         `kind: "human"`, so the program layer cannot reach
 *                         this level on its own, by construction.
 */
export type DetectionOutputLevel =
  | "report"
  | "dashboard"
  | "analytics-in-code"
  | "signature"

// ── PEAK: ACT — metrics and the report ──────────────────────────────────────

/**
 * Program metrics, all DERIVED.
 *
 * Nothing here is entered by hand and nothing is inferred from an intention. A
 * metric that counts what was planned rather than what happened is worse than no
 * metric, because it is a number someone will make a decision with.
 *
 * `byStatus` keeps `insufficient-environment` separate from `inconclusive`, the
 * same way `HuntOutcome.finalStatus` does and for the same reason: the remedy
 * for the first is to widen collection or reach another index, and the second
 * says no infrastructure change would help. A metric that merged them would
 * report a visibility problem as a hunting problem.
 */
export interface HuntMetrics {
  hunts: {
    total: number
    byStatus: Readonly<Record<HuntFinalStatus, number>>
    byTermination: Readonly<Record<string, number>>
  }
  gaps: {
    total: number
    open: number
    closed: number
    byKind: Readonly<Record<GapKind, number>>
    /**
     * Gaps seen in more than one hunt.
     *
     * The one number here that no single hunt can compute, and the reason the
     * register exists. A register whose `recurring` is always zero is either
     * brand new or not accumulating.
     */
    recurring: number
  }
  detections: {
    candidates: number
    /** By PEAK's output level, so "how much of this is a rule?" is answerable. */
    byOutputLevel: Readonly<Record<DetectionOutputLevel, number>>
  }
  backlog: {
    total: number
    byStatus: Readonly<Record<HuntBacklogStatus, number>>
    /** Items blocked by a gap — the join that makes `blocked` computable. */
    blockedByGap: number
  }
  /**
   * PEAK's "can we even hunt here" number.
   *
   * The share of hunts that ended `insufficient-environment`. Deliberately NOT
   * named a success rate: a program with a low rate may be hunting an estate it
   * cannot see, and a program with a high rate may be hunting trivialities.
   */
  environmentLimitedRate: number
}

/** One hunt's finding, as the report states it. */
export interface HuntFinding {
  huntId: string
  backlogItemId?: string
  objective: string
  /** The claim that was tested. */
  hypothesisStatement: string
  status: HuntFinalStatus
  /**
   * What form of output this finding warrants.
   *
   * Computed from what the hunt actually produced, never chosen for effect: a
   * hunt that built no candidate cannot claim `analytics-in-code`, and one with
   * no human decision cannot claim `signature`.
   */
  outputLevel: DetectionOutputLevel
  /** The detection candidate, when the builder produced one. */
  detectionId?: string
  /** TH6C §26: ids a reader walks to re-derive the finding. */
  attestationIds: readonly string[]
}

/**
 * A proposal, summarised for the report.
 *
 * `status` is a union with `awaiting-human` as its own member rather than a
 * boolean, because "waiting" and "rejected" are different states and a report
 * that rendered both as "not approved" would make a proposal that was turned
 * down look like one still in the queue.
 */
export interface HuntProposalSummary {
  proposalId: string
  candidateId: string
  hypothesisId: string
  /** What the backtest MEANT — `inconclusive` is not "no firings". */
  outcomeKind: string
  status: "awaiting-human" | "approved" | "rejected" | "needs-work"
  /** What the human acknowledged, when they decided. */
  openQuestions: readonly string[]
}

/**
 * PEAK Act: the stakeholder artifact.
 *
 * ── THE SECTION THAT MATTERS ──────────────────────────────────────────────
 *
 * `findings` and `gaps` are SEPARATE FIELDS and are never merged into one list.
 * They are findings about different subjects: `findings` is what we learned
 * about the THREAT, `gaps` is what we learned about the ENTERPRISE. A report
 * that interleaved them would let "we could not look" read as "we looked and saw
 * nothing" — the one failure this entire repository is organised to prevent —
 * and it would do it at the exact moment a human is deciding where to spend
 * money.
 *
 * `notHunted` is the third honesty field. A report of what a program found is
 * misleading without what it did not look for, and the backlog is the only place
 * that knows.
 */
export interface HuntReport {
  id: string
  generatedAt: string
  /** (1) PEAK Prepare — what we set out to test. */
  objectives: readonly {
    backlogItemId: string
    objective: string
    hypothesisToTest: string
    source: HuntSource
    techniqueIds: readonly string[]
  }[]
  /** (2) What we found. A finding about the THREAT. */
  findings: readonly HuntFinding[]
  /** (3) What we could not see. A finding about the ENTERPRISE. Never merged with (2). */
  gaps: readonly GapRecord[]
  /** (4) What we propose. Recorded, never approved, by this layer. */
  proposals: readonly HuntProposalSummary[]
  /** (5) What is unresolved — from proposals, gaps and the register itself. */
  openQuestions: readonly string[]
  /** (6) Derived counts. */
  metrics: HuntMetrics
  /** (7) What we did NOT hunt. */
  notHunted: readonly {
    backlogItemId: string
    objective: string
    status: HuntBacklogStatus
  }[]
  /**
   * The standing caveats, always present, never empty.
   *
   * A report is the artifact most likely to be read by someone who did not build
   * the system, so the limits travel with it rather than living in a document
   * the reader has not opened.
   */
  caveats: readonly string[]
}
