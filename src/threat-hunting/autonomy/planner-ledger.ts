/**
 * TH7 §25/§26: the planner ledger.
 *
 * §25: "Do not rely on transcript to reconstruct autonomous decision history."
 *
 * WHY THIS IS A LEDGER AND NOT LOG LINES
 *
 * Every other subsystem in this repository records its decisions in an
 * append-only ledger with a typed record: queries, evidence, knowledge
 * retrieval, reconciliation. The autonomous planner is the component with the
 * MOST need of that and the LEAST natural place to put it, because its decisions
 * are the ones a human is least able to reconstruct from the output — a hunt
 * that concluded `inconclusive` looks identical whether the planner chose well
 * and the data was empty, or chose badly and ran out of budget.
 *
 * So every planner turn appends one record, and the record carries both halves
 * of the turn: what the planner WAS ALLOWED to do (§9), what it CHOSE, whether
 * that was valid, what happened, and whether it moved the hunt forward (§15).
 * Those five facts are what make "why did the planner run this query?" (§26)
 * answerable without reading a transcript.
 *
 * §26: the walk this enables —
 *
 *   DetectionCandidate → Hypothesis → PlannerAction → QueryIntent
 *                     → QueryRecord → Evidence → Reconciliation → Snapshot
 *
 * — is possible because `execution.causedQueryRecordIds` links the planner's
 * decision to the ledger records it produced, and those already cross-link to
 * everything else.
 */

import type { HuntActionType, HuntConclusion } from "./actions.ts"
import type { Violation } from "./action-validator.ts"

/** §13: why a hunt stopped. Every value is deterministic and reachable. */
export type TerminationReason =
  | "concluded"
  | "planner-budget-exhausted"
  | "query-budget-exhausted"
  | "no-valid-actions"
  | "environment-unavailable"
  | "cancelled"
  | "planner-error"
  | "repeated-invalid-actions"
  | "loop-detected"
  | "internal-error"

/** §29: how the planner call itself went. */
export type PlannerCallStatus =
  | "ok"
  | "malformed"
  | "timeout"
  | "provider-error"
  | "cancelled"

/**
 * §25: what happened when the action was applied.
 *
 * `not-executed` is a first-class outcome rather than an absence. An action that
 * was refused, or that the budget stopped, is a fact about the hunt; leaving the
 * field undefined would make "we did not run it" indistinguishable from "the
 * record was written before we knew".
 */
export interface ActionExecutionRecord {
  status: "ok" | "refused" | "budget-refused" | "error" | "not-executed"
  /** One line, report-ready. */
  detail: string
  /**
   * §26: the ledger records this action produced, in the order it produced them.
   *
   * This is the link that makes the explainability walk possible: from a planner
   * turn to the `QueryRecord` it caused, and from there to evidence and
   * reconciliation. Empty when the action produced no records (a refinement, a
   * conclusion) — and empty is the honest answer there, not a placeholder id.
   */
  causedQueryRecordIds: readonly string[]
  causedEvidenceEntryIds: readonly string[]
  causedKnowledgeRecordIds: readonly string[]
}

/**
 * §25: one planner turn.
 *
 * Every field is required. This record is the audit trail, and an optional field
 * on an audit record is a field that will be absent exactly when the hunt went
 * wrong and someone needs it.
 */
export interface PlannerLedgerEntry {
  id: string
  huntId: string
  /** 1-based planner turn. */
  plannerTurn: number
  /**
   * §13 of TH6C / §26: the environment snapshot in force when this decision was
   * taken, so a planning decision is traceable to a belief state.
   */
  stateSnapshotId: string
  /** §9: the deterministic allow-list presented to the planner. */
  allowedActions: readonly HuntActionType[]
  /** §9: why the allow-list looked that way — so `[]` explains itself. */
  allowListReason: string
  /** §29: how the planner call went. */
  plannerCall: {
    status: PlannerCallStatus
    /** Milliseconds, for a timeout budget to be tuned against. */
    elapsedMs: number
    /** Present when `status !== "ok"`. */
    failure?: string
  }
  /** What the planner chose. Absent only when the call itself failed. */
  chosenAction?: {
    type: HuntActionType
    hypothesisId?: string
    /** §27: the planner's stated reason. Stored verbatim; never parsed. */
    reason: string
    /** §28: metadata only, never consulted by policy. */
    expectedInformationGain?: string
    uncertainty?: number
    /** §14: the fingerprint used by loop detection. */
    fingerprint: string
  }
  /** §10: the validation outcome. */
  validation: {
    accepted: boolean
    violations: readonly Violation[]
    /** §21: set when a conclusion was proposed but refused. */
    rejectedConclusion?: {
      conclusion: HuntConclusion
      reason: string
    }
  }
  execution: ActionExecutionRecord
  /** §15: did this turn change anything material? */
  materialProgress: boolean
  /** §15: what changed, in one line. Empty when nothing did. */
  progressDetail: string
  /** §14: how many times this fingerprint has now repeated without progress. */
  repetitionCount: number
  /** §13: set when this turn caused termination. */
  terminationImpact?: TerminationReason
  timestamp: string
}

/**
 * §25: the ledger contract.
 *
 * `record` mints the id and returns it, matching `KnowledgeLedger` and
 * `ReconciliationLedger`. The controller needs the id to reference the turn from
 * a later record, and returning it is what stops the controller from having to
 * guess an id scheme.
 */
export interface PlannerLedger {
  record(draft: PlannerLedgerDraft): string
  /**
   * §13/§25: mark an already-recorded turn as the one that terminated the hunt.
   *
   * A method rather than a field on the draft because the controller does not
   * know a turn ended the hunt until AFTER it has applied the action and seen
   * whether the state moved (§15) — and the record has to exist by then anyway,
   * because a turn that crashed the loop must still be in the ledger.
   *
   * A no-op for an unknown id rather than a throw: the only caller passes an id
   * it just received, and making a missing id fatal would convert a ledger
   * annotation into a hunt-ending exception.
   */
  setTerminationImpact(entryId: string, reason: TerminationReason): void
  forHunt(huntId: string): readonly PlannerLedgerEntry[]
  all(): readonly PlannerLedgerEntry[]
  /** §29: turns where the planner produced something unusable. */
  violations(): readonly PlannerLedgerEntry[]
  /** §14: turns that were part of a detected loop. */
  loops(): readonly PlannerLedgerEntry[]
}

export type PlannerLedgerDraft = Omit<PlannerLedgerEntry, "id" | "timestamp">

export class InMemoryPlannerLedger implements PlannerLedger {
  #entries: PlannerLedgerEntry[] = []
  #counter = 0
  readonly #now: () => Date

  constructor(options: { now?: () => Date } = {}) {
    this.#now = options.now ?? (() => new Date())
  }

  record(draft: PlannerLedgerDraft): string {
    const id = `plan-${this.#counter}`
    this.#counter += 1
    this.#entries.push({ ...draft, id, timestamp: this.#now().toISOString() })
    return id
  }

  forHunt(huntId: string): readonly PlannerLedgerEntry[] {
    return this.#entries.filter((entry) => entry.huntId === huntId)
  }
  setTerminationImpact(entryId: string, reason: TerminationReason): void {
    const entry = this.#entries.find((candidate) => candidate.id === entryId)
    if (entry !== undefined) entry.terminationImpact = reason
  }

  all(): readonly PlannerLedgerEntry[] {
    return [...this.#entries]
  }

  violations(): readonly PlannerLedgerEntry[] {
    return this.#entries.filter((entry) => !entry.validation.accepted)
  }

  loops(): readonly PlannerLedgerEntry[] {
    return this.#entries.filter((entry) => entry.terminationImpact === "loop-detected")
  }

  get length(): number {
    return this.#entries.length
  }
}

/**
 * §14/§15: loop detection over action fingerprints.
 *
 * §14: "Do not rely on maxTurns alone."
 *
 * The reason is that maxTurns is a *cost* bound, and a loop is a *progress*
 * failure. A hunt that repeats one action twelve times hits maxTurns having
 * learned nothing, and a hunt that takes twelve genuinely different steps has
 * learned a great deal — the same number, opposite meanings. The detector
 * distinguishes them by asking whether the state changed between repeats.
 *
 * §15 defines what counts as change, and the critical half of the definition is
 * NEGATIVE: a planner response is not progress. Neither is a query that returned
 * the same rows as last time. Only new facts count.
 */
export class LoopDetector {
  readonly #maxRepeats: number
  readonly #counts = new Map<string, number>()

  constructor(maxRepeats: number) {
    this.#maxRepeats = maxRepeats
  }

  /**
   * Record a fingerprint and report its repetition count.
   *
   * `materialProgress` resets the count: if the previous identical action
   * produced a new fact, the next identical action is a legitimate follow-up
   * rather than a repetition. This is the whole subtlety — a planner that runs
   * the same aggregate twice because the first one revealed a new entity is
   * behaving correctly, and a detector that ignored progress would stop it.
   */
  observe(fingerprint: string, materialProgress: boolean): number {
    if (materialProgress) {
      this.#counts.set(fingerprint, 1)
      return 1
    }
    const prior = this.#counts.get(fingerprint) ?? 0
    const next = prior + 1
    this.#counts.set(fingerprint, next)
    return next
  }

  /** §14: has this fingerprint repeated enough to call it a loop? */
  isLoop(repetitionCount: number): boolean {
    return repetitionCount > this.#maxRepeats
  }

  get maxRepeats(): number {
    return this.#maxRepeats
  }
}
