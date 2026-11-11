/**
 * Environment snapshots — brief TH6C §13, §14, §27.
 *
 * WHAT A SNAPSHOT IS FOR
 *
 * §14's requirement is an audit claim: a `DetectionCandidate` generated on
 * Monday must remain traceable to Monday's environment state, even after later
 * verification changes what the system believes. That is unimplementable if
 * "the environment state" is a mutable thing the system keeps updating, because
 * then Tuesday's retrieval silently rewrites the answer to "what did we know on
 * Monday?".
 *
 * So a snapshot is IMMUTABLE and a new reconciliation creates a NEW one. The
 * old one is never updated and never deleted. §27's scenario — knowledge later
 * agrees with live — produces a second snapshot beside the first, and Monday's
 * candidate still resolves to Monday's.
 *
 * ── §13: IDS, NOT PAYLOADS ────────────────────────────────────────────────
 *
 * "Do NOT duplicate full fact payloads unnecessarily. Use IDs/references where
 * practical." The three ledgers already hold the facts; copying them in here
 * would create a second copy that could disagree with the first, which is the
 * failure §13's rule prevents. So the snapshot holds ids and points at the
 * ledgers.
 *
 * The one exception is `environment`, and it is not really an exception: it is
 * a REFERENCE to the same immutable `ReconciledEnvironment` the hunt used, and
 * that object contains no more than the two original planes the ledgers already
 * hold. Keeping it makes the snapshot self-describing for a reader asking "what
 * did the system believe when this candidate was built?" without forcing them
 * to replay a reconciliation.
 */

import type { EvidenceAvailability, KnowledgeAvailability } from "../types/telemetry.ts"
import type { ReconciledEnvironment } from "./types.ts"

export interface EnvironmentSnapshot {
  /** `snap-<n>`, minted by the store. */
  id: string
  createdAt: string
  hypothesisId: string
  knowledgeAvailability: KnowledgeAvailability
  evidenceAvailability: EvidenceAvailability
  /** §13: the ledger records this reconciliation was built from. */
  knowledgeRecordIds: readonly string[]
  /** §13: the reconciliation records it produced. */
  reconciliationRecordIds: readonly string[]
  queryRecordIds: readonly string[]
  evidenceRecordIds: readonly string[]
  /** The bounded scope and window the evidence plane was read over. */
  scope: { indexes: readonly string[]; lookbackSeconds: number }
  /** §11: the bound this snapshot's reconciliation selected. */
  planningBoundSeconds?: number
  /** A handle on the reconciled view, itself immutable. */
  environment: ReconciledEnvironment
}

/**
 * The snapshot store.
 *
 * Same append-only convention as the three ledgers: `record` adds, `get` and
 * `all` read, and there is deliberately NO update and NO delete. A method that
 * could rewrite a snapshot would defeat §14 at the first convenient moment.
 */
export class InMemorySnapshotStore {
  #snapshots: EnvironmentSnapshot[] = []

  record(
    snapshot: Omit<EnvironmentSnapshot, "id" | "createdAt">,
  ): string {
    const id = `snap-${this.#snapshots.length}`
    this.#snapshots.push({
      ...snapshot,
      id,
      createdAt: new Date().toISOString(),
    })
    return id
  }

  get(id: string): EnvironmentSnapshot | undefined {
    return this.#snapshots.find((snapshot) => snapshot.id === id)
  }

  forHypothesis(hypothesisId: string): readonly EnvironmentSnapshot[] {
    return this.#snapshots.filter((snapshot) => snapshot.hypothesisId === hypothesisId)
  }

  all(): readonly EnvironmentSnapshot[] {
    // A copy, not the array itself — `readonly` is erased at runtime.
    return [...this.#snapshots]
  }

  get length(): number {
    return this.#snapshots.length
  }
}
