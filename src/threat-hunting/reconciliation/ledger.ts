/**
 * The reconciliation ledger — brief TH6C §15.
 *
 * The fourth ledger, and deliberately a peer of the other three rather than a
 * field on one of them. `QueryLedger` records what was asked of Splunk,
 * `EvidenceLedger` what came back, `KnowledgeLedger` what the documentation
 * said. None of those can record "these two disagreed, and here is what we
 * decided" — that statement belongs to neither plane and is the whole subject
 * of TH6C.
 *
 * ── THE CONVENTIONS IT FOLLOWS ────────────────────────────────────────────
 *
 * APPEND-ONLY. There is no update and no delete, and `all()` returns a
 * defensive copy. This is not stylistic: §14 requires that a candidate built on
 * Monday stays traceable to Monday's state, which is unimplementable if a later
 * verification can rewrite the record that justified it.
 *
 * IT MINTS ITS OWN IDS, like `KnowledgeLedger` and unlike the other two. The
 * reason is the same one `KnowledgeLedger` documents: the only way to reference
 * a record is to hold the value the ledger gave back, so a caller cannot
 * fabricate an id that collides with one already issued.
 *
 * IT STAMPS `snapshotId`, and specifically does so HERE rather than accepting
 * it in the draft. A record filed under the wrong snapshot would defeat §14
 * invisibly — the record would look well-formed and the audit trail would be
 * quietly wrong. Assigning it at append time, from the snapshot being written,
 * makes misfiling unrepresentable rather than merely discouraged.
 */

import type { ReconciliationRecord } from "./types.ts"

/**
 * A record before the ledger has given it an identity.
 *
 * `snapshotId` is absent by construction — see the note above.
 */
export type ReconciliationDraft = Omit<ReconciliationRecord, "id" | "timestamp" | "snapshotId">

export interface ReconciliationLedger {
  /** Mint an id, stamp the time and snapshot, and append. Returns the id. */
  record(snapshotId: string, draft: ReconciliationDraft): string
  /** Append a record that already has an identity (adoption, not duplication). */
  append(record: ReconciliationRecord): void
  forSnapshot(snapshotId: string): readonly ReconciliationRecord[]
  all(): readonly ReconciliationRecord[]
}

export class InMemoryReconciliationLedger implements ReconciliationLedger {
  #records: ReconciliationRecord[] = []

  record(snapshotId: string, draft: ReconciliationDraft): string {
    const id = `rec-${this.#records.length}`
    this.#records.push({
      ...draft,
      id,
      snapshotId,
      timestamp: new Date().toISOString(),
    })
    return id
  }

  append(record: ReconciliationRecord): void {
    this.#records.push(record)
  }

  forSnapshot(snapshotId: string): readonly ReconciliationRecord[] {
    return this.#records.filter((record) => record.snapshotId === snapshotId)
  }

  all(): readonly ReconciliationRecord[] {
    // A copy, not the array itself: `readonly` is erased at runtime, so handing
    // out the live array would let a caller push into it and bypass every
    // invariant above.
    return [...this.#records]
  }
}
