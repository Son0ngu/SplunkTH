/**
 * `EvidenceLedger` and `QueryLedger` — brief §20 and §27.
 *
 * §20: "The model should not have to recover evidence from free-form transcript
 * history." §27 says the same thing about searches.
 *
 * Both ledgers exist because a transcript is a terrible database. It is ordered
 * by conversation rather than by hypothesis, it interleaves four kinds of
 * content, and recovering "what did we find out about host-014" from it means
 * reading everything. Everything downstream that needs history — a hunt report
 * (§22), a rule justification, a session resumed tomorrow, the audit trail an
 * analyst is asked for six weeks later — needs it indexed by hypothesis, so that
 * is the primary key here.
 *
 * Both are APPEND-ONLY. There is no update and no delete, because evidence that
 * can be edited after the fact is not evidence; a later query supersedes an
 * earlier one by being added, and the report can show both.
 */

import type {
  EvidenceLedger,
  EvidenceLedgerEntry,
} from "../types/evidence.ts"
import type { QueryLedger, QueryRecord } from "../types/query.ts"

export class InMemoryEvidenceLedger implements EvidenceLedger {
  #entries: EvidenceLedgerEntry[] = []

  append(entry: EvidenceLedgerEntry): void {
    this.#entries.push(entry)
  }

  forHypothesis(hypothesisId: string): readonly EvidenceLedgerEntry[] {
    return this.#entries.filter((entry) => entry.hypothesisId === hypothesisId)
  }

  all(): readonly EvidenceLedgerEntry[] {
    return [...this.#entries]
  }

  /**
   * The supporting and refuting entries, split.
   *
   * Provided because it is the query every consumer actually makes, and doing it
   * at each call site invites the mistake of counting a `neutral` entry as
   * support.
   */
  byStance(
    hypothesisId: string,
  ): { supporting: EvidenceLedgerEntry[]; refuting: EvidenceLedgerEntry[]; neutral: EvidenceLedgerEntry[] } {
    const entries = this.forHypothesis(hypothesisId)
    return {
      supporting: entries.filter((entry) => entry.stance === "supporting"),
      refuting: entries.filter((entry) => entry.stance === "refuting"),
      neutral: entries.filter((entry) => entry.stance === "neutral"),
    }
  }
}

export class InMemoryQueryLedger implements QueryLedger {
  #records: QueryRecord[] = []

  append(record: QueryRecord): void {
    this.#records.push(record)
  }

  forHypothesis(hypothesisId: string): readonly QueryRecord[] {
    return this.#records.filter((record) => record.hypothesisId === hypothesisId)
  }

  all(): readonly QueryRecord[] {
    return [...this.#records]
  }

  /**
   * Every query that was REFUSED or rewritten, across all hypotheses.
   *
   * This is the view an operator wants: the guard's decisions are the system's
   * safety record, and a refused query is not an error to be hidden — it is the
   * evidence that the boundary is working (§16).
   */
  refusals(): readonly QueryRecord[] {
    return this.#records.filter(
      (record) =>
        record.guardDecision.status === "DENY" ||
        record.guardDecision.status === "REWRITE_REQUIRED",
    )
  }

  /** §27: the cost actually incurred, for a budget report. */
  totalScannedBytes(): number {
    return this.#records.reduce(
      (sum, record) => sum + (record.costEstimate?.scannedBytes ?? 0),
      0,
    )
  }

  /**
   * §14: attach the OUTCOME of a live execution to the record that announced it.
   *
   * This is the one update the ledger permits, and the exception is deliberate
   * rather than a hole in the append-only rule. The rule exists so that EVIDENCE
   * cannot be edited after the fact — a finding that can be revised is not a
   * finding. A query record is not evidence; it is a log of an attempt, and the
   * attempt has an outcome that is unknown at the moment the guard decision is
   * appended. Writing a second record for the outcome would split one attempt
   * across two rows and make "how many queries ran" ambiguous.
   *
   * So `append` adds attempts and `complete` finishes one, and there is no way
   * to touch anything else: the patch is restricted to the execution fields, and
   * a record can be completed exactly once. A second call is a no-op rather than
   * an overwrite, so a late-arriving result cannot silently replace an outcome
   * the ledger already recorded.
   */
  complete(
    queryId: string,
    patch: {
      executionStatus: QueryRecord["executionStatus"]
      executedSPL?: string
      costEstimate?: QueryRecord["costEstimate"]
      resultSummary?: QueryRecord["resultSummary"]
      execution?: QueryRecord["execution"]
      failure?: QueryRecord["failure"]
    },
  ): void {
    const index = this.#records.findIndex((record) => record.id === queryId)
    if (index < 0) return
    const record = this.#records[index]
    if (record === undefined) return
    // Only an announced-but-unfinished attempt can be completed. `pending` is
    // the state `#recordQuery` writes; `not-run` is a guard refusal, which has
    // no outcome to attach. Anything already carrying a result or failure is
    // finished, and a second outcome does not overwrite the first.
    if (record.executionStatus !== "pending") return

    this.#records[index] = {
      ...record,
      executionStatus: patch.executionStatus,
      ...(patch.executedSPL !== undefined ? { executedSPL: patch.executedSPL } : {}),
      ...(patch.costEstimate !== undefined ? { costEstimate: patch.costEstimate } : {}),
      ...(patch.resultSummary !== undefined ? { resultSummary: patch.resultSummary } : {}),
      ...(patch.execution !== undefined ? { execution: patch.execution } : {}),
      ...(patch.failure !== undefined ? { failure: patch.failure } : {}),
    }
  }

  /** §17: every attempt that was cancelled, so a hunt can account for them. */
  cancelled(): readonly QueryRecord[] {
    return this.#records.filter((record) => record.executionStatus === "cancelled")
  }

  /** §14: every attempt whose execution failed, with its normalized category. */
  failures(): readonly QueryRecord[] {
    return this.#records.filter((record) => record.executionStatus === "error")
  }
}
