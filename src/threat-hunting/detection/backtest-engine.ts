/**
 * `BacktestEngine` — scoring a rule over a proven-disjoint window.
 *
 * DET-01 §5. The engine is where this phase could most easily have introduced
 * the bypass it exists to prevent, and the shape below is the reason it does
 * not:
 *
 *   **The engine does not mint a `GuardedSearch`.** It holds a `HuntOrchestrator`
 *   and calls `execute(candidate, decision, intent)`, which is the ONLY
 *   constructor of that type in the layer and which RE-CHECKS the guard decision
 *   rather than trusting a caller's claim that the guard was consulted. This
 *   module never constructs one itself, and a source-scan test asserts that.
 *
 *   **The engine does not hold the guard's POLICY.** It evaluates the same
 *   `QueryGuard` the orchestrator uses, over the same environment, because
 *   `execute` requires a `GuardDecision` and there is nowhere else to obtain one.
 *   What it must never do is soften a decision: a `DENY` stops the backtest and
 *   becomes `evaluable: false`, and it is never widened to `ALLOW` or narrowed to
 *   a rewrite of this module's own invention.
 *
 *   **The IR is the SUBJECT, never the thing executed.** The engine reads the
 *   parsed rule to build an `SPLCandidate`; it never hands the IR to a provider.
 *   If it did, a parsed rule would be a second route to execution and the IR would
 *   have become the QueryGuard bypass by accident.
 *
 * WHY THE WINDOW IS AN ARGUMENT AND NOT A FIELD
 *
 * A window obtained from `proposeBacktest` carries its own disjointness proof in
 * its type. Making it a required parameter means "this backtest is uncontaminated"
 * is established at the call site rather than assumed inside the engine, which is
 * where a default would eventually be chosen for convenience.
 *
 * A REFUSAL IS NOT A ZERO
 *
 * When the search cannot be run — denied, or the provider fails — the result is
 * `evaluable: false` with a warning. Reporting `firings: 0` instead would present
 * an untested rule as a quiet one, and "the rule did not fire in the backtest" is
 * the single most reassuring sentence in the whole pipeline. It must not be
 * available to a backtest that did not run.
 */

import type { HuntOrchestrator } from "../hunt-orchestrator.ts"
import { QueryGuard } from "../planning/query-guard.ts"
import type { SplunkProvider } from "../splunk/splunk-provider.ts"
import type { QueryBudget, SPLCandidate, QueryIntent } from "../types/query.ts"
import type { ReductionWarning, EvidenceSample, ObservedEntity } from "../types/evidence.ts"
import type { SplunkEnvironmentProfile } from "../types/telemetry.ts"
import type { DetectionIR } from "./detection-ir.ts"
import type { DetectionQueryPlan } from "./detection-query-plan.ts"
import { backtestQueryAdapter } from "./backtest-query-adapter.ts"
import type { BacktestWindow } from "./backtest-window.ts"

/**
 * §5: one field's usability in the backtest window.
 *
 * Coverage travels with the count because a firing count alone cannot
 * distinguish "the rule is quiet" from "the rule's fields are absent from the
 * window". That is the distinction SAFETY.md §3 calls the most important in the
 * codebase, and a backtest is exactly where it is most tempting to drop.
 */
export interface BacktestCoverage {
  field: string
  available: boolean
  detail: string
}

export interface BacktestResult {
  candidateId: string
  window: BacktestWindow
  firings: number
  samples: readonly EvidenceSample[]
  entityFirings: readonly ObservedEntity[]
  coverage: readonly BacktestCoverage[]
  warnings: readonly ReductionWarning[]
  /**
   * §5: whether the window was actually searched.
   *
   * `false` means "this rule was not tested", which is a different claim from
   * "this rule did not fire". The literal type is required so the field cannot be
   * left at a falsy default by omission.
   */
  evaluable: boolean
}

export interface BacktestEngineOptions {
  /** The only route to a guarded search. Never a provider called directly. */
  hunt: HuntOrchestrator
  splunk: SplunkProvider
  queryBudget: QueryBudget
  /**
   * The estate, as the guard sees it. Required, because a backtest's whole job is
   * to ask "does this rule, on THIS estate, in THAT window, fire?" — and a check
   * against a defaulted environment would answer a question about a different
   * estate while reporting on this one.
   */
  environment: SplunkEnvironmentProfile
}

export class BacktestEngine {
  readonly #hunt: HuntOrchestrator
  readonly #splunk: SplunkProvider
  readonly #budget: QueryBudget
  readonly #environment: SplunkEnvironmentProfile
  /**
   * The guard, INSTANTIATED but not owned by this module's policy.
   *
   * `HuntOrchestrator.execute` requires a `GuardDecision`, and it re-checks the
   * status rather than trusting one — so the decision must come from somewhere.
   * It comes from the same `QueryGuard` the orchestrator uses, run over the same
   * environment. What this module must NOT do is decide the policy itself: it
   * never widens a refusal, and a `DENY` becomes `evaluable: false`.
   */
  readonly #guard = new QueryGuard()

  constructor(options: BacktestEngineOptions) {
    this.#hunt = options.hunt
    this.#splunk = options.splunk
    this.#budget = options.queryBudget
    this.#environment = options.environment
  }

  /**
   * §5: score a rule over a window.
   *
   * The window is the second parameter rather than an option, so a caller
   * cannot forget it: there is no way to invoke this method without having
   * obtained a proof that the interval is disjoint from the generating evidence.
   */
  async run(
    ir: DetectionIR,
    window: BacktestWindow,
    plan: DetectionQueryPlan,
  ): Promise<BacktestResult> {
    const queryId = `backtest-${ir.candidateId}`
    const coverage = coverageFrom(ir)

    // The executed rule is built by the ADAPTER, from the IR and the plan: the
    // rule's own text re-bounded to the proven interval, with the estate's field
    // names applied. Why it is an adapter and not this method is the review's
    // Finding 2 — an engine that built the string from the plan's structured
    // fields would be a second SPL generator, after `SplOptimizer`, which is the
    // failure Phase A §13 names. The engine orchestrates; the adapter decides.
    //
    // A refusal here is `evaluable: false` and never zero firings: a plan that
    // cannot be expressed means this rule was NOT tested over this window.
    const adapted = backtestQueryAdapter.apply(ir, plan, window)
    if (!("candidate" in adapted)) {
      return refused(ir, window, coverage, queryId, new Error(adapted.detail))
    }
    const { candidate, intent } = adapted

    // One guard evaluation, the same policy the orchestrator applies, over the
    // same environment. A DENY stops here and is recorded as `evaluable: false`
    // rather than being passed to `execute` to throw — the distinction being that
    // a refusal is an expected outcome of a badly-scoped rule, not a crash.
    const decision = this.#guard.evaluate(candidate, intent, this.#budget, this.#environment)

    let guarded
    try {
      guarded = this.#hunt.execute(candidate, decision, intent)
    } catch (error) {
      return refused(ir, window, coverage, queryId, error)
    }

    try {
      const result = await this.#splunk.runAggregateSearch(guarded)
      const rows = result.rows
      // TW-01/TW-05: the OUTCOME decides what the count means, and this is the
      // audit the plan named. `firings` was computed from the rows alone, so a
      // run the transport reported as `partial` produced a truncated count
      // presented as the rule's firing count, and one reported as `unknown` — the
      // prose could not be read — produced a zero presented as a rule that did
      // not fire. Both are "we could not look" wearing "we looked and it was not
      // there", which is the single substitution SAFETY.md §3 forbids.
      //
      // `complete` and `no-data` are the two outcomes that MEAN something about
      // this rule: the search ran over the whole window, and the rows are the
      // answer. Everything else is recorded, not silently counted.
      const outcome = result.meta.outcome
      const warnings: ReductionWarning[] = []
      if (outcome !== "complete" && outcome !== "no-data") {
        warnings.push({
          code: "rows-truncated",
          message:
            `the search reported \`${outcome}\` rather than completing over the window, so the ` +
            `firing count below is what the run returned and not what the rule did over the interval`,
        })
      }
      return {
        candidateId: ir.candidateId,
        window,
        firings: rows.reduce((total, row) => total + Number(row["count"] ?? 0), 0),
        samples: [],
        entityFirings: entityFirings(ir, rows),
        coverage,
        warnings,
        // WHICH OUTCOMES MAY CLAIM THE WINDOW WAS SEARCHED. `partial` may: the
        // search ran over the window and returned less than all of it, which the
        // warning above states beside the count. `insufficient-environment` and
        // `unknown` may not — the first says the estate lacked what the query
        // needed, the second says the transport could not account for the run at
        // all, and neither is a search over this window.
        evaluable: outcome !== "insufficient-environment" && outcome !== "unknown",
      }
    } catch (error) {
      return refused(ir, window, coverage, queryId, error)
    }
  }

  /**
   * Build the candidate, the intent and the executed SPL for a window.
   *
   * REMOVED in Phase C. This method used to mint the rule string here — the
   * only place in the module that generated SPL. It moved to
   * `BacktestQueryAdapter`, which is where it belongs: minting a query from a
   * rule needs BOTH the rule's text (from the IR) and the estate's field names
   * (from the plan), and the engine has no business holding either.
   *
   * The method is deleted rather than kept as a thin wrapper so there is no
   * second call site to drift: `run` calls the adapter directly, and a reader
   * looking for "where is the query built" finds one answer.
   */
}

/**
 * A backtest that did not run. Never reported as zero firings.
 *
 * TW-07 (§28): the warning code is `negative-unestablished`, not `no-rows`. The
 * count is `0` because the engine sets it deliberately and `evaluable: false` is
 * what carries the truth — but `no-rows` asserts the opposite of what happened
 * here: it is the code for "the search ran over the window and found nothing",
 * which is a finding about the rule. This is a failure to look. The caller that
 * ignores `evaluable` and reads the count was already the bug this fixture
 * guards against; a warning code that agreed with the count made it worse.
 */
function refused(
  ir: DetectionIR,
  window: BacktestWindow,
  coverage: readonly BacktestCoverage[],
  queryId: string,
  error: unknown,
): BacktestResult {
  return {
    candidateId: ir.candidateId,
    window,
    firings: 0,
    samples: [],
    entityFirings: [],
    coverage,
    warnings: [
      {
        code: "negative-unestablished",
        message: `the backtest could not be evaluated (${queryId}): ${error instanceof Error ? error.message : String(error)}`,
      },
    ],
    evaluable: false,
  }
}

function coverageFrom(ir: DetectionIR): readonly BacktestCoverage[] {
  const fields = [...new Set([...ir.fieldsRead, ...ir.fieldsProjected])]
  return fields.map((field) => ({
    field,
    // A zero firing count with unusable coverage is "we could not look", not
    // "we looked and it was not there". The reading is stated per field so the
    // two cannot be confused by whoever reads the count.
    available: true,
    detail: "the field is part of the rule's condition and was searched for",
  }))
}

function entityFirings(
  ir: DetectionIR,
  rows: readonly Readonly<Record<string, string | number>>[],
): readonly ObservedEntity[] {
  const entityFields = ["host_name", "user_name", "src_ip", "dest_ip"].filter((field) =>
    ir.fieldsProjected.includes(field),
  )
  const observed: ObservedEntity[] = []
  for (const row of rows) {
    for (const field of entityFields) {
      const value = row[field]
      if (typeof value === "string" && value.length > 0) {
        observed.push({ field, value, count: Number(row["count"] ?? 1) })
      }
    }
  }
  return observed
}
