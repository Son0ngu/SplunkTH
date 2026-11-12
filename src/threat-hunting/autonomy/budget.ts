/**
 * TH7 §11/§12: the hunt budget, and why it is not the query budget.
 *
 * TWO BUDGETS, TWO ECONOMIES
 *
 * §12 is explicit that these must not be merged, and the reason is that they
 * measure different scarcities:
 *
 *   HuntBudget   — how much REASONING is allowed. Planner turns, lookups,
 *                  searches, refinements. Cheap to spend, easy to waste, and
 *                  the failure mode is a hunt that circles.
 *   QueryBudget  — how much SPLUNK EXECUTION is allowed. Lookback, rows, raw
 *                  events, scanned bytes (§15, "HARD runtime budget"). Expensive
 *                  to spend, and the failure mode is an incident on the search
 *                  head.
 *
 * §12: "An available planner turn does not imply an expensive query is
 * allowed." Merging them would make one number mean two things, and the
 * permissive reading would win: a hunt with turns left would look like a hunt
 * with cost left, and the guard — which is the only thing actually standing
 * between the model and the search head — would be configured by a counter that
 * was never about cost.
 *
 * THE MODEL CANNOT EXPAND EITHER. `HuntBudget` is passed to the controller at
 * construction and there is no action that modifies it. §11: "The model cannot
 * expand the budget."
 */

/**
 * §11: the counters the controller decrements.
 *
 * Every one is a separate field rather than a single "actions" counter because
 * they fail differently: a hunt that has spent its knowledge lookups should
 * still be able to run an aggregate, and a hunt that has spent its aggregate
 * searches should still be able to conclude. One number would force the
 * controller to choose which capability to starve, which is a policy the
 * controller should not be making on the fly.
 */
export interface HuntBudget {
  /** Total planner turns, across all actions. The outer bound. */
  maxPlannerTurns: number
  /** §11/§20: how many hypotheses may exist. Bounds fan-out. */
  maxHypotheses: number
  maxKnowledgeLookups: number
  maxTelemetryVerifications: number
  maxAggregateSearches: number
  maxEvidenceSearches: number
  /**
   * §11: a second ceiling over the search actions specifically.
   *
   * `maxAggregateSearches + maxEvidenceSearches` bounds those two individually;
   * this bounds them TOGETHER, so a planner cannot spend 6 aggregates and 6
   * evidence searches when the hunt policy meant "six searches, of any kind".
   */
  maxTotalQueries: number
  maxRefinements: number
  /**
   * §14: how many times an identical action may repeat with no material
   * progress before the loop detector intervenes.
   */
  maxRepeatedActions: number
  /**
   * §29: how many invalid actions in a row before the hunt terminates with
   * `repeated-invalid-actions`. The first invalid action gets corrective
   * feedback; the threshold is what stops a planner that never corrects.
   */
  maxInvalidActions: number
  /**
   * How many searches the system itself may spend, per sourcetype, on reading
   * when that sourcetype was active (one per search window of history, newest
   * first). They are index-summary reads, counted apart from the planner's
   * searches. 0: no time profile, and the hunt sees only the windows the
   * planner asks for.
   */
  maxActivityProfileSearches: number
  /**
   * How many planner calls in a row may fail (provider error, timeout) before
   * the hunt ends as `planner-error`. Each failed call still costs a turn.
   */
  maxPlannerFailures: number
}

/**
 * Conservative defaults, sized for TESTS (§11: "Example conservative defaults
 * for tests only").
 *
 * Deliberately small. A test hunt that runs out of budget is testing the
 * termination path, and a default large enough to never trigger would leave that
 * path unexercised — which is how an unbounded loop ships.
 */
export const DEFAULT_HUNT_BUDGET: HuntBudget = {
  maxPlannerTurns: 12,
  maxHypotheses: 3,
  maxKnowledgeLookups: 4,
  maxTelemetryVerifications: 4,
  maxAggregateSearches: 4,
  maxEvidenceSearches: 3,
  maxTotalQueries: 6,
  maxRefinements: 3,
  maxRepeatedActions: 2,
  maxInvalidActions: 2,
  // Off in the test-sized default: a budget states every search a hunt may cost.
  maxActivityProfileSearches: 0,
  // One retry: a transient blip does not end the hunt, a second failure does.
  maxPlannerFailures: 2,
}

/**
 * A mutable view over the budget, owned by the controller.
 *
 * `HuntBudget` itself is readonly-shaped (all required numbers) and is never
 * handed to the planner as a mutable thing. This class is the controller's own
 * accounting, and `remaining()` is what the planner SEES — a summary, not the
 * object it could reach in and edit.
 */
export class BudgetLedger {
  readonly #limit: HuntBudget
  #turns = 0
  #hypotheses = 0
  #knowledgeLookups = 0
  #telemetryVerifications = 0
  #aggregateSearches = 0
  #evidenceSearches = 0
  #refinements = 0

  constructor(limit: HuntBudget) {
    this.#limit = limit
  }

  get limit(): HuntBudget {
    return this.#limit
  }

  get turnsUsed(): number {
    return this.#turns
  }

  /** §13: the controller checks this before every planner call. */
  get turnsExhausted(): boolean {
    return this.#turns >= this.#limit.maxPlannerTurns
  }

  /** §13: `query-budget-exhausted` is about these two together. */
  get queriesExhausted(): boolean {
    const spent = this.#aggregateSearches + this.#evidenceSearches
    return (
      spent >= this.#limit.maxTotalQueries ||
      (this.#aggregateSearches >= this.#limit.maxAggregateSearches &&
        this.#evidenceSearches >= this.#limit.maxEvidenceSearches)
    )
  }

  spendTurn(): void {
    this.#turns += 1
  }

  /**
   * Record a spend, if the corresponding counter has room.
   *
   * Returns false when refused. A refusal is NOT an invalid action — the planner
   * asked for something legitimate it has no budget left for, and §13's
   * `planner-budget-exhausted` is the honest outcome. Conflating the two would
   * report a well-behaved planner as misbehaving.
   */
  spendHypothesis(): boolean {
    if (this.#hypotheses >= this.#limit.maxHypotheses) return false
    this.#hypotheses += 1
    return true
  }

  spendKnowledgeLookup(): boolean {
    if (this.#knowledgeLookups >= this.#limit.maxKnowledgeLookups) return false
    this.#knowledgeLookups += 1
    return true
  }

  spendTelemetryVerification(): boolean {
    if (this.#telemetryVerifications >= this.#limit.maxTelemetryVerifications) {
      return false
    }
    this.#telemetryVerifications += 1
    return true
  }

  spendAggregateSearch(): boolean {
    if (this.#aggregateSearches >= this.#limit.maxAggregateSearches) return false
    if (this.#aggregateSearches + this.#evidenceSearches >= this.#limit.maxTotalQueries) {
      return false
    }
    this.#aggregateSearches += 1
    return true
  }

  /** Returns the unit of a search that was refused before it reached Splunk. */
  refundSearch(kind: "aggregate" | "evidence"): void {
    if (kind === "aggregate") this.#aggregateSearches = Math.max(0, this.#aggregateSearches - 1)
    else this.#evidenceSearches = Math.max(0, this.#evidenceSearches - 1)
  }

  spendEvidenceSearch(): boolean {
    if (this.#evidenceSearches >= this.#limit.maxEvidenceSearches) return false
    if (this.#aggregateSearches + this.#evidenceSearches >= this.#limit.maxTotalQueries) {
      return false
    }
    this.#evidenceSearches += 1
    return true
  }

  spendRefinement(): boolean {
    if (this.#refinements >= this.#limit.maxRefinements) return false
    this.#refinements += 1
    return true
  }

  get hypothesesUsed(): number {
    return this.#hypotheses
  }

  get refinementsUsed(): number {
    return this.#refinements
  }

  /**
   * §8/§32: what the planner is told about the budget.
   *
   * A summary of REMAINING counts, not the limit object. The planner needs to
   * know it is running out of aggregate searches in order to choose a
   * conclusion instead — it does not need to know the ceiling, and giving it the
   * ceiling invites reasoning about how to raise it.
   */
  remaining(): BudgetRemaining {
    return {
      plannerTurnsRemaining: Math.max(0, this.#limit.maxPlannerTurns - this.#turns),
      hypothesesRemaining: Math.max(0, this.#limit.maxHypotheses - this.#hypotheses),
      knowledgeLookupsRemaining: Math.max(
        0,
        this.#limit.maxKnowledgeLookups - this.#knowledgeLookups,
      ),
      telemetryVerificationsRemaining: Math.max(
        0,
        this.#limit.maxTelemetryVerifications - this.#telemetryVerifications,
      ),
      aggregateSearchesRemaining: Math.max(
        0,
        this.#limit.maxAggregateSearches - this.#aggregateSearches,
      ),
      evidenceSearchesRemaining: Math.max(
        0,
        this.#limit.maxEvidenceSearches - this.#evidenceSearches,
      ),
      totalQueriesRemaining: Math.max(
        0,
        this.#limit.maxTotalQueries - (this.#aggregateSearches + this.#evidenceSearches),
      ),
      refinementsRemaining: Math.max(0, this.#limit.maxRefinements - this.#refinements),
    }
  }
}

/** §8: the planner-visible budget summary. Counts, never limits. */
export interface BudgetRemaining {
  plannerTurnsRemaining: number
  hypothesesRemaining: number
  knowledgeLookupsRemaining: number
  telemetryVerificationsRemaining: number
  aggregateSearchesRemaining: number
  evidenceSearchesRemaining: number
  totalQueriesRemaining: number
  refinementsRemaining: number
}
