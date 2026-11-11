/**
 * PEAK-02: `EstateProfiler` — the baseline / EDA engine.
 *
 * PEAK's second hunt type. It starts from NO threat and NO hypothesis: it takes a
 * telemetry concept the estate actually holds, profiles which values each entity
 * carries, and ranks the entities whose repertoire is largely unseen elsewhere.
 * The output is leads, and `outlier-ranker.ts` explains why that is the honest
 * output rather than a shortcoming.
 *
 * WHY THIS IS A NEW ENGINE AND NOT A CALL INTO AN EXISTING ONE
 *
 * `HuntOrchestrator.run()` and `HuntController.run()` both begin with a
 * `ThreatInput` and drive interpreter -> behaviours -> hypotheses -> mapping ->
 * planning. There is no entry point that skips the threat, and there should not
 * be one: the whole point of those runners is that a hunt tests a stated claim.
 * A baseline run has no claim to test, so it needs its own loop — which is what
 * `docs/BACKLOG.md` said when it deferred this out of PEAK-01.
 *
 * WHAT IT REUSES, AND WHAT IT DELIBERATELY DOES NOT
 *
 *   `QueryGuard`     — reused UNCHANGED. This is the safety boundary, and a
 *                      second engine is exactly the kind of thing that would
 *                      otherwise grow a second, weaker one.
 *   `SplOptimizer`   — reused UNCHANGED, through a mapping this engine builds.
 *   `SplunkProvider` — reused UNCHANGED. §8 already forbids a generic `search`,
 *                      so a profile is an ordinary guarded aggregate.
 *   `MIN_GROUPBY_COVERAGE` — reused, and this is the load-bearing one. See below.
 *
 *   `TelemetryMapper` — NOT used. It exists to resolve knowledge against live
 *                      observation, and a baseline run takes no knowledge-plane
 *                      input, so there is no conflict for it to resolve. Calling
 *                      it would mean inventing a hypothesis for it to work on.
 *   `ResultReducer`   — NOT used. It flattens the per-entity cross-tab into
 *                      per-field distributions and lists `process_command_line`
 *                      among its `NOISY_FIELDS`, which is precisely the column a
 *                      baseline profile is usually about. Its `ReductionWarning`
 *                      TYPE is reused; its reduction is not.
 *
 * THE COVERAGE FLOOR, AND WHY SHARING IT MATTERS
 *
 * `MIN_GROUPBY_COVERAGE` is the floor below which a field cannot support a
 * statement about a population. The synthetic estate plants two fields to make
 * the consequence concrete: `parent_process_name` at 12% and `signature_status`
 * at 0%. A profiler that skipped the floor would group by the 12% column and
 * return a confident, complete-looking profile of one eighth of the estate —
 * which is the exact failure the mapper's three-check verification exists to
 * catch, and it would be reintroduced here by a single missing comparison.
 *
 * THE `hypothesisId` WART, NAMED RATHER THAN HIDDEN
 *
 * `QueryIntent.hypothesisId` is required, and a baseline run has no hypothesis.
 * Rather than widen a frozen type, this engine sets the field to the run's own
 * id, prefixed `baseline:`. The guard never reads it (it reads `intent.stage`
 * and nothing else), so nothing downstream is misled — but the field's NAME is
 * wrong for this use, and a reader of the audit trail should learn that from the
 * code rather than infer it. `BaselineRun.intentId` exposes the value so the
 * prefix is visible in the record.
 *
 * NO RECONCILIATION, AND WHY THAT IS NOT A HOLE
 *
 * A baseline run consults no knowledge plane, so there is nothing to reconcile
 * and no `ReconciledEnvironment` to gate on. A profile may therefore name a
 * subject the knowledge plane never documented — which `reconciliation/types.ts`
 * already calls `live-only` and explicitly **not an error**. Same ruling PEAK-01
 * made for the gap register.
 */

import type { QueryBudget, QueryIntent } from "../types/query.ts"
import type { SplunkEnvironmentProfile, TelemetryMapping } from "../types/telemetry.ts"
import type { ReductionWarning } from "../types/evidence.ts"
import { live } from "../types/provenance.ts"
import { QueryGuard } from "../planning/query-guard.ts"
import { SplOptimizer } from "../planning/spl-optimizer.ts"
import { MIN_GROUPBY_COVERAGE } from "../planning/telemetry-mapper.ts"
import type { AggregateSearchResult, SplunkProvider } from "../splunk/splunk-provider.ts"
import { accountsForEmptyResult, guardedSearch } from "../splunk/splunk-provider.ts"
import {
  rankOutliers,
  stampFields,
  type CrossTabPair,
  type RankerOptions,
} from "./outlier-ranker.ts"
import type {
  BaselineFieldCandidate,
  BaselineRequest,
  BaselineRun,
  BaselineStatus,
} from "./types.ts"

export interface EstateProfilerOptions {
  provider: SplunkProvider
  /** Injectable so a test can pin the guard's behaviour. */
  guard?: QueryGuard
  /** Injectable so a test can prove the data-model branch is not taken. */
  optimizer?: SplOptimizer
  /** Override the coverage floor. Defaults to the mapper's, deliberately. */
  minCoverage?: number
  maxOutliers?: number
  maxExclusiveValues?: number
}

export interface ProfileOptions {
  /** Injectable so a run's id is assertable. */
  runId?: string
}

export class EstateProfiler {
  readonly #provider: SplunkProvider
  readonly #guard: QueryGuard
  readonly #optimizer: SplOptimizer
  readonly #minCoverage: number
  readonly #rankerOptions: RankerOptions
  #runCounter = 0

  constructor(options: EstateProfilerOptions) {
    this.#provider = options.provider
    this.#guard = options.guard ?? new QueryGuard()
    this.#optimizer = options.optimizer ?? new SplOptimizer()
    this.#minCoverage = options.minCoverage ?? MIN_GROUPBY_COVERAGE
    this.#rankerOptions = {
      ...(options.maxOutliers !== undefined ? { maxOutliers: options.maxOutliers } : {}),
      ...(options.maxExclusiveValues !== undefined
        ? { maxExclusiveValues: options.maxExclusiveValues }
        : {}),
    }
  }

  /**
   * §19-style field offer: what this estate could be profiled ON, and what was
   * excluded and why.
   *
   * The floor is invisible without this. A caller that picked a value field by
   * reading the environment profile directly would have no way to tell that
   * `parent_process_name` sits at 12% coverage, and the resulting profile would
   * look exactly like a complete one.
   */
  candidates(
    environment: SplunkEnvironmentProfile,
    sourcetype: string,
  ): readonly BaselineFieldCandidate[] {
    return environment.fields
      .filter((field) => field.sourcetype === sourcetype)
      .map((field) => {
        const usable = field.coverage >= this.#minCoverage
        return {
          name: field.name,
          coverage: field.coverage,
          usable,
          reason: usable
            ? `observed at ${percent(field.coverage)} coverage, at or above the ${percent(this.#minCoverage)} floor`
            : `observed at ${percent(field.coverage)} coverage, below the ${percent(this.#minCoverage)} floor: ` +
              "a group-by over it would describe that share of the estate while reading as a statement about all of it",
        }
      })
      .sort((left, right) => compare(left.name, right.name))
  }

  /**
   * Profile the estate, once, through the guard.
   *
   * Never throws for an environment or provider problem: those are RESULTS, and
   * the status vocabulary exists so they can be reported rather than raised. A
   * caller that received an exception could not tell an outage from a quiet
   * estate, which is the distinction §28 asks this whole layer to preserve.
   */
  async profile(
    request: BaselineRequest,
    budget: QueryBudget,
    environment: SplunkEnvironmentProfile,
    options: ProfileOptions = {},
  ): Promise<BaselineRun> {
    const runId = options.runId ?? this.#mintRunId()
    const intentId = `baseline:${runId}`

    // ── the environment check, before any query exists ──────────────────────
    const unusable = this.#environmentProblem(request, environment)
    if (unusable !== undefined) {
      return {
        id: runId,
        request,
        status: "insufficient-environment",
        intentId,
        profiles: [],
        outliers: [],
        ambiguous: [],
        warnings: [],
        reason: unusable,
      }
    }

    // ── intent + a LIVE-ONLY mapping, then the optimizer ────────────────────
    const intent = this.#intent(request, intentId, environment)
    const mapping = this.#mapping(request, intentId, environment)
    const candidate = this.#optimizer.optimize(intent, mapping, environment)

    // ── the boundary ────────────────────────────────────────────────────────
    const decision = this.#guard.evaluate(candidate, intent, budget, environment)
    if (decision.status === "DENY") {
      // Nothing runs. `GuardedSearch.guardStatus` cannot even express DENY, so a
      // denied request is not merely unexecuted — it is unexecutable, which is
      // the structural safety the provider's constructor enforces.
      return {
        id: runId,
        request,
        status: "refused",
        guardDecision: decision,
        spl: candidate.spl,
        intentId,
        profiles: [],
        outliers: [],
        ambiguous: [],
        warnings: [],
        reason:
          `the guard refused this profile and nothing was executed: ` +
          `${decision.reasons.map((reason) => reason.message).join("; ")}`,
      }
    }

    const spl = decision.rewrittenSpl ?? candidate.spl

    // ── execute ─────────────────────────────────────────────────────────────
    let result: AggregateSearchResult
    try {
      result = await this.#provider.runAggregateSearch(guardedSearch(spl, budget, decision, candidate.window))
    } catch (error) {
      // Blindness, NOT emptiness. A provider that cannot be reached is not an
      // estate with nothing in it, and collapsing the two would turn an outage
      // into a reassuringly quiet profile.
      return {
        id: runId,
        request,
        status: "insufficient-environment",
        guardDecision: decision,
        spl,
        intentId,
        profiles: [],
        outliers: [],
        ambiguous: [],
        warnings: [],
        reason:
          `the evidence plane did not answer, so this estate was not profiled: ` +
          `${error instanceof Error ? error.message : String(error)}`,
      }
    }

    return this.#foldIn(runId, intentId, request, decision, spl, result)
  }

  // ── the fold-in ───────────────────────────────────────────────────────────

  #foldIn(
    runId: string,
    intentId: string,
    request: BaselineRequest,
    guardDecision: BaselineRun["guardDecision"],
    spl: string,
    result: AggregateSearchResult,
  ): BaselineRun {
    const warnings: ReductionWarning[] = []
    const pairs: CrossTabPair[] = []
    const totals = new Map<string, number>()

    for (const row of result.rows) {
      const entity = row[request.entityField]
      const value = row[request.valueField]
      // A row missing either grouping column cannot contribute to a cross-tab.
      // It is dropped rather than defaulted: `""` as an entity would invent an
      // entity that no event carried.
      if (entity === undefined || value === undefined) continue
      const entityName = String(entity)
      pairs.push({ entity: entityName, value: String(value) })
      totals.set(entityName, (totals.get(entityName) ?? 0) + Number(row["count"] ?? 0))
    }

    // TW-01/TW-05: what the TRANSPORT says the run did decides what an empty row
    // set means. This profiler used to derive the status from the row count
    // alone, so a run the transport reported as `partial`, or could not account
    // for at all, produced `no-data` — which the doc for that status defines as
    // "the search ran and the estate had nothing to say". An unreadable response
    // is not the estate being quiet.
    //
    // TW-07 §28 tour: the test is `accountsForEmptyResult` from the provider
    // module, not a local list. TW-08 corrected it: `complete` is derived from
    // the transport's `Results: N` line, and `N` counts ROWS, so a completed
    // search whose summary row reports zero events is `complete` and genuinely
    // empty. Being `complete` therefore does not by itself make zero rows a
    // disagreement — a row in hand is what does.
    const outcome = result.meta.outcome
    const accountedFor = accountsForEmptyResult(outcome, result.rows.length)
    if (result.meta.totalEvents === 0 || result.rows.length === 0) {
      warnings.push({
        code: accountedFor ? "no-rows" : "negative-unestablished",
        message: accountedFor
          ? "the profile search matched no events over the searched window and scope. This is a genuine negative, not a reduction artefact."
          : `the profile search matched no events AND reported \`${outcome}\` rather than completing empty, so this is not the estate being quiet — the run could not be accounted for.`,
      })
    }
    // TASK 1.5: same two questions as the reducer — the adapter's own cap is
    // invisible to `returnedRows > rows.length`, because both agree after it.
    const adapterCapped =
      result.meta.preCapRows !== undefined && result.meta.preCapRows > result.meta.returnedRows
    if (adapterCapped || result.meta.returnedRows > result.rows.length) {
      warnings.push({
        code: "rows-truncated",
        message: `${
          adapterCapped
            ? `the backend reported ${result.meta.preCapRows} rows and the adapter returned ${result.meta.returnedRows}`
            : `the provider returned ${result.meta.returnedRows} rows`
        }; ${result.rows.length} reached the profiler`,
      })
    }

    const ranking = rankOutliers(pairs, totals, this.#rankerOptions)
    warnings.push(...ranking.warnings)

    const outliers = stampFields(ranking.outliers, request.entityField, request.valueField)
    const status: BaselineStatus =
      result.rows.length > 0
        ? "profiled"
        : outcome === "insufficient-environment"
          ? "insufficient-environment"
          : accountedFor
            ? "no-data"
            : "unverified"

    return {
      id: runId,
      request,
      status,
      ...(guardDecision !== undefined ? { guardDecision } : {}),
      spl,
      intentId,
      profiles: ranking.profiles,
      outliers,
      ambiguous: ranking.ambiguous,
      warnings,
      reason: reasonFor(status, request, ranking.profiles.length, outliers.length),
    }
  }

  // ── environment validation ────────────────────────────────────────────────

  /**
   * Why this request cannot be profiled, or `undefined` when it can.
   *
   * Every branch names the specific missing fact. "Insufficient environment" as
   * a bare verdict would make a typo'd field name, an index the account cannot
   * read and a genuinely undocumented sourcetype the same answer, and they call
   * for different work.
   */
  #environmentProblem(
    request: BaselineRequest,
    environment: SplunkEnvironmentProfile,
  ): string | undefined {
    if (!environment.indexes.some((index) => index.name === request.index)) {
      return (
        `index \`${request.index}\` is not present in the live environment profile, so this estate ` +
        "cannot be profiled through it. The profiler never invents an index; the request names one, or nothing runs."
      )
    }

    const sourcetype = environment.sourcetypes.find(
      (candidate) => candidate.name === request.sourcetype && candidate.index === request.index,
    )
    if (sourcetype === undefined) {
      return (
        `sourcetype \`${request.sourcetype}\` was not observed live in index \`${request.index}\`, so there is ` +
        "no event stream to profile."
      )
    }

    for (const [role, name] of [
      ["entity", request.entityField],
      ["value", request.valueField],
    ] as const) {
      const profile = environment.fields.find(
        (field) => field.sourcetype === request.sourcetype && field.name === name,
      )
      if (profile === undefined) {
        return (
          `the ${role} field \`${name}\` was not observed live on \`${request.sourcetype}\`, so no ` +
          `${role === "entity" ? "entity" : "value"} dimension exists to profile.`
        )
      }
      if (profile.coverage < this.#minCoverage) {
        return (
          `the ${role} field \`${name}\` was observed at ${percent(profile.coverage)} coverage on ` +
          `\`${request.sourcetype}\`, below the ${percent(this.#minCoverage)} floor needed to group by it: ` +
          "a profile over it would describe that share of the estate while reading as a statement about all of it."
        )
      }
    }

    return undefined
  }

  // ── intent and mapping ────────────────────────────────────────────────────

  #intent(
    request: BaselineRequest,
    intentId: string,
    environment: SplunkEnvironmentProfile,
  ): QueryIntent {
    return {
      id: intentId,
      // The wart. `QueryIntent.hypothesisId` is required and a baseline run has
      // no hypothesis, so it carries the run's own id. The guard reads only
      // `stage`; this is a namespaced value, not a fabricated hypothesis.
      hypothesisId: intentId,
      purpose:
        `profile which ${request.valueField} values each ${request.entityField} in ` +
        `${request.sourcetype} carries, so an entity whose repertoire is unseen elsewhere can be ranked`,
      concept: request.concept,
      stage: "AGGREGATION",
      indexes: [request.index],
      sourcetypes: [request.sourcetype],
      timeRangeSeconds: request.lookbackSeconds,
      groupBy: [request.entityField, request.valueField],
      requiredFields: [request.entityField, request.valueField],
      provenance: live(
        `${this.#provider.sourceId}#baseline.${request.sourcetype}`,
        1,
        environment.lastVerifiedAt,
      ),
    }
  }

  /**
   * A `TelemetryMapping` built from LIVE OBSERVATION ONLY.
   *
   * `SplOptimizer` requires a mapping, and the mapper that normally supplies one
   * is hypothesis-bound, so this engine builds the mapping itself. That is
   * defensible rather than a shortcut: a mapping's job is to resolve a knowledge
   * claim against live observation, and a baseline run makes no knowledge claim,
   * so there is nothing to resolve. `reason` says so on the record.
   *
   * `dataModel` is deliberately absent, which keeps the optimizer on the raw
   * search path. That is the honest path as well as the working one: `tstats`
   * reads only the fields a model exposes, and a profile groups by fields the
   * caller chose, so a model rewrite would silently change the answer.
   */
  #mapping(
    request: BaselineRequest,
    intentId: string,
    environment: SplunkEnvironmentProfile,
  ): TelemetryMapping {
    const coverageOf = (name: string): number =>
      environment.fields.find(
        (field) => field.sourcetype === request.sourcetype && field.name === name,
      )?.coverage ?? 0

    return {
      id: `baseline-mapping-${intentId}`,
      hypothesisId: intentId,
      observable: `${request.valueField} repertoire per ${request.entityField}`,
      concept: request.concept,
      index: request.index,
      sourcetype: request.sourcetype,
      fieldMapping: {
        entity: request.entityField,
        value: request.valueField,
      },
      confidence: round2(Math.min(coverageOf(request.entityField), coverageOf(request.valueField))),
      provenance: live(
        `${this.#provider.sourceId}#baseline.${request.sourcetype}`,
        1,
        environment.lastVerifiedAt,
      ),
      verification: "verified",
      reason:
        `resolved from live observation only: ${request.entityField} and ${request.valueField} were profiled on ` +
        `${request.sourcetype} in ${request.index} at or above the coverage floor. ` +
        "No knowledge plane was consulted, because a baseline run makes no documented claim to check against.",
    }
  }

  #mintRunId(): string {
    this.#runCounter += 1
    return `baseline-run-${this.#runCounter}`
  }
}

// ── helpers ─────────────────────────────────────────────────────────────────

function reasonFor(
  status: BaselineStatus,
  request: BaselineRequest,
  entities: number,
  outliers: number,
): string {
  if (status === "no-data") {
    return (
      `no ${request.sourcetype} events matched the window, so there is no repertoire to compare. ` +
      "This is a result about the window and the scope, not about the estate."
    )
  }
  if (status === "unverified") {
    return (
      `the run returned no rows and did not report completing, so nothing is claimed about ` +
      `\`${request.sourcetype}\` in this window. "The estate is quiet here" and "we could not account ` +
      `for the run" are opposite findings, and only the first one is a baseline.`
    )
  }
  if (entities < 2) {
    return (
      `the profile saw ${entities} ${request.entityField} value${entities === 1 ? "" : "s"}, and a baseline needs ` +
      "at least two to have a distribution an entity could depart from, so nothing was ranked. " +
      "Every value is vacuously exclusive when there is only one entity, and reporting them would be a finding " +
      "manufactured from the absence of a population."
    )
  }
  if (outliers === 0) {
    return (
      `all ${entities} ${request.entityField} values share their ${request.valueField} repertoire with at least one ` +
      "other entity, so nothing departs from the estate's shared behaviour."
    )
  }
  return (
    `${outliers} of ${entities} ${request.entityField} values carry ${request.valueField} values seen on no other ` +
    "entity. Ranked by the share of an entity's repertoire that is exclusive to it — never by volume, because the " +
    "busiest host in an estate is usually a domain controller, a build agent or a backup server."
  )
}

function percent(value: number): string {
  return `${Math.round(value * 100)}%`
}

function round2(value: number): number {
  return Math.round(value * 100) / 100
}

function compare(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0
}
