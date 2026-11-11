/**
 * `DetectionCompiler` — describing a rule's demands against one estate.
 *
 * DET-01 Phase C. The compiler answers one question and refuses all others:
 *
 *   "given this rule, and this estate as the reconciler found it, what would
 *    have to be true for this query to be asked — and is it?"
 *
 * It produces a `DetectionQueryPlan`, which is inert by construction. See
 * `detection-query-plan.ts` for why the plan has nowhere to put a query.
 *
 * WHAT IT MAY KNOW
 *
 * The IR (the rule as parsed), the `ReconciledEnvironment` (what the estate
 * actually has), and the window it is being asked about. All three are facts.
 *
 * WHAT IT MUST NOT KNOW
 *
 *   **No `QueryBudget`.** The review's Finding 1, and it is not tidiness. Every
 *   field of a budget is a violation threshold `QueryGuard` adjudicates; none is
 *   a value a planner derives a query from. A compiler holding one could
 *   pre-satisfy the guard — plan a bound under `maxLookbackSeconds`, a
 *   projection under `maxResultRows` — and then never see a refusal. The refusal
 *   path would become unreachable from exactly the plans this compiler produces,
 *   which is the opposite of what a compiler is for. `PlanTimeConstraint`
 *   accordingly admits no `budget-ceiling` source: a bound from the budget would
 *   be a plan pre-fitted to the guard.
 *
 *   **No provider, transport, credential or MCP object.** There is no field for
 *   one and no import of one. `compile` is a pure function of its arguments, so
 *   every case below is assertable without Splunk — the same property that makes
 *   `QueryGuard` and `DetectionValidator` testable.
 *
 *   **No SPL.** It does not author a clause, choose a command, pick a stage or
 *   mint a rule. `filters` are field/operator/value triples read off the IR;
 *   `grouping.by` holds the estate's PHYSICAL field names. SPL is born in
 *   `SplOptimizer` (and, for rules, in `DetectionBuilder`) and nowhere else.
 *
 * AVAILABILITY IS NOT A VERDICT
 *
 * When a plane could not be reached, the affected requirement is `unverified`
 * — a fact about the RUN — and never `missing`, which is a fact about the
 * ESTATE. The whole of SAFETY.md §3 rests on that distinction, and a compiler is
 * where it is easiest to lose: both cases arrive here as "the field is not in
 * the list I was handed".
 */

import type { ReconciliationState } from "../reconciliation/types.ts"
import type { ReconciledEnvironment } from "../reconciliation/types.ts"
import type { SplunkEnvironmentProfile } from "../types/telemetry.ts"
import { MIN_GROUPBY_COVERAGE } from "../planning/telemetry-mapper.ts"
import type { DetectionIR } from "./detection-ir.ts"
import type { BacktestWindow } from "./backtest-window.ts"
import type {
  DetectionQueryPlan,
  PlanCoverageReading,
  PlanDatasource,
  PlanEvidenceRequirement,
  PlanFieldRequirement,
  PlanFieldState,
  PlanFilter,
  PlanGrouping,
  PlanSubjectReading,
  PlanTimeConstraint,
} from "./detection-query-plan.ts"

/**
 * What the compiler is given.
 *
 * There is deliberately no `budget` here, and no `guard`. See the module header.
 */
export interface CompileInput {
  ir: DetectionIR
  /**
   * The estate, as the reconciler resolved it.
   *
   * Optional because the reconciler may not have run — a compiler handed no
   * reconciliation does not invent one. It compiles a plan whose every reading
   * is `unverified`, which is exactly the honest answer: nothing was checked.
   */
  reconciled?: ReconciledEnvironment
  /** The window the plan is for, when it is being compiled for a backtest. */
  window?: BacktestWindow
  /**
   * The clock, as data.
   *
   * Injected rather than read, so `compile` is deterministic and a test can
   * assert a plan without standing still in time — the same reason
   * `SplunkEnvironmentProfile` arrives as a value.
   */
  compiledAt: string
}

export class DetectionCompiler {
  /**
   * Compile a plan. Pure: no provider, no execution, no clock, no budget.
   */
  compile(input: CompileInput): DetectionQueryPlan {
    const { ir, reconciled, window } = input

    const datasource = datasourceFor(ir, reconciled)
    const telemetry = telemetryFor(ir, reconciled)
    const coverage = coverageFor(ir, telemetry, reconciled)

    return {
      id: `plan-${ir.candidateId}`,
      candidateId: ir.candidateId,
      irId: ir.id,
      datasource,
      telemetry,
      filters: filtersFor(ir, "condition"),
      exclusions: filtersFor(ir, "exclusion"),
      grouping: groupingFor(ir, telemetry),
      coverage,
      projection: projectionFor(ir, telemetry),
      time: timeFor(ir, reconciled, window),
      evidence: evidenceFor(ir, telemetry, coverage, window),
      openQuestions: openQuestionsFor(ir, telemetry, datasource),
      compiledAt: input.compiledAt,
    }
  }
}

// ── datasource ──────────────────────────────────────────────────────────────

function datasourceFor(ir: DetectionIR, reconciled: ReconciledEnvironment | undefined): PlanDatasource {
  const readings: PlanSubjectReading[] = []

  for (const index of ir.search.indexes) {
    const resolved = reconciled?.indexes.find((candidate) => candidate.name === index)
    readings.push({
      kind: "index",
      subject: index,
      state: resolved?.state ?? "unresolved",
      // An index with no reconciliation is NOT executable. `?? false` rather
      // than `?? true`: "we never checked" must not authorize a query.
      executionAllowed: resolved?.executionAllowed ?? false,
      recordId: resolved?.recordId ?? "",
      resolutionReason:
        resolved === undefined
          ? `no reconciliation covers the index \`${index}\`, so whether the estate has it is unknown`
          : `the reconciler resolved \`${index}\` as ${resolved.state}`,
    })
  }

  for (const sourcetype of ir.search.sourcetypes) {
    const resolved = reconciled?.sourcetypes.find((candidate) => candidate.name === sourcetype)
    readings.push({
      kind: "sourcetype",
      subject: sourcetype,
      state: resolved?.state ?? "unresolved",
      executionAllowed: resolved?.executionAllowed ?? false,
      recordId: resolved?.recordId ?? "",
      resolutionReason:
        resolved === undefined
          ? `no reconciliation covers the sourcetype \`${sourcetype}\`, so whether the estate has it is unknown`
          : `the reconciler resolved \`${sourcetype}\` as ${resolved.state}`,
    })
  }

  const indexReading = readings.find((reading) => reading.kind === "index" && reading.executionAllowed)

  // An unscoped rule is not expressible — the plan says so rather than picking
  // an index. Choosing one would be a decision the compiler has no basis for.
  if (ir.search.unscopedIndex) {
    return {
      ...(indexReading === undefined ? {} : { index: indexReading.subject }),
      readings,
      expressible: false,
      refusalReason:
        "the rule names no index, or names every index, so there is no datasource this plan could scope to",
    }
  }

  if (readings.length === 0) {
    return {
      readings,
      expressible: false,
      refusalReason: "the rule names no datasource at all, so no query can be scoped",
    }
  }

  const refused = readings.filter((reading) => !reading.executionAllowed)
  if (refused.length > 0) {
    return {
      readings,
      expressible: false,
      refusalReason: `the estate does not permit execution against ${refused
        .map((reading) => `${reading.kind} \`${reading.subject}\``)
        .join(", ")}`,
    }
  }

  const sourcetype = readings.find((reading) => reading.kind === "sourcetype")
  return {
    index: indexReading?.subject ?? readings.find((reading) => reading.kind === "index")?.subject,
    ...(sourcetype === undefined ? {} : { sourcetype: sourcetype.subject }),
    readings,
    expressible: true,
  }
}

// ── telemetry ───────────────────────────────────────────────────────────────

/**
 * Every field the rule names, in the state the estate put it in.
 *
 * Usage is not guessed: a field the rule both filters and projects is recorded
 * under the STRICTER of the two, because a field too sparse to group is a
 * problem this plan must not hide behind a filter reading.
 */
function telemetryFor(ir: DetectionIR, reconciled: ReconciledEnvironment | undefined): readonly PlanFieldRequirement[] {
  const requirements: PlanFieldRequirement[] = []
  const grouped = new Set(ir.fieldsProjected)
  const read = new Set(ir.fieldsRead)
  const named = [...new Set([...ir.fieldsRead, ...ir.fieldsProjected])]

  for (const field of named) {
    const usage = grouped.has(field) && aggregating(ir) ? "group" : read.has(field) ? "filter" : "project"
    requirements.push(requirementFor(field, usage, reconciled))
  }

  return requirements
}

function requirementFor(
  field: string,
  usage: PlanFieldRequirement["usage"],
  reconciled: ReconciledEnvironment | undefined,
): PlanFieldRequirement {
  const resolved = reconciled?.fields.find(
    (candidate) => candidate.name === field || candidate.knowledgeName === field,
  )

  if (resolved === undefined) {
    // NO reconciliation at all is an outage. A reconciliation that COVERS the
    // sourcetype but not this field is a finding. Both arrive as "not in the
    // list", and separating them is the point of this branch.
    if (reconciled === undefined) {
      return {
        requested: field,
        state: "unverified",
        usage,
        detail: `no reconciliation was available, so whether this estate has \`${field}\` was never checked`,
      }
    }
    return {
      requested: field,
      state: "missing",
      usage,
      detail: `every plane that answered was searched and none has \`${field}\``,
    }
  }

  const state = fieldState(resolved.state, resolved.executionAllowed, resolved.coverage, usage)
  const renamed = resolved.name !== field
  return {
    requested: field,
    ...(renamed ? { resolvedName: resolved.name } : {}),
    state,
    usage,
    ...(resolved.coverage === undefined ? {} : { coverage: resolved.coverage }),
    recordId: resolved.recordId,
    detail: renamed
      ? `the estate calls \`${field}\` \`${resolved.name}\`; execution must use the estate's name`
      : `the reconciler resolved \`${field}\` as ${resolved.state}`,
  }
}

/**
 * A reconciliation state, read as a plan field state for a particular use.
 *
 * The mapping is not one-to-one on purpose. `coverage-drift` is a finding about
 * the estate, but whether it DISQUALIFIES the field depends on the use: the
 * mapper already gates filtering and grouping at different floors, so a field
 * can clear one and not the other. Collapsing that would either refuse
 * well-formed rules or admit a grouping that describes sparseness.
 */
function fieldState(
  state: ReconciliationState,
  executionAllowed: boolean,
  coverage: number | undefined,
  usage: PlanFieldRequirement["usage"],
): PlanFieldState {
  switch (state) {
    case "unresolved":
      return "unverified"
    case "conflict":
      return "conflicted"
    case "schema-drift":
      // The planes disagree about the NAME. Where the reconciler still selected
      // one, it did so under §8 and execution may use it.
      return executionAllowed ? "renamed" : "conflicted"
    case "knowledge-only":
    case "live-only":
      // One plane has it and the other does not. The reconciler's verdict on
      // whether that is enough is `executionAllowed`, read here rather than
      // re-derived.
      return executionAllowed ? "available" : "unverified"
    case "coverage-drift":
      if (usage === "group" && coverage !== undefined && coverage < MIN_GROUPBY_COVERAGE) {
        return "insufficient-coverage"
      }
      return executionAllowed ? "available" : "unverified"
    case "knowledge-stale":
      return executionAllowed ? "available" : "unverified"
    case "aligned":
      return executionAllowed ? "available" : "unverified"
  }
}

// ── filters and exclusions ──────────────────────────────────────────────────

function filtersFor(ir: DetectionIR, role: PlanFilter["role"]): readonly PlanFilter[] {
  if (role === "exclusion") {
    return ir.exclusions.map((exclusion) => ({
      field: exclusion.field,
      operator: "matches" as const,
      value: exclusion.pattern,
      role,
    }))
  }
  return ir.predicates.map((predicate) => ({
    field: predicate.field,
    operator: predicate.operator,
    value: predicate.value,
    role,
  }))
}

// ── grouping ────────────────────────────────────────────────────────────────

/**
 * §3.2: grouping in the estate's PHYSICAL names, or none.
 *
 * The rule's `fieldsProjected` are the names the rule was WRITTEN with. On an
 * estate that renamed a field, the name to group by is the plan's resolved one —
 * `host_name`, never `host`. The translation is applied here, once, so no
 * downstream consumer has to know the rule's spelling and the estate's differ.
 */
function groupingFor(ir: DetectionIR, telemetry: readonly PlanFieldRequirement[]): PlanGrouping {
  if (!aggregating(ir)) {
    return { mode: "none", by: [], floor: MIN_GROUPBY_COVERAGE, belowGroupingFloor: [] }
  }

  const by: string[] = []
  const belowGroupingFloor: string[] = []
  for (const requirement of telemetry) {
    if (!ir.fieldsProjected.includes(requirement.requested)) continue
    if (requirement.state === "insufficient-coverage") {
      belowGroupingFloor.push(requirement.requested)
      continue
    }
    if (requirement.state === "missing" || requirement.state === "conflicted") {
      belowGroupingFloor.push(requirement.requested)
      continue
    }
    // PHYSICAL name: the estate's when one was resolved, the rule's otherwise.
    by.push(requirement.resolvedName ?? requirement.requested)
  }

  // A grouping with nothing left is `none`, not a `count-by` over nothing —
  // `| stats count by` with an empty list is not the rule's aggregation.
  if (by.length === 0) return { mode: "none", by: [], floor: MIN_GROUPBY_COVERAGE, belowGroupingFloor }
  return { mode: "count-by", by, floor: MIN_GROUPBY_COVERAGE, belowGroupingFloor }
}

function aggregating(ir: DetectionIR): boolean {
  return ir.commands.some((command) => command.classification === "aggregating")
}

// ── coverage ────────────────────────────────────────────────────────────────

/**
 * The three numbers, kept apart.
 *
 * `assumedCoverage` is the LOWER of the two that exist, because a plan must not
 * assume the estate is better than the worst thing said about it. It is absent
 * when neither exists — absent is not zero, and a planner handed `0` would plan
 * nothing and report an empty estate.
 */
function coverageFor(
  ir: DetectionIR,
  telemetry: readonly PlanFieldRequirement[],
  reconciled: ReconciledEnvironment | undefined,
): readonly PlanCoverageReading[] {
  const readings: PlanCoverageReading[] = []

  for (const requirement of telemetry) {
    const resolved = reconciled?.fields.find(
      (candidate) => candidate.name === requirement.requested || candidate.knowledgeName === requirement.requested,
    )
    readings.push({
      subject: requirement.requested,
      state: resolved?.state ?? "unresolved",
      // `coverage` on a `ReconciledField` is the LIVE observation. The
      // documentation's claim lives on the knowledge side, which the plan does
      // not read — so `documentedCoverage` is stated only when the reconciler
      // recorded a knowledge name that differs, which is the case where a claim
      // demonstrably existed.
      ...(resolved?.knowledgeName === undefined ? {} : { documentedCoverage: resolved.coverage }),
      ...(resolved?.coverage === undefined ? {} : { liveCoverage: resolved.coverage }),
      ...(requirement.coverage === undefined ? {} : { assumedCoverage: requirement.coverage }),
      ...(resolved?.recordId === undefined ? {} : { recordId: resolved.recordId }),
    })
  }

  const environment = environmentCoverage(reconciled)
  if (environment !== undefined) readings.push(environment)

  void ir
  return readings
}

/** The estate's own reading, which is what a zero-row result is judged against. */
function environmentCoverage(reconciled: ReconciledEnvironment | undefined): PlanCoverageReading | undefined {
  if (reconciled === undefined) return undefined
  const bound = reconciled.planningBoundSeconds
  return {
    subject: "environment",
    state: reconciled.retention[0]?.state ?? "unresolved",
    ...(bound === undefined ? {} : { assumedCoverage: 1 }),
    ...(reconciled.retention[0]?.recordId === undefined ? {} : { recordId: reconciled.retention[0].recordId }),
  }
}

// ── projection ──────────────────────────────────────────────────────────────

function projectionFor(ir: DetectionIR, telemetry: readonly PlanFieldRequirement[]): readonly string[] {
  const byRequested = new Map(telemetry.map((requirement) => [requirement.requested, requirement]))
  return ir.fieldsProjected.map((field) => {
    const requirement = byRequested.get(field)
    // Physical names in the projection too: this list is what the query is
    // expected to RETURN, and the estate returns `host_name`.
    return requirement?.resolvedName ?? field
  })
}

// ── time ────────────────────────────────────────────────────────────────────

/**
 * The bound, and where it came from.
 *
 * The precedence is a statement about authority, not convenience:
 *
 *   1. the window, when the plan is for a backtest — the proven interval is the
 *      whole point of the run and must not be overridden by anything else
 *   2. the estate's declared retention — the contract the rule lives under
 *   3. the reconciler's planning bound — a fact about how deep the estate can be
 *      read, which is the weakest of the three because it is a derived number
 *
 * NOT the budget. There is no `budget-ceiling` source, and the type does not
 * admit one.
 */
function timeFor(
  ir: DetectionIR,
  reconciled: ReconciledEnvironment | undefined,
  window: BacktestWindow | undefined,
): PlanTimeConstraint {
  if (window !== undefined) {
    const seconds = windowSeconds(window)
    if (seconds === undefined) {
      return {
        refusalReason: `the backtest window ${window.earliest}..${window.latest} is not a usable interval, so no bound can be derived from it`,
      }
    }
    return { lookbackSeconds: seconds, source: "generating-window" }
  }

  const retention = reconciled?.retention.find((decision) => decision.selectedPlanningBoundSeconds !== undefined)
  if (retention?.selectedPlanningBoundSeconds !== undefined) {
    return { lookbackSeconds: retention.selectedPlanningBoundSeconds, source: "retention" }
  }

  if (reconciled?.planningBoundSeconds !== undefined) {
    return { lookbackSeconds: reconciled.planningBoundSeconds, source: "planning-bound" }
  }

  // The rule's own bound is NOT used as a fallback. It is a hunt artifact in the
  // documentation-era namespace — `DetectionValidator` refuses exactly this,
  // because a rule bounded to its generating window silently stops looking past
  // its build date and nobody is told.
  return ir.declaredLookbackSeconds === undefined
    ? {
        refusalReason:
          "no window, no declared retention and no planning bound were available, so no bound could be derived — absence is not zero, and a zero-second bound would search nothing and report an empty estate",
      }
    : {
        refusalReason: `the rule bounds itself to ${ir.declaredLookbackSeconds}s, which is a hunt artifact rather than a fact about this estate; the estate declares no retention to plan against`,
      }
}

function windowSeconds(window: BacktestWindow): number | undefined {
  const earliest = Date.parse(window.earliest)
  const latest = Date.parse(window.latest)
  if (Number.isNaN(earliest) || Number.isNaN(latest)) return undefined
  const seconds = Math.round((latest - earliest) / 1000)
  return seconds > 0 ? seconds : undefined
}

// ── evidence ────────────────────────────────────────────────────────────────

/**
 * What an empty result would mean — decided BEFORE anything runs.
 *
 * SAFETY.md calls the null-result branch the most important in the codebase and
 * records a shipped defect in it: `#coverageInsufficient` returned `""`, `if
 * ("")` is falsy, and every hunt where nothing mapped reported REFUTED instead
 * of INCONCLUSIVE. So the verdict is computed once, here, from coverage — and
 * the reason is a field rather than log output, because a caveat nobody reads is
 * not a caveat.
 */
function evidenceFor(
  ir: DetectionIR,
  telemetry: readonly PlanFieldRequirement[],
  coverage: readonly PlanCoverageReading[],
  window: BacktestWindow | undefined,
): PlanEvidenceRequirement {
  // A field is a poor witness when the estate could not have shown the
  // behaviour. Two ways that happens, and BOTH must block a refutation:
  //
  //   the requirement itself is blocked (missing, conflicted, too sparse to
  //   group, or never checked); OR
  //   the field is USABLE but the estate is sparser than the documentation
  //   claimed, which is `coverage-drift`.
  //
  // The second case is the one that is easy to lose, because the requirement is
  // legitimately `available` — the field exists and a filter on it works. A plan
  // that read only the requirement would report REFUTED for a rule that fires
  // zero times on a field present on 12% of events. That is the `#coverageInsufficient`
  // defect SAFETY.md records, arriving by a different road.
  const drifted = new Set(
    coverage.filter((reading) => reading.state === "coverage-drift").map((reading) => reading.subject),
  )
  const blocked = telemetry.filter(
    (requirement) =>
      requirement.state === "missing" ||
      requirement.state === "conflicted" ||
      requirement.state === "insufficient-coverage" ||
      requirement.state === "unverified" ||
      drifted.has(requirement.requested),
  )

  const insufficient = blocked.map((requirement) =>
    drifted.has(requirement.requested)
      ? `${requirement.requested} (coverage-drift)`
      : `${requirement.requested} (${requirement.state})`,
  )
  const zeroRowsMeans = insufficient.length === 0 ? "refuted" : "inconclusive"
  const stage = aggregating(ir) ? "AGGREGATION" : "EVIDENCE"

  return {
    stage,
    // Only an EVIDENCE stage needs one: an aggregation's rows are a distribution,
    // not a sample of events, and `maxResultRows` governs it through a different
    // guard rule the compiler is not party to.
    ...(stage === "EVIDENCE" && window !== undefined ? { projectionLimit: EVIDENCE_SAMPLE_LIMIT } : {}),
    entityFields: entityFieldsFor(ir, telemetry),
    zeroRowsMeans,
    zeroRowsReason:
      zeroRowsMeans === "refuted"
        ? `every field the rule reads was resolved against the estate (${telemetry.length} checked), so an empty result is a finding about the rule`
        : `an empty result cannot refute this rule: ${insufficient.join(", ")} — the estate could not have shown the behaviour, which is not the same as the behaviour being absent`,
  }
}

/**
 * How many events an EVIDENCE-stage backtest asks for.
 *
 * A fixed sample size, and deliberately NOT a budget: the guard compares this
 * against `maxRawEvents`/`maxEvidenceSamples` and denies it if the estate's
 * policy is tighter. Choosing a number the guard would refuse is the plan being
 * told no — which is the outcome this design wants reachable, not prevented.
 *
 * It is not derived from the window: a wider window does not license pulling
 * more raw events, and a bound that grew with the window would make the longest
 * backtest — the most expensive one — the one with the loosest bound.
 */
const EVIDENCE_SAMPLE_LIMIT = 20

/**
 * The entity fields the plan expects a firing to name.
 *
 * These drive the host floor, so they are the estate's PHYSICAL names. The list
 * is checked against the telemetry rather than assumed: naming an entity field
 * the estate does not have would make the floor unsatisfiable, and a rule that
 * can never clear its own floor is a rule that can never fire.
 */
const ENTITY_FIELDS = ["host_name", "user_name", "src_ip", "dest_ip"] as const

function entityFieldsFor(ir: DetectionIR, telemetry: readonly PlanFieldRequirement[]): readonly string[] {
  const present = new Set(telemetry.flatMap((requirement) => [requirement.requested, requirement.resolvedName ?? ""]))
  return ENTITY_FIELDS.filter((field) => present.has(field) || ir.fieldsProjected.includes(field))
}

// ── open questions ──────────────────────────────────────────────────────────

/**
 * What is unresolved, in the plan's own words.
 *
 * Required and may be empty — matching `DetectionProposal.openQuestions`. A plan
 * that carried its caveats as log output would be a plan whose caveats nobody
 * reads.
 */
function openQuestionsFor(
  ir: DetectionIR,
  telemetry: readonly PlanFieldRequirement[],
  datasource: PlanDatasource,
): readonly string[] {
  const questions: string[] = []
  const unverified = telemetry.filter((requirement) => requirement.state === "unverified")
  if (unverified.length > 0) {
    questions.push(
      `whether this estate has ${unverified.map((requirement) => `\`${requirement.requested}\``).join(", ")} was never checked — a plane that would have answered did not, and an outage is not a finding about the estate`,
    )
  }
  const conflicted = telemetry.filter((requirement) => requirement.state === "conflicted")
  if (conflicted.length > 0) {
    questions.push(
      `the planes contradict on ${conflicted.map((requirement) => `\`${requirement.requested}\``).join(", ")}, so no name may be selected for it`,
    )
  }
  if (ir.unparsed.length > 0) {
    questions.push(
      `${ir.unparsed.length} clause(s) of the rule are not described by the grammar, so this plan does not account for them`,
    )
  }
  if (!datasource.expressible) {
    questions.push(`the plan is not expressible: ${datasource.refusalReason}`)
  }
  return questions
}
