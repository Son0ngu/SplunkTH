/**
 * `QueryPlanner` — brief §12 and §13.
 *
 * Produces `QueryIntent`s. It does NOT produce SPL, and it has no dependency on
 * the optimizer or the guard: the intent is the planner's entire output, which
 * is what makes "did the planner ask the right question?" testable without
 * reading a query string.
 *
 * THE PROGRESSION IS A POLICY, NOT A SEQUENCE
 *
 * §13 lists five stages and says "not every hunt uses every stage" and "the
 * system should prefer the cheapest sufficient stage". So the planner does not
 * emit a fixed five-stage plan. It emits the FIRST stage the mapping supports,
 * and the analyzer (§21) decides whether to escalate — because escalation is a
 * decision about what the evidence showed, which the planner cannot know yet.
 *
 * A consequence worth stating: the §25 scenario reaches `DetectionCandidate`
 * through AGGREGATION then EVIDENCE, never DISCOVERY. DISCOVERY is for a hunt
 * whose mapping is unverified and needs its field existence confirmed before it
 * can aggregate at all. Emitting it unconditionally would spend a search on a
 * question the mapper already answered.
 */

import type { TelemetryMapping, TelemetryMappingResult, SplunkEnvironmentProfile } from "../types/telemetry.ts"
import { isMappingUsable } from "../types/telemetry.ts"
import type { HuntingHypothesis } from "../types/hypothesis.ts"
import type { QueryIntent, SearchStage } from "../types/query.ts"
import { derived } from "../types/provenance.ts"
import type { ReconciledEnvironment } from "../reconciliation/types.ts"

/** Default bounded window when the hypothesis does not narrow one. */
export const DEFAULT_HUNT_LOOKBACK_SECONDS = 30 * 24 * 60 * 60

export interface QueryPlannerOptions {
  /** Override the default window. Tests pin short windows to assert bounding. */
  defaultLookbackSeconds?: number
}

export class QueryPlanner {
  #defaultLookback: number

  constructor(options: QueryPlannerOptions = {}) {
    this.#defaultLookback = options.defaultLookbackSeconds ?? DEFAULT_HUNT_LOOKBACK_SECONDS
  }

  /**
   * §12: the first question this hunt should ask.
   *
   * `sufficientForQueryPlanning` is checked HERE rather than at the optimizer,
   * because §11 says "do not generate SPL until enough telemetry mapping
   * exists" — a plan built on an insufficient mapping should never reach the
   * stage that could produce SPL.
   */
  plan(
    hypothesis: HuntingHypothesis,
    mapping: TelemetryMappingResult,
    environment: SplunkEnvironmentProfile,
    reconciled?: ReconciledEnvironment,
  ): { intents: readonly QueryIntent[]; rationale: string } {
    if (!mapping.sufficientForQueryPlanning) {
      return {
        intents: [],
        rationale:
          "no sufficient telemetry mapping exists for this hypothesis, so no query can be justified (§11). The hunt can still conclude `inconclusive`.",
      }
    }

    const usable = mapping.mappings.filter(isMappingUsable)

    const intents: QueryIntent[] = []
    const refused: string[] = []
    for (const candidate of usable) {
      const intent = this.#intentFor(hypothesis, candidate, environment, reconciled)
      if (intent !== undefined) {
        intents.push(intent)
      } else if (reconciled !== undefined) {
        refused.push(candidate.concept)
      }
    }

    return {
      intents,
      rationale:
        intents.length === 0
          ? refused.length > 0
            ? `mappings exist but reconciliation marked every one non-executable (${refused.join(", ")}); no query may be planned on a documented-but-unverified subject (§6, §18)`
            : "mappings exist but none can support a query at the cheapest sufficient stage"
          : `planned ${intents.length} intent(s) at ${[...new Set(intents.map((i) => i.stage))].join(", ")} — the cheapest stage each mapping supports${refused.length > 0 ? `; ${refused.length} refused by reconciliation (${refused.join(", ")})` : ""}`,
    }
  }

  /**
   * §12: one intent for one mapping.
   *
   * The stage decision is driven by the mapping's VERIFICATION, which is the
   * point at which "we have not looked yet" changes what we ask:
   *
   *   unverified  -> DISCOVERY. We do not yet know the fields are there.
   *   verified    -> AGGREGATION. We know the shape; ask the question.
   *
   * Both are bounded and both name an index, because the guard would refuse
   * anything else — and a planner that leaned on the guard to fix its output
   * would be relying on a boundary as a design.
   */
  /**
   * The intent for ONE concept's mapping.
   *
   * Public because the orchestrator walks a hypothesis's concepts in order and
   * needs the same intent the plan would have produced for a concept it has
   * moved on to — building a second, subtly different intent there is how a
   * hunt ends up asking a different question than the one it planned.
   */
  intentForConcept(
    hypothesis: HuntingHypothesis,
    mapping: TelemetryMapping,
    environment: SplunkEnvironmentProfile,
    reconciled?: ReconciledEnvironment,
  ): QueryIntent | undefined {
    return this.#intentFor(hypothesis, mapping, environment, reconciled)
  }

  #intentFor(
    hypothesis: HuntingHypothesis,
    mapping: TelemetryMapping,
    environment: SplunkEnvironmentProfile,
    reconciled?: ReconciledEnvironment,
  ): QueryIntent | undefined {
    if (mapping.index.length === 0 || mapping.index === "*") return undefined

    // §18: the execution gate, enforced here as well as in the mapper.
    //
    // Both checks are on the same side of the boundary deliberately. The mapper
    // decides whether a mapping EXISTS; this decides whether it may be ASKED.
    // A mapping that slipped past the mapper's gate — because a future
    // resolution path forgot it — is still refused here, so the two disagreeing
    // fails closed rather than open.
    if (reconciled !== undefined && !this.#executable(mapping, reconciled)) return undefined

    const stage: SearchStage = mapping.verification === "unverified" ? "DISCOVERY" : "AGGREGATION"

    // Group-by fields come from the mapping's own verified field list, so every
    // group-by column is one the mapper resolved — never a name the planner
    // preferred. A field below the coverage floor is not a group-by candidate,
    // which is enforced by the mapper having marked the mapping `mismatch`.
    const groupBy = groupByFields(mapping, hypothesis, environment)

    // §11: the window is the SMALLER of the configured lookback and the bound
    // reconciliation selected. Documented retention of 90d against an index
    // holding 30d previously planned 90 days and silently reported the 30 days
    // that came back as a 90-day finding. The knowledge claim is not rewritten;
    // it is simply not what the plan uses.
    const timeRangeSeconds =
      reconciled?.planningBoundSeconds !== undefined
        ? Math.min(this.#defaultLookback, reconciled.planningBoundSeconds)
        : this.#defaultLookback

    return {
      id: `intent-${hypothesis.id}-${stage.toLowerCase()}-${mapping.concept.replace(/[^a-z0-9]+/gi, "-")}`,
      hypothesisId: hypothesis.id,
      concept: mapping.concept,
      purpose:
        stage === "DISCOVERY"
          ? `confirm that ${mapping.concept} telemetry is present and carries the fields this hypothesis needs on ${mapping.sourcetype ?? mapping.index}`
          : `count occurrences of the behaviour associated with ${mapping.concept} and distribute them across the dimensions the hypothesis named`,
      stage,
      indexes: [mapping.index],
      ...(mapping.sourcetype !== undefined ? { sourcetypes: [mapping.sourcetype] } : {}),
      timeRangeSeconds,
      groupBy,
      requiredFields: [...Object.values(mapping.fieldMapping)],
      provenance: derived(`mapping:${mapping.id}`, mapping.confidence),
    }
  }

  /**
   * §6/§18: every environment subject this mapping names must be executable.
   *
   * The index and every field the query will filter on. Checking the index
   * alone would let a query run against a live index using a field the
   * reconciler refused, which is precisely the §18 hole.
   */
  #executable(mapping: TelemetryMapping, reconciled: ReconciledEnvironment): boolean {
    const index = reconciled.indexes.find((candidate) => candidate.name === mapping.index)
    if (index === undefined || !index.executionAllowed) return false

    for (const name of Object.values(mapping.fieldMapping)) {
      if (name === undefined) continue
      const field = reconciled.fields.find(
        (candidate) => candidate.subject === mapping.sourcetype && candidate.name === name,
      )
      if (field === undefined || !field.executionAllowed) return false
    }

    return true
  }

  /**
   * A narrowed follow-up intent, for §21's `needs-more-evidence`.
   *
   * The escalation is bounded in two ways that matter: it may only move ONE
   * stage forward (so a hunt cannot jump from a count to a full raw dump), and
   * the entities it narrows on come from evidence the analyzer actually saw
   * rather than from the planner's imagination.
   */
  refine(
    hypothesis: HuntingHypothesis,
    previous: QueryIntent,
    entities: readonly { field: string; value: string }[],
    reason: string,
  ): QueryIntent {
    const nextStage = escalate(previous.stage)
    return {
      id: `${previous.id}-refine`,
      hypothesisId: hypothesis.id,
      // A refinement observes the SAME concept as the intent it refines. It asks
      // a sharper question about the same telemetry; it does not change subject.
      concept: previous.concept,
      purpose: `${reason} (escalated from ${previous.stage} to ${nextStage})`,
      stage: nextStage,
      indexes: previous.indexes,
      ...(previous.sourcetypes !== undefined ? { sourcetypes: previous.sourcetypes } : {}),
      // A refinement narrows the window or keeps it — it never widens it. A hunt
      // that responds to a null result by searching a longer period is testing a
      // different hypothesis in the hope the first one passes.
      timeRangeSeconds: previous.timeRangeSeconds,
      groupBy: nextStage === "EVIDENCE" || nextStage === "VALIDATION" ? [] : previous.groupBy,
      requiredFields:
        nextStage === "EVIDENCE" || nextStage === "VALIDATION"
          ? [...new Set([...previous.requiredFields, "host_name", "user_name", "process_command_line"])]
          : previous.requiredFields,
      entities,
      provenance: derived(`intent:${previous.id}`, 0.7),
    }
  }
}

// ── helpers ─────────────────────────────────────────────────────────────────

/** §13's ordering, used to escalate by exactly one step. */
const STAGE_ORDER: readonly SearchStage[] = [
  "DISCOVERY",
  "AGGREGATION",
  "CANDIDATE",
  "EVIDENCE",
  "VALIDATION",
]

export function escalate(stage: SearchStage): SearchStage {
  const at = STAGE_ORDER.indexOf(stage)
  if (at < 0 || at === STAGE_ORDER.length - 1) return stage
  return STAGE_ORDER[at + 1] as SearchStage
}

/**
 * Group-by dimension selection.
 *
 * Prefers the identity dimensions a hunt needs in order to say WHERE something
 * happened — a count with no host or user cannot be acted on. `host` and `user`
 * are requested first, and only fields the mapping actually resolved are
 * eligible, so the group-by cannot name a field the enterprise does not have.
 *
 * Returns an empty list when the mapping resolved no identity field, which
 * correctly produces a bare `stats count` — a global count is a legitimate
 * answer to "does this happen at all?".
 */
function groupByFields(
  mapping: TelemetryMapping,
  hypothesis: HuntingHypothesis,
  environment: SplunkEnvironmentProfile,
): string[] {
  const resolved = new Set(Object.values(mapping.fieldMapping))
  const preferred: string[] = []

  const roleToField = (role: string): string | undefined => {
    const name = mapping.fieldMapping[role]
    return name !== undefined && resolved.has(name) ? name : undefined
  }

  const host = roleToField("host")
  const user = roleToField("user")
  if (host !== undefined) preferred.push(host)
  if (user !== undefined) preferred.push(user)

  if (mapping.concept === "http request") {
    const source = roleToField("source")
    const site = roleToField("site")
    if (source !== undefined && !preferred.includes(source)) preferred.unshift(source)
    if (site !== undefined && !preferred.includes(site)) preferred.push(site)
  }

  // A behaviour with process lineage adds the actor process as a dimension, so
  // the result distinguishes PowerShell from a differently-named binary.
  if (hypothesis.behavior.process.parentChildRelevant) {
    const processName = roleToField("process name")
    if (processName !== undefined && !preferred.includes(processName)) {
      preferred.push(processName)
    }
  }

  // Only fields the environment actually carries at usable coverage — the
  // mapper has already demoted low-coverage fields, and this is the second,
  // independent check on the same property.
  const coverageByField = new Map(
    environment.fields.map((profile) => [profile.name, profile.coverage]),
  )
  return preferred.filter((field) => (coverageByField.get(field) ?? 1) >= 0.5)
}
