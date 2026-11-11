/**
 * A deterministic planner that adapts the canonical sequence to a real estate.
 *
 * The canonical script names `host-014` and `host-022` because those are the
 * synthetic fixture's hosts. On a real estate the aggregate surfaces different
 * entities, and an evidence action naming the fixture's hosts is refused by the
 * validator — correctly, because an entity the aggregate did not surface cannot
 * be cited. This planner keeps the canonical SHAPE and takes the entities from
 * `state.evidence.candidateEntities`, and takes the concepts from the seeded
 * hypothesis instead of hard-coding `process creation`.
 *
 * It is still a script, not a model: it chooses the next legal stage, not a
 * query, and the controller's allow-list, validator, budgets and analyzer are
 * unchanged.
 */

import type { HuntAction, HuntConclusion } from "../../src/threat-hunting/autonomy/actions.ts"
import type { HuntPlanner, PlannerOutcome } from "../../src/threat-hunting/autonomy/planner.ts"
import type { PlannerHuntState } from "../../src/threat-hunting/autonomy/planner-state.ts"

const LOOKBACK_SECONDS = 24 * 60 * 60

export class AdaptiveScriptedPlanner implements HuntPlanner {
  readonly plannerId = "adaptive-script"
  #aggregated = false
  #evidence = false

  async nextAction(
    state: PlannerHuntState,
    signal: AbortSignal,
  ): Promise<PlannerOutcome> {
    if (signal.aborted) return { status: "cancelled", elapsedMs: 0 }
    const hypothesis = state.currentHypotheses[0]
    if (hypothesis === undefined) {
      return { status: "provider-error", detail: "no open hypothesis", elapsedMs: 0 }
    }
    const allowed = new Set(state.allowedNextActions)
    const done = new Set(state.recentActions.map((action) => action.type))
    const concepts =
      hypothesis.requiredTelemetry.length > 0
        ? [...hypothesis.requiredTelemetry]
        : ["process creation"]
    const ok = (action: HuntAction): PlannerOutcome => ({ status: "ok", action, elapsedMs: 0 })

    if (allowed.has("VERIFY_TELEMETRY") && !done.has("VERIFY_TELEMETRY")) {
      return ok({
        type: "VERIFY_TELEMETRY",
        hypothesisId: hypothesis.id,
        concepts,
        reason: "confirm the estate carries the concept before querying it",
        expectedInformationGain: "which index, sourcetype and fields carry the concept",
      })
    }

    if (allowed.has("RUN_AGGREGATE_SEARCH") && !this.#aggregated) {
      this.#aggregated = true
      return ok({
        type: "RUN_AGGREGATE_SEARCH",
        hypothesisId: hypothesis.id,
        objective: "surface the hosts carrying the concept's telemetry",
        concepts,
        desiredTimeRangeSeconds: LOOKBACK_SECONDS,
        groupBy: ["host"],
        reason: "prevalence before raw evidence: which hosts dominate",
        expectedInformationGain: "the hosts worth retrieving raw events for",
      })
    }

    if (allowed.has("RUN_EVIDENCE_SEARCH") && !this.#evidence) {
      const chosen = [...state.evidence.candidateEntities].slice(0, 2)
      if (chosen.length > 0) {
        this.#evidence = true
        return ok({
          type: "RUN_EVIDENCE_SEARCH",
          hypothesisId: hypothesis.id,
          objective: "retrieve the raw events behind the aggregate's candidate entities",
          candidateEntityIds: chosen.map((entity) => entity.id),
          desiredTimeRangeSeconds: LOOKBACK_SECONDS,
          maxSamplesRequested: 4,
          reason: "the aggregate surfaced candidates; retrieve their events",
          expectedInformationGain: "the fields and values behind the aggregate counts",
        })
      }
    }

    if (allowed.has("CONCLUDE_HUNT")) {
      const verdict = state.evidence.lastVerdict
      const conclusion: HuntConclusion =
        verdict === "refuted"
          ? "refuted"
          : verdict === "supported" || state.evidence.supporting > 0
            ? "supported"
            : "inconclusive"
      return ok({
        type: "CONCLUDE_HUNT",
        hypothesisId: hypothesis.id,
        conclusion,
        reason: `evidence verdict: ${verdict ?? "none"}; supporting ${state.evidence.supporting}, refuting ${state.evidence.refuting}`,
      })
    }

    return {
      status: "malformed",
      detail: `no scripted action for the allowed set: ${[...allowed].join(", ")}`,
      elapsedMs: 0,
    }
  }
}
