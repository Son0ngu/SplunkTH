/**
 * The lab check an analyst orders for one lab run.
 *
 * A person replayed a set in a lab and reported when. This reads the lab
 * index over that period: first for the run's marker, which says whether the
 * run's telemetry arrived at all; then, for each value the analyst kept, for
 * an event that carries the value and the marker together. A value seen only
 * without the marker is looked for once more on its own, so that "seen, not
 * tied to this run" is told from "not seen".
 *
 * Every search is built by the one builder from literals and passes the
 * guard, like any other. The hunt itself is never given the marker: it would
 * be told the answer.
 */

import { labDetectionOf, type DetectionState, type ObservableCheckResult, type TelemetryState } from "../analysis/lab-coverage.ts"
import { QueryGuard } from "../planning/query-guard.ts"
import { SplOptimizer } from "../planning/spl-optimizer.ts"
import { guardedSearch, type SplunkProvider } from "../splunk/splunk-provider.ts"
import { live } from "../types/provenance.ts"
import { MAX_SEARCH_WINDOW_SECONDS, type QueryBudget, type QueryIntent, type SearchWindow } from "../types/query.ts"
import type { SplunkEnvironmentProfile, TelemetryMapping } from "../types/telemetry.ts"
import type { LabEvidence } from "./lab-run-store.ts"

/** A clock in the lab may run a little ahead of the console's. */
const LEAD_MS = 5 * 60_000
/** Events reach an index some time after they happen. */
const LAG_MS = 15 * 60_000

/** The period a check reads for a run, or undefined when it is wider than one search may be. */
export function labCheckWindow(startedAt: string, endedAt: string): SearchWindow | undefined {
  const from = Date.parse(startedAt) - LEAD_MS
  const to = Date.parse(endedAt) + LAG_MS
  const widthSeconds = Math.round((to - from) / 1000)
  if (!(widthSeconds > 0) || widthSeconds > MAX_SEARCH_WINDOW_SECONDS) return undefined
  return { earliest: new Date(from).toISOString(), latest: new Date(to).toISOString(), widthSeconds }
}

export interface LabCheckRequest {
  readonly runId: string
  /** The index the lab sends its telemetry to. */
  readonly index: string
  readonly marker: string
  readonly window: SearchWindow
  /** The values the analyst kept, by their position in the set. */
  readonly observables: readonly { readonly position: number; readonly value: string }[]
}

export interface LabCheckResult {
  readonly telemetry: TelemetryState
  readonly detection: DetectionState
  readonly evidence: readonly LabEvidence[]
}

interface Counted {
  readonly status: "ok" | "refused" | "failed"
  readonly events?: number
  readonly detail: Readonly<Record<string, unknown>>
}

export class LabChecker {
  readonly #provider: SplunkProvider
  readonly #budget: QueryBudget
  readonly #now: () => Date
  readonly #guard = new QueryGuard()
  readonly #optimizer = new SplOptimizer()

  constructor(options: { readonly provider: SplunkProvider; readonly budget: QueryBudget; readonly now: () => Date }) {
    this.#provider = options.provider
    this.#budget = options.budget
    this.#now = options.now
  }

  async check(request: LabCheckRequest): Promise<LabCheckResult> {
    const evidence: LabEvidence[] = []
    const marker = { origin: "lab-run", value: request.marker }
    const run = await this.#count(request, [marker], "events that carry the run's marker")
    const telemetry: TelemetryState = run.status !== "ok" ? "inconclusive" : (run.events ?? 0) > 0 ? "observed" : "not-observed"
    evidence.push({ source: "lab-check", result: telemetry, detail: run.detail })

    const results: ObservableCheckResult[] = []
    for (const observable of request.observables) {
      const value = { origin: "observable", value: observable.value }
      const tied = await this.#count(request, [value, marker], "events that carry the value and the run's marker")
      let result: ObservableCheckResult = tied.status !== "ok" ? "unknown" : (tied.events ?? 0) > 0 ? "matched" : "not-seen"
      const searches = [tied.detail]
      if (result === "not-seen") {
        const alone = await this.#count(request, [value], "events that carry the value, whatever sent them")
        result = alone.status !== "ok" ? "unknown" : (alone.events ?? 0) > 0 ? "seen-uncorrelated" : "not-seen"
        searches.push(alone.detail)
      }
      results.push(result)
      evidence.push({ source: "lab-check", position: observable.position, result, detail: { value: observable.value, searches } })
    }
    return { telemetry, detection: labDetectionOf(telemetry, results), evidence }
  }

  /** One guarded count of the lab index's events that carry every given literal. */
  async #count(request: LabCheckRequest, terms: NonNullable<QueryIntent["terms"]>, purpose: string): Promise<Counted> {
    const id = `lab-check:${request.runId}`
    // No estate window: that is the period the hunted estate's data occupies,
    // and a lab's events are at the time the person ran it, wherever that falls.
    const environment: SplunkEnvironmentProfile = {
      indexes: [],
      sourcetypes: [],
      fields: [],
      dataModels: [],
      guidelines: [],
      disagreements: [],
      lastVerifiedAt: this.#now().toISOString(),
    }
    const provenance = live(`${this.#provider.sourceId}#lab-check`, 1, environment.lastVerifiedAt)
    const intent: QueryIntent = {
      id: `${id}:${terms.map((term) => term.origin).join("+")}`,
      hypothesisId: id,
      purpose,
      concept: "lab check",
      stage: "AGGREGATION",
      indexes: [request.index],
      timeRangeSeconds: request.window.widthSeconds,
      window: request.window,
      groupBy: [],
      requiredFields: [],
      terms,
      provenance,
    }
    const mapping: TelemetryMapping = {
      id: `${id}:mapping`,
      hypothesisId: id,
      observable: purpose,
      concept: "lab check",
      index: request.index,
      fieldMapping: {},
      confidence: 1,
      provenance,
      verification: "verified",
      reason: "the index this deployment names as the lab's",
    }
    const window = { earliest: request.window.earliest, latest: request.window.latest }
    let spl = ""
    try {
      const candidate = this.#optimizer.optimize(intent, mapping, environment)
      spl = candidate.spl
      const decision = this.#guard.evaluate(candidate, intent, this.#budget, environment)
      if (decision.status === "DENY") {
        return { status: "refused", detail: { spl, ...window, status: "refused", reason: decision.reasons.map((reason) => reason.message).join("; ") } }
      }
      spl = decision.rewrittenSpl ?? candidate.spl
      const result = await this.#provider.runAggregateSearch(guardedSearch(spl, this.#budget, decision, candidate.window))
      // The count is the row `stats count` returns; a provider's own total may count that row instead.
      const counted = Number(result.rows[0]?.["count"])
      const events = Number.isFinite(counted) ? counted : result.meta.totalEvents
      return { status: "ok", events, detail: { spl, ...window, status: "ok", events } }
    } catch (error) {
      return { status: "failed", detail: { spl, ...window, status: "failed", reason: error instanceof Error ? error.message : String(error) } }
    }
  }
}
