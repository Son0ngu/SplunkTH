/**
 * The routine check an analyst orders for one entity of a finished hunt.
 *
 * A hunt surfaces many entities; checking every one for a month of daily
 * presence would read millions of events. So the hunt does not check by
 * itself: the analyst picks the entity worth checking, and this reads its
 * events per day from narrow to wide (three days, a week, then a month back
 * from the period the hunt looked at), stopping at the first day it was absent.
 *
 * A daily entity is then read once more for what its events carry: an
 * address outside the estate among them is the shape of a beacon, and such an
 * entity is never proposed. Only a clean daily routine is proposed, and an
 * analyst decides on it.
 *
 * Every search is built by the one builder and passes the guard, like any
 * other. A step is at most a week wide, which is the guard's ceiling.
 */

import { addressScope, describedFields } from "../analysis/observations.ts"
import {
  ROUTINE_STEPS_DAYS,
  judgeRoutine,
  judgeable,
  routineReason,
  wholeDays,
  type KnownBenignRegistry,
  type RoutineCheck,
} from "../analysis/recurrence.ts"
import { QueryGuard } from "../planning/query-guard.ts"
import { INDEXED_SOURCETYPE_FIELD, SplOptimizer } from "../planning/spl-optimizer.ts"
import { PLATFORM_FIELDS } from "../planning/telemetry-mapper.ts"
import { guardedSearch, type SplunkProvider } from "../splunk/splunk-provider.ts"
import { live } from "../types/provenance.ts"
import type { QueryBudget, QueryIntent, SearchWindow } from "../types/query.ts"
import type { SplunkEnvironmentProfile, TelemetryMapping } from "../types/telemetry.ts"

const DAY_MS = 86_400_000

export interface RoutineCheckRequest {
  readonly runId: string
  readonly field: string
  readonly value: string
  readonly index: string
  readonly sourcetype?: string
  /** The window the hunt was looking at when the entity stood out. */
  readonly period: { readonly earliest: string; readonly latest: string }
}

/** One search the check ran, for the record. */
export interface RoutineCheckSearch {
  readonly spl: string
  readonly earliest: string
  readonly latest: string
  readonly status: "ok" | "refused" | "failed"
  readonly events?: number
  readonly reason?: string
}

export interface RoutineCheckResult {
  readonly check: RoutineCheck
  readonly searches: readonly RoutineCheckSearch[]
}

export interface RoutineCheckerOptions {
  readonly provider: SplunkProvider
  readonly budget: QueryBudget
  readonly now: () => Date
  /** Where a measured routine is kept between hunts; without one it is reported only. */
  readonly registry?: KnownBenignRegistry
}

export class RoutineChecker {
  readonly #options: RoutineCheckerOptions
  readonly #guard = new QueryGuard()
  readonly #optimizer = new SplOptimizer()

  constructor(options: RoutineCheckerOptions) {
    this.#options = options
  }

  async check(request: RoutineCheckRequest): Promise<RoutineCheckResult> {
    const source = `${request.index}/${request.sourcetype ?? ""}`
    const entityId = `${request.field}:${request.value}`
    const base = { entityId, field: request.field, value: request.value, source }
    const searches: RoutineCheckSearch[] = []
    const finish = (check: Omit<RoutineCheck, "reason">): RoutineCheckResult => ({ check: { ...check, reason: routineReason(check) }, searches })
    if (!judgeable(request.value)) return finish({ ...base, verdict: "external", daysChecked: 0, daysPresent: 0 })

    const estate = this.#options.provider.estateWindow
    const environment: SplunkEnvironmentProfile = {
      indexes: [],
      sourcetypes: [],
      fields: [],
      dataModels: [],
      guidelines: [],
      disagreements: [],
      lastVerifiedAt: this.#options.now().toISOString(),
      ...(estate === undefined ? {} : { estateWindow: estate }),
    }
    const floor = Date.parse(estate?.earliest ?? "") || Number.NEGATIVE_INFINITY
    const anchor = Date.parse(request.period.latest)
    const periodFrom = Date.parse(request.period.earliest)
    if (!Number.isFinite(anchor) || !Number.isFinite(periodFrom)) throw new Error("the period to check from is not a valid window")

    const entityDays = new Map<number, number>()
    // Days the source had data: every day the entity was seen, plus what a source count read where it was not.
    const sourceDays = new Map<number, number>()
    // False once the source's count proved unreadable: then every whole day counts.
    let sourceReadable = true
    // The names the index summaries know the source by, once a sample was read to learn them.
    let indexed: readonly string[] | undefined
    let judged: ReturnType<typeof judgeRoutine> | undefined
    let previous = 0
    let fromMs = anchor
    for (const days of ROUTINE_STEPS_DAYS) {
      const rangeEnd = anchor - previous * DAY_MS
      fromMs = Math.max(anchor - days * DAY_MS, floor)
      if (!(fromMs < rangeEnd)) break
      const window = { earliest: new Date(fromMs).toISOString(), latest: new Date(rangeEnd).toISOString(), widthSeconds: Math.round((rangeEnd - fromMs) / 1000) }
      const entityRows = await this.#days(request, window, true, environment, searches)
      if (entityRows === undefined) return finish({ ...base, verdict: "unknown", daysChecked: 0, daysPresent: 0 })
      // Set, not added: a day is one bucket, whichever step read it.
      for (const [day, count] of entityRows) {
        entityDays.set(day, count)
        sourceDays.set(day, count)
      }
      // A day without the entity counts against it only if the source itself had events that day.
      if (sourceReadable && wholeDays(fromMs, rangeEnd).some((day) => !entityRows.has(day))) {
        let sourceRows = await this.#days(request, window, false, environment, searches, indexed)
        if (sourceRows === undefined) return finish({ ...base, verdict: "unknown", daysChecked: 0, daysPresent: 0 })
        // Nothing for the source while the entity itself had events: the index
        // summaries know this source under another name (a sourcetype renamed
        // at search time). A sample of its events names it; counted again under
        // that name. Still nothing, and its silence says nothing: the absent days
        // then count against the entity, which can only keep it from being proposed.
        if (sourceRows.size === 0 && entityRows.size > 0 && indexed === undefined) {
          const sampled = await this.#aggregate(request, window, "sample", environment, searches)
          if (sampled === undefined) return finish({ ...base, verdict: "unknown", daysChecked: 0, daysPresent: 0 })
          indexed = (describedFields(sampled).find((field) => field.field === INDEXED_SOURCETYPE_FIELD)?.top ?? [])
            .map((value) => value.value)
            .filter((name) => name !== "" && name !== request.sourcetype)
          if (indexed.length > 0) {
            sourceRows = await this.#days(request, window, false, environment, searches, indexed)
            if (sourceRows === undefined) return finish({ ...base, verdict: "unknown", daysChecked: 0, daysPresent: 0 })
          }
        }
        if (sourceRows.size === 0 && entityRows.size > 0) sourceReadable = false
        else for (const [day, count] of sourceRows) if (!entityRows.has(day)) sourceDays.set(day, count)
      }
      judged = judgeRoutine({
        entityDays,
        ...(sourceReadable ? { sourceDays } : {}),
        fromMs,
        toMs: anchor,
        period: { fromMs: periodFrom, toMs: anchor },
        final: days === ROUTINE_STEPS_DAYS.at(-1) || fromMs <= floor,
      })
      if (judged.verdict !== "continue") break
      previous = days
    }
    let verdict: RoutineCheck["verdict"] = judged === undefined || judged.verdict === "continue" ? "too-short" : judged.verdict
    // Daily is not benign by itself: a beacon is daily too. One more search
    // reads what its events carry in the hunted period; an outside address
    // among them means it is never proposed.
    let outside: RoutineCheck["outside"]
    if (verdict === "routine") {
      const from = Math.max(periodFrom, anchor - 7 * DAY_MS)
      const window = { earliest: new Date(from).toISOString(), latest: new Date(anchor).toISOString(), widthSeconds: Math.round((anchor - from) / 1000) }
      const carried = await this.#outsideAddress(request, window, environment, searches)
      if (carried === null) return finish({ ...base, verdict: "unknown", daysChecked: 0, daysPresent: 0 })
      if (carried !== undefined) {
        verdict = "outbound"
        outside = carried
      }
    }
    const result = finish({
      ...base,
      verdict,
      ...(outside === undefined ? {} : { outside }),
      daysChecked: judged?.daysChecked ?? 0,
      daysPresent: judged?.daysPresent ?? 0,
      ...(judged === undefined ? {} : { medianPerDay: judged.medianPerDay, periodPeak: judged.periodPeak }),
      from: new Date(fromMs).toISOString(),
      to: new Date(anchor).toISOString(),
    })
    if (verdict !== "routine" || this.#options.registry === undefined) return result
    const entryId = await this.#options.registry
      .confirm({ source, field: request.field, value: request.value, reason: result.check.reason, medianPerDay: judged?.medianPerDay ?? 0, runId: request.runId })
      .catch(() => undefined)
    return entryId === undefined ? result : { ...result, check: { ...result.check, entryId } }
  }

  /**
   * The first address outside the estate among the leading values of any
   * field of the entity's events; undefined when there is none, null when the
   * search did not complete.
   */
  async #outsideAddress(
    request: RoutineCheckRequest,
    window: SearchWindow,
    environment: SplunkEnvironmentProfile,
    searches: RoutineCheckSearch[],
  ): Promise<RoutineCheck["outside"] | null> {
    const rows = await this.#aggregate(request, window, "describe", environment, searches)
    if (rows === undefined) return null
    for (const field of describedFields(rows)) {
      if (field.field === request.field || PLATFORM_FIELDS.test(field.field)) continue
      const found = field.top.find((value) => addressScope(value.value) === "external")
      if (found !== undefined) return { field: field.field, value: found.value }
    }
    return undefined
  }

  /** Events per day in one window, of the entity or of the whole source; undefined when the search did not complete. */
  async #days(
    request: RoutineCheckRequest,
    window: SearchWindow,
    ofEntity: boolean,
    environment: SplunkEnvironmentProfile,
    searches: RoutineCheckSearch[],
    indexed?: readonly string[],
  ): Promise<Map<number, number> | undefined> {
    const rows = await this.#aggregate(request, window, ofEntity ? "entity" : "source", environment, searches, indexed)
    if (rows === undefined) return undefined
    const days = new Map<number, number>()
    for (const row of rows) {
      const at = row["_time"]
      const startMs = typeof at === "number" ? at * 1000 : Date.parse(String(at))
      const count = Number(row["count"])
      if (Number.isFinite(startMs) && Number.isFinite(count) && count > 0) days.set(Math.floor(startMs / DAY_MS) * DAY_MS, count)
    }
    return days
  }

  /**
   * One guarded aggregate: the entity's days, the source's days (under its
   * indexed names when known), every field of the entity's events, or a
   * sample of the source's latest events.
   */
  async #aggregate(
    request: RoutineCheckRequest,
    window: SearchWindow,
    kind: "entity" | "source" | "describe" | "sample",
    environment: SplunkEnvironmentProfile,
    searches: RoutineCheckSearch[],
    indexed?: readonly string[],
  ): Promise<readonly Readonly<Record<string, string | number>>[] | undefined> {
    const ofEntity = kind === "entity" || kind === "describe"
    const id = `routine:${request.runId}`
    const provenance = live(`${this.#options.provider.sourceId}#routine`, 1, environment.lastVerifiedAt)
    const intent: QueryIntent = {
      id: `${id}:${searches.length + 1}`,
      hypothesisId: id,
      purpose:
        kind === "describe"
          ? `what the events of ${request.field}=${request.value} carry`
          : kind === "sample"
            ? `which name the index summaries know ${request.index}/${request.sourcetype ?? ""} by`
            : ofEntity
            ? `events per day of ${request.field}=${request.value}`
            : `events per day of ${request.index}/${request.sourcetype ?? ""}`,
      concept: "routine check",
      // The source's count reads index summaries only; the entity's reads its events.
      stage: ofEntity ? "AGGREGATION" : "DISCOVERY",
      indexes: [request.index],
      ...(request.sourcetype === undefined ? {} : { sourcetypes: [request.sourcetype] }),
      timeRangeSeconds: window.widthSeconds,
      window,
      groupBy: [],
      aggregate: kind === "describe" ? { kind: "describe" } : kind === "sample" ? { kind: "describe", sample: 100 } : { kind: "timeline", spanSeconds: 86_400 },
      requiredFields: kind === "entity" ? [request.field] : [],
      ...(ofEntity ? { entities: [{ field: request.field, value: request.value }] } : {}),
      ...(kind === "source" && indexed !== undefined && indexed.length > 0 ? { indexedSourcetypes: indexed } : {}),
      provenance,
    }
    const mapping: TelemetryMapping = {
      id: `${id}:mapping`,
      hypothesisId: id,
      observable: `daily presence of ${request.field}=${request.value}`,
      concept: "routine check",
      index: request.index,
      ...(request.sourcetype === undefined ? {} : { sourcetype: request.sourcetype }),
      fieldMapping: { entity: request.field },
      confidence: 1,
      provenance,
      verification: "verified",
      reason: "the source and field the hunt surfaced this entity in",
    }
    const record = { earliest: window.earliest, latest: window.latest }
    let spl = ""
    try {
      const candidate = this.#optimizer.optimize(intent, mapping, environment)
      spl = candidate.spl
      const decision = this.#guard.evaluate(candidate, intent, this.#options.budget, environment)
      if (decision.status === "DENY") {
        searches.push({ spl, ...record, status: "refused", reason: decision.reasons.map((reason) => reason.message).join("; ") })
        return undefined
      }
      spl = decision.rewrittenSpl ?? candidate.spl
      const result = await this.#options.provider.runAggregateSearch(guardedSearch(spl, this.#options.budget, decision, candidate.window))
      searches.push({ spl, ...record, status: "ok", events: result.meta.totalEvents })
      return result.rows
    } catch (error) {
      searches.push({ spl, ...record, status: "failed", reason: error instanceof Error ? error.message : String(error) })
      return undefined
    }
  }
}
