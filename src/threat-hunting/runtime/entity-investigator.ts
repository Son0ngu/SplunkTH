/**
 * The investigation an analyst orders for one entity of a finished hunt.
 *
 * A hunt ranks many entities and looks closely at a few. For one the analyst
 * picks from the ledger, this asks three things with aggregates only, never a
 * raw read: what its latest events carry (each field, how many values, which
 * lead), when it was active (events per hour over the period the hunt measured
 * it in), and whether its value appears in the other sources the hunt
 * searched. That last count is how one stage of an intrusion is tied to the
 * next: an address seen in web requests and again in process or network logs.
 *
 * Every search is built by the one builder and passes the guard, like any
 * other. A step that is refused or fails is reported as that: it says nothing
 * about the entity.
 */

import { describedFields, type DescribedField } from "../analysis/observations.ts"
import { fieldKind } from "../planning/field-kinds.ts"
import { QueryGuard } from "../planning/query-guard.ts"
import { INDEXED_SOURCETYPE_FIELD, SplOptimizer } from "../planning/spl-optimizer.ts"
import { PLATFORM_FIELDS } from "../planning/telemetry-mapper.ts"
import { accountsForEmptyResult, guardedSearch, type SplunkProvider } from "../splunk/splunk-provider.ts"
import { live } from "../types/provenance.ts"
import type { QueryBudget, QueryIntent, SearchWindow } from "../types/query.ts"
import type { SplunkEnvironmentProfile, TelemetryMapping } from "../types/telemetry.ts"

export const INVESTIGATION_STEPS = ["describe", "activity", "presence"] as const
export type InvestigationStep = (typeof INVESTIGATION_STEPS)[number]

/** How many of the entity's latest events the description reads; bounded by the row cap of one search. */
export const INVESTIGATION_SAMPLE = 250
/** How many fields of the entity's events one investigation reports. */
export const MAX_INVESTIGATION_FIELDS = 40
/** How many other sources the value is looked for in. */
export const MAX_PRESENCE_SOURCES = 3
const HOUR_SECONDS = 3_600

export interface InvestigationSearch {
  readonly step: InvestigationStep
  /** For `presence`: the source that was searched, as `index/sourcetype`. */
  readonly source?: string
  readonly spl: string
  readonly status: "ok" | "refused" | "failed"
  readonly events?: number
  readonly reason?: string
}

export interface EntityInvestigation {
  readonly entityId: string
  readonly field: string
  readonly value: string
  /** Where and when the hunt measured the entity: what the first two steps read. */
  readonly source: string
  readonly window: { readonly earliest: string; readonly latest: string }
  /** What its latest events carry. Absent when that search did not complete. */
  readonly fields?: readonly DescribedField[]
  /** When it was active, by the hour. Absent when that search did not complete. */
  readonly activity?: {
    readonly events: number
    readonly activeHours: number
    readonly firstHour: string
    readonly lastHour: string
    readonly peakHour: string
    readonly peakEvents: number
  }
  /** Its value counted in the other sources the hunt searched; a source whose search did not complete has no count. */
  readonly presence: readonly { readonly source: string; readonly events?: number }[]
  readonly searches: readonly InvestigationSearch[]
}

export interface InvestigationRequest {
  readonly runId: string
  readonly field: string
  readonly value: string
  readonly index: string
  readonly sourcetype?: string
  readonly window: SearchWindow
  /** The other sources the hunt searched, most relevant first. */
  readonly otherSources: readonly { readonly index: string; readonly sourcetype?: string }[]
}

export class EntityInvestigator {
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

  async investigate(request: InvestigationRequest): Promise<EntityInvestigation> {
    const searches: InvestigationSearch[] = []
    const own = { index: request.index, ...(request.sourcetype === undefined ? {} : { sourcetype: request.sourcetype }) }
    const entity = [{ field: request.field, value: request.value }]

    const described = await this.#aggregate(request, own, "describe", searches, {
      purpose: `what the latest events of ${request.field}=${request.value} carry`,
      aggregate: { kind: "describe", sample: Math.min(INVESTIGATION_SAMPLE, this.#budget.maxResultRows) },
      entities: entity,
    })
    // The entity's own field says nothing new about it; the sample's bookkeeping column and the fields the
    // platform adds to every event describe the event's text, not what the entity did.
    // What a person reads first: names, paths and addresses before counters and clocks, and among those the
    // fields that take the fewest values (one target, one method) before the ones that take many.
    const plain = (field: DescribedField): number => {
      const kind = fieldKind(field.top.map((value) => value.value))
      return kind === "number" || kind === "time" ? 1 : 0
    }
    const fields =
      described === undefined
        ? undefined
        : describedFields(described)
            .filter((field) => field.field !== request.field && field.field !== INDEXED_SOURCETYPE_FIELD && !PLATFORM_FIELDS.test(field.field))
            .sort((left, right) => plain(left) - plain(right) || left.distinct - right.distinct || right.events - left.events || left.field.localeCompare(right.field))
            .slice(0, MAX_INVESTIGATION_FIELDS)

    const hourly = await this.#aggregate(request, own, "activity", searches, {
      purpose: `events per hour of ${request.field}=${request.value}`,
      aggregate: { kind: "timeline", spanSeconds: HOUR_SECONDS },
      entities: entity,
      requiredFields: [request.field],
    })

    // The hourly count also asks for the value as text, which lets the index skip most events. A value the
    // events carry only as a search-time field then reads as no activity, while the sample above shows
    // events of it: that is no reading, not an entity without an hour.
    let activity = hourly
    if (hourly !== undefined && hourly.length === 0 && (described?.length ?? 0) > 0) {
      const index = searches.findLastIndex((search) => search.step === "activity")
      const ran = searches[index]
      if (ran !== undefined) {
        searches[index] = { step: ran.step, spl: ran.spl, status: "failed", reason: "no event carries the value as text, though the sample shows events of it: the hourly count could not be read this way" }
      }
      activity = undefined
    }

    const presence: { source: string; events?: number }[] = []
    const key = (source: { index: string; sourcetype?: string }): string => `${source.index}/${source.sourcetype ?? ""}`
    for (const other of request.otherSources.filter((source) => key(source) !== key(own)).slice(0, MAX_PRESENCE_SOURCES)) {
      const rows = await this.#aggregate(request, other, "presence", searches, {
        purpose: `events of ${key(other)} that carry ${request.value}`,
        terms: [{ origin: request.field, value: request.value }],
      })
      // A search the server says matched nothing counted zero, which is an answer. One that did not complete has none.
      const counted = rows === undefined ? undefined : rows.length === 0 ? 0 : Number(rows[0]?.["count"])
      presence.push({ source: key(other), ...(counted === undefined || !Number.isFinite(counted) ? {} : { events: counted }) })
    }

    return {
      entityId: `${request.field}:${request.value}`,
      field: request.field,
      value: request.value,
      source: key(own),
      window: { earliest: request.window.earliest, latest: request.window.latest },
      ...(fields === undefined ? {} : { fields }),
      ...activityOf(activity),
      presence,
      searches,
    }
  }

  /** One guarded aggregate over one source for the period the hunt measured the entity in. */
  async #aggregate(
    request: InvestigationRequest,
    source: { readonly index: string; readonly sourcetype?: string },
    step: InvestigationStep,
    searches: InvestigationSearch[],
    shape: Pick<QueryIntent, "purpose"> & Partial<Pick<QueryIntent, "aggregate" | "entities" | "terms" | "requiredFields">>,
  ): Promise<readonly Readonly<Record<string, string | number>>[] | undefined> {
    const id = `investigate:${request.runId}`
    const estate = this.#provider.estateWindow
    // No estate window narrows these searches: the period is the one the hunt already searched.
    const environment: SplunkEnvironmentProfile = {
      indexes: [],
      sourcetypes: [],
      fields: [],
      dataModels: [],
      guidelines: [],
      disagreements: [],
      lastVerifiedAt: this.#now().toISOString(),
      ...(estate === undefined ? {} : { estateWindow: estate }),
    }
    const provenance = live(`${this.#provider.sourceId}#investigate`, 1, environment.lastVerifiedAt)
    const intent: QueryIntent = {
      id: `${id}:${searches.length + 1}`,
      hypothesisId: id,
      concept: "entity investigation",
      stage: "AGGREGATION",
      indexes: [source.index],
      ...(source.sourcetype === undefined ? {} : { sourcetypes: [source.sourcetype] }),
      timeRangeSeconds: request.window.widthSeconds,
      window: request.window,
      groupBy: [],
      requiredFields: [],
      provenance,
      ...shape,
    }
    const mapping: TelemetryMapping = {
      id: `${id}:mapping`,
      hypothesisId: id,
      observable: shape.purpose,
      concept: "entity investigation",
      index: source.index,
      ...(source.sourcetype === undefined ? {} : { sourcetype: source.sourcetype }),
      fieldMapping: { entity: request.field },
      confidence: 1,
      provenance,
      verification: "verified",
      reason: "a source this hunt already searched",
    }
    const label = step === "presence" ? { source: `${source.index}/${source.sourcetype ?? ""}` } : {}
    let spl = ""
    try {
      const candidate = this.#optimizer.optimize(intent, mapping, environment)
      spl = candidate.spl
      const decision = this.#guard.evaluate(candidate, intent, this.#budget, environment)
      if (decision.status === "DENY") {
        searches.push({ step, ...label, spl, status: "refused", reason: decision.reasons.map((reason) => reason.message).join("; ") })
        return undefined
      }
      spl = decision.rewrittenSpl ?? candidate.spl
      const result = await this.#provider.runAggregateSearch(guardedSearch(spl, this.#budget, decision, candidate.window))
      // A search that did not finish read part of the period: its rows are not an answer. Nor is an
      // empty result the server does not account for: only "this window held nothing" is a zero.
      const outcome = result.meta.outcome
      if ((outcome !== "complete" && outcome !== "no-data") || (result.rows.length === 0 && !accountsForEmptyResult(outcome, 0))) {
        searches.push({ step, ...label, spl, status: "failed", reason: `the search ended ${outcome}${result.rows.length === 0 ? " with no rows" : ""}` })
        return undefined
      }
      searches.push({ step, ...label, spl, status: "ok", events: result.meta.totalEvents })
      return result.rows
    } catch (error) {
      searches.push({ step, ...label, spl, status: "failed", reason: error instanceof Error ? error.message : String(error) })
      return undefined
    }
  }
}

/** The hours an entity was seen in, from a per-hour count. */
function activityOf(rows: readonly Readonly<Record<string, string | number>>[] | undefined): Pick<EntityInvestigation, "activity"> {
  if (rows === undefined) return {}
  const hours: { startMs: number; count: number }[] = []
  for (const row of rows) {
    const at = row["_time"]
    const startMs = typeof at === "number" ? at * 1000 : /^\d+(?:\.\d+)?$/.test(String(at)) ? Number(at) * 1000 : Date.parse(String(at))
    const count = Number(row["count"])
    if (Number.isFinite(startMs) && Number.isFinite(count) && count > 0) hours.push({ startMs, count })
  }
  if (hours.length === 0) return { activity: { events: 0, activeHours: 0, firstHour: "", lastHour: "", peakHour: "", peakEvents: 0 } }
  hours.sort((left, right) => left.startMs - right.startMs)
  const peak = hours.reduce((best, hour) => (hour.count > best.count ? hour : best))
  const iso = (ms: number): string => new Date(ms).toISOString()
  return {
    activity: {
      events: hours.reduce((sum, hour) => sum + hour.count, 0),
      activeHours: hours.length,
      firstHour: iso(hours[0]!.startMs),
      lastHour: iso(hours.at(-1)!.startMs),
      peakHour: iso(peak.startMs),
      peakEvents: peak.count,
    },
  }
}
