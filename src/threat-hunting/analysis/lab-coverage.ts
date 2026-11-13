/**
 * What a hunt's own searches say about each seed it started from.
 *
 * A seed is a literal the hunt was told to look for. "Not observed" is a
 * finding only where a completed search could have seen it: one that followed
 * the seed and was narrowed by nothing else. Any other search that came back
 * empty says nothing about the seed, and the seed stays unknown.
 */

import type { QueryRecord } from "../types/query.ts"

export const SEED_COVERAGE_STATES = ["observed", "searched-not-observed", "unknown"] as const
export type SeedCoverageState = (typeof SEED_COVERAGE_STATES)[number]

export interface SeedCoverage {
  readonly value: string
  readonly state: SeedCoverageState
  /** The short ids of the searches that followed the seed, whatever they returned. */
  readonly searches: readonly string[]
  /** The sources the state was read from: where it was seen, or where it was looked for and not seen. */
  readonly sources: readonly string[]
  /**
   * Each source with the period its searches covered. "Not observed" holds
   * only there and then: a value absent from the last week of a source says
   * nothing about the week before.
   */
  readonly periods: readonly SearchedPeriod[]
}

export interface SearchedPeriod {
  readonly source: string
  readonly earliest: string
  readonly latest: string
}

/** Periods per source, merged where they touch or overlap, so two adjacent weeks read as one fortnight and a gap stays a gap. */
function mergePeriods(periods: readonly SearchedPeriod[]): SearchedPeriod[] {
  const merged: SearchedPeriod[] = []
  for (const period of [...periods].sort((a, b) => (a.source === b.source ? a.earliest.localeCompare(b.earliest) : a.source.localeCompare(b.source)))) {
    const last = merged.at(-1)
    if (last !== undefined && last.source === period.source && period.earliest <= last.latest) {
      merged[merged.length - 1] = { ...last, latest: period.latest > last.latest ? period.latest : last.latest }
    } else merged.push(period)
  }
  return merged
}

const sourceOf = (record: QueryRecord): string => `${record.intent.indexes[0] ?? ""}/${record.intent.sourcetypes?.[0] ?? ""}`

export function seedCoverageOf(input: {
  readonly seeds: readonly string[]
  /** The origin a seed's literal carries in `QueryIntent.terms`. */
  readonly origin: string
  readonly records: readonly QueryRecord[]
  /** The short id of each planned search, by record id. */
  readonly ids: ReadonlyMap<string, string>
}): SeedCoverage[] {
  return input.seeds.map((value) => {
    const searches: string[] = []
    const seen = new Set<string>()
    const empty = new Set<string>()
    const seenIn: SearchedPeriod[] = []
    const emptyIn: SearchedPeriod[] = []
    const periodOf = (record: QueryRecord): SearchedPeriod[] =>
      record.window === undefined ? [] : [{ source: sourceOf(record), earliest: record.window.earliest, latest: record.window.latest }]
    for (const record of input.records) {
      const terms = record.intent.terms ?? []
      const followed = new Set(terms.filter((term) => term.origin === input.origin).map((term) => term.value))
      if (!followed.has(value)) continue
      const id = input.ids.get(record.id)
      if (id !== undefined) searches.push(id)
      const events = record.resultSummary?.totalEvents
      if ((record.executionStatus !== "ok" && record.executionStatus !== "rewritten") || events === undefined) continue
      if (events > 0) {
        // Seeds of one search are alternatives: which of them matched is not known.
        if (followed.size === 1) {
          seen.add(sourceOf(record))
          seenIn.push(...periodOf(record))
        }
        continue
      }
      const narrowed =
        terms.some((term) => term.origin !== input.origin) ||
        (record.intent.entities ?? []).length > 0 ||
        (record.intent.exclude ?? []).length > 0 ||
        (record.intent.present ?? []).length > 0
      if (!narrowed) {
        empty.add(sourceOf(record))
        emptyIn.push(...periodOf(record))
      }
    }
    const state: SeedCoverageState = seen.size > 0 ? "observed" : empty.size > 0 ? "searched-not-observed" : "unknown"
    return { value, state, searches, sources: [...(seen.size > 0 ? seen : empty)].sort(), periods: mergePeriods(seen.size > 0 ? seenIn : emptyIn) }
  })
}

// ── a replay in a lab ───────────────────────────────────────────────────────

export const VALIDATION_STATES = ["not-tested", "attempted", "verified", "failed", "inconclusive"] as const
export type ValidationState = (typeof VALIDATION_STATES)[number]
export const TELEMETRY_STATES = ["not-checked", "observed", "not-observed", "inconclusive"] as const
export type TelemetryState = (typeof TELEMETRY_STATES)[number]
export const DETECTION_STATES = ["not-tested", "matched", "not-matched", "inconclusive"] as const
export type DetectionState = (typeof DETECTION_STATES)[number]

/** The literal a lab run leaves wherever it can: in what it sends, and in what the target shows. */
export function labMarker(correlationId: string): string {
  return `splunkth-lab-${correlationId}`
}

/**
 * What a person's report of a run says about the reproduction. Only the
 * target showing the run's own marker verifies it; having run says nothing
 * about whether the flaw was reached. `undefined`: the report changes nothing.
 */
export function validationOf(report: {
  readonly marker: string
  readonly outcome?: "failed"
  /** What the target returned, wrote or printed, pasted by the person who ran it. */
  readonly proofText?: string
  readonly started: boolean
  readonly current: ValidationState
}): ValidationState | undefined {
  if (report.outcome === "failed") return "failed"
  if (report.proofText !== undefined) return report.proofText.includes(report.marker) ? "verified" : "inconclusive"
  return report.started && report.current === "not-tested" ? "attempted" : undefined
}

/** What a lab check's searches say about one kept observable of the set. */
export const OBSERVABLE_CHECK_RESULTS = ["matched", "seen-uncorrelated", "not-seen", "unknown"] as const
export type ObservableCheckResult = (typeof OBSERVABLE_CHECK_RESULTS)[number]

/**
 * Whether the set's values caught a lab run, from what was searched.
 *
 * `matched` needs an event that carries both a value and the run's marker.
 * `not-matched` is a finding only when the run's telemetry did reach the index
 * and every value was looked for there and not seen: a value seen without the
 * marker may be the run's or anything else's, and that stays open.
 */
export function labDetectionOf(telemetry: TelemetryState, observables: readonly ObservableCheckResult[]): DetectionState {
  if (observables.includes("matched")) return "matched"
  return telemetry === "observed" && observables.length > 0 && observables.every((result) => result === "not-seen") ? "not-matched" : "inconclusive"
}
