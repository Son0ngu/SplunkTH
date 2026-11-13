/**
 * Routine behaviour: an entity that does the same thing every day.
 *
 * Something an entity does on every day of a month, at about the same rate, may
 * be business: a backup job, a privileged-access vault rotating passwords, a
 * monitoring probe. It may also be a persistent implant beaconing out, which
 * is just as regular. So a measured routine is only ever a PROPOSAL: an
 * analyst approves it, and even then it is a label on the entity, never a
 * filter that hides it from a hunt.
 *
 * The check runs on an analyst's order for one entity, from narrow to wide
 * (three days, then a week, then a month), and stops at the first day the
 * entity was absent. Three conditions make a behaviour routine:
 * - present on every day the source had data, over at least a week;
 * - the period the hunt is looking at is not far above the entity's own usual
 *   day. A host that probes daily and floods on one day is routine on the
 *   other days and not on that one; the flood is what the hunt is for;
 * - its events carry no address outside the estate. A daily contact with the
 *   outside is the shape of a beacon, and is never proposed as benign.
 *
 * External addresses are not judged at all: an address outside the estate is
 * not fixed to one party, so it is never proposed, and stays in every hunt.
 */

import { OUTLIER_RATIO, addressScope } from "./observations.ts"

const DAY_MS = 86_400_000
/** Fewer days than this cannot show a routine. */
export const MIN_ROUTINE_DAYS = 7
/** The widest history judged: a month. */
export const ROUTINE_HORIZON_DAYS = 30
/** The steps the check widens through, in days back from the anchor. */
export const ROUTINE_STEPS_DAYS: readonly number[] = [3, 7, 14, 21, 28, 30]

/**
 * `routine`: measured daily, proposed as known benign. `outbound`: daily, but
 * its events carry an outside address. `known-benign`: an entry an analyst
 * approved, applied as a label in a hunt. `overruled`: an analyst revoked it.
 */
export type RoutineVerdict = "routine" | "outbound" | "known-benign" | "not-daily" | "changed" | "too-short" | "external" | "unknown" | "overruled"

export interface RoutineCheck {
  readonly entityId: string
  readonly field: string
  readonly value: string
  /** The telemetry the behaviour was seen in, as `index/sourcetype`. */
  readonly source: string
  readonly verdict: RoutineVerdict
  /** Whole days judged, and on how many the entity was present. */
  readonly daysChecked: number
  readonly daysPresent: number
  /** The entity's usual events per day, and its busiest day in the period the hunt looked at. */
  readonly medianPerDay?: number
  readonly periodPeak?: number
  /** For `outbound`: the outside address its events carry, and the field it was in. */
  readonly outside?: { readonly field: string; readonly value: string }
  /** The first day judged and the day after the last, ISO 8601. */
  readonly from?: string
  readonly to?: string
  /** One sentence a report can carry as it is. */
  readonly reason: string
  /** The known-benign entry this check recorded or confirmed, when a registry keeps them. */
  readonly entryId?: string
  /** Set when the label comes from a whitelist rule an analyst wrote, not from a measured routine. */
  readonly ruleId?: string
}

function median(values: readonly number[]): number {
  if (values.length === 0) return 0
  const sorted = [...values].sort((left, right) => left - right)
  const middle = sorted.length >> 1
  return sorted.length % 2 === 1 ? sorted[middle]! : (sorted[middle - 1]! + sorted[middle]!) / 2
}

/** Whole UTC days that start at or after `fromMs` and end at or before `toMs`. */
export function wholeDays(fromMs: number, toMs: number): number[] {
  const days: number[] = []
  for (let day = Math.ceil(fromMs / DAY_MS) * DAY_MS; day + DAY_MS <= toMs; day += DAY_MS) days.push(day)
  return days
}

/**
 * Judges what has been read so far. `entityDays` maps a day's start to the
 * entity's events that day; `sourceDays`, when known, maps a day's start to
 * the whole source's events, so a day the source itself was silent is not
 * held against the entity. `period` is the window the hunt was looking at.
 * `final` is true once nothing older can be read: the verdict is then given
 * even below the horizon.
 */
export function judgeRoutine(input: {
  readonly entityDays: ReadonlyMap<number, number>
  readonly sourceDays?: ReadonlyMap<number, number>
  readonly fromMs: number
  readonly toMs: number
  readonly period: { readonly fromMs: number; readonly toMs: number }
  readonly final: boolean
}): { verdict: RoutineVerdict | "continue"; daysChecked: number; daysPresent: number; medianPerDay: number; periodPeak: number } {
  const days = wholeDays(input.fromMs, input.toMs).filter((day) => input.sourceDays === undefined || (input.sourceDays.get(day) ?? 0) > 0)
  const counts = days.map((day) => input.entityDays.get(day) ?? 0)
  const daysPresent = counts.filter((count) => count > 0).length
  const medianPerDay = median(counts)
  // The busiest stretch of the hunted period, by day, so a period shorter than a day still counts.
  const inPeriod = [...input.entityDays].filter(([day]) => day + DAY_MS > input.period.fromMs && day < input.period.toMs).map(([, count]) => count)
  const periodPeak = Math.max(0, ...inPeriod)
  const base = { daysChecked: days.length, daysPresent, medianPerDay, periodPeak }
  if (daysPresent < days.length) return { verdict: "not-daily", ...base }
  if (!input.final) return { verdict: "continue", ...base }
  if (days.length < MIN_ROUTINE_DAYS) return { verdict: "too-short", ...base }
  if (medianPerDay > 0 && periodPeak >= medianPerDay * OUTLIER_RATIO) return { verdict: "changed", ...base }
  return { verdict: "routine", ...base }
}

/** Whether a value can be judged at all: anything but an address outside the estate. */
export function judgeable(value: string): boolean {
  return addressScope(value) !== "external"
}

/** The sentence a report carries for a check. */
export function routineReason(check: Omit<RoutineCheck, "reason">): string {
  const span = check.from === undefined || check.to === undefined ? "" : ` (${check.from.slice(0, 10)} to ${check.to.slice(0, 10)})`
  switch (check.verdict) {
    case "routine":
      return `${check.value} was present on all ${check.daysChecked} days checked${span}, about ${check.medianPerDay} event(s) a day, the hunted period (${check.periodPeak} on its busiest day) is within its usual range, and its events carry no outside address: routine, proposed as known benign for an analyst to approve`
    case "outbound":
      return `${check.value} was present on all ${check.daysChecked} days checked${span}, but its events carry an outside address (${check.outside?.value ?? "?"} in ${check.outside?.field ?? "?"}): a daily contact with the outside is how a persistent implant beacons, so it was not proposed as known benign`
    case "known-benign":
      return `${check.value} is known benign in ${check.source}: an analyst approved it. It stays listed and ranked, and the hunt does not investigate it further by itself`
    case "changed":
      return `${check.value} is present every day${span}, but the hunted period reached ${check.periodPeak} event(s) on one day against its usual ${check.medianPerDay}: the routine is there and this period is not part of it, so it was not proposed as known benign`
    case "not-daily":
      return `${check.value} was absent on ${check.daysChecked - check.daysPresent} of ${check.daysChecked} days checked${span}: not a daily routine`
    case "too-short":
      return `${check.value} was present on every day there is to check, but that is only ${check.daysChecked} day(s), fewer than ${MIN_ROUTINE_DAYS}: no routine can be shown`
    case "external":
      return `${check.value} is an address outside the estate, which is not fixed to one party: never proposed as known benign, and still hunted`
    case "unknown":
      return `${check.value} could not be checked for routine: a search did not complete`
    case "overruled":
      return `${check.value} was proposed as known benign, and an analyst revoked it`
  }
}

/** Known benign: one routine behaviour of one entity in one source, as a registry stores it. */
export interface KnownBenignEntry {
  readonly id: string
  readonly source: string
  readonly field: string
  readonly value: string
  readonly reason: string
  readonly origin: "agent" | "analyst"
  /** `proposed`: measured, waiting for an analyst. Only `approved` is applied, and only as a label. */
  readonly state: "proposed" | "approved" | "revoked"
  readonly medianPerDay?: number
  readonly expiresAt: string
}

/** Where routine behaviour is kept between hunts. Optional: without one, a check is reported only. */
export interface KnownBenignRegistry {
  /** Entries not yet expired, whatever their state. */
  entries(): Promise<readonly KnownBenignEntry[]>
  /** Proposes a routine a check measured, or refreshes the existing entry; returns its id. */
  confirm(input: {
    readonly source: string
    readonly field: string
    readonly value: string
    readonly reason: string
    readonly medianPerDay: number
    readonly runId: string
  }): Promise<string>
  /** Counts a match of entries a hunt met. */
  touch(ids: readonly string[]): Promise<void>
}
