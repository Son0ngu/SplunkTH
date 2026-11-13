/**
 * The investigation ledger as the console reads it.
 *
 * The ledger file is what the hunt held when it ended. Reading it adds two
 * things that change afterwards: the investigations an analyst ordered since
 * (`entity.investigated` events), and the labels in force now, so an entity
 * whitelisted after the hunt reads as whitelisted and "next" skips it, and one
 * whose rule was revoked since reads as open again. When the labels in force
 * cannot be read, the label the hunt applied stands.
 *
 * Every entity is in exactly one group, the first that applies: investigated,
 * whitelisted, stands out, measured. Investigated means a search answered: one
 * the hunt aimed at it, or an ordered investigation with a search that
 * completed. An attempt that read nothing leaves the entity where it was.
 * Pure: no I/O.
 */

import { MIN_POPULATION, OUTLIER_RATIO } from "../analysis/observations.ts"
import type { HuntLedger, LedgerEntry } from "../autonomy/hunt-ledger.ts"
import type { EntityInvestigation } from "./entity-investigator.ts"
import type { HuntEvent } from "./types.ts"

export const LEDGER_GROUPS = ["investigated", "whitelisted", "outlier", "measured"] as const
export type LedgerGroup = (typeof LEDGER_GROUPS)[number]

export interface LedgerRow extends LedgerEntry {
  readonly group: LedgerGroup
  /** The label in force now: a whitelist rule or known-benign entry, else the one it carried in the hunt. */
  readonly labelNow?: string
  /** Why a whitelist rule that names this value did not label it in this hunt: a search found it outside the rule's condition. */
  readonly labelBroken?: string
  /** Investigations an analyst ordered after the hunt, oldest first. */
  readonly investigations: readonly (EntityInvestigation & { readonly by: string; readonly at: string })[]
}

export interface LedgerPage {
  readonly rows: readonly LedgerRow[]
  readonly total: number
  readonly page: number
  readonly pageSize: number
  readonly counts: Readonly<Record<LedgerGroup, number>>
  /** The entities to investigate next: not investigated, not whitelisted, standing out first, in ledger order. */
  readonly next: readonly string[]
  /** Entities the hunt left out of the ledger past its size cap. */
  readonly omitted: number
}

/** The investigations a run's events hold, by entity. */
export function investigationsOf(events: readonly HuntEvent[]): Map<string, LedgerRow["investigations"][number][]> {
  const byEntity = new Map<string, LedgerRow["investigations"][number][]>()
  for (const event of events) {
    if (event.type !== "entity.investigated") continue
    const data = event.payload as { investigation?: EntityInvestigation; operatorId?: string } | null
    const investigation = data?.investigation
    if (investigation === undefined || typeof investigation.entityId !== "string") continue
    const list = byEntity.get(investigation.entityId) ?? []
    list.push({ ...investigation, by: String(data?.operatorId ?? ""), at: event.at })
    byEntity.set(investigation.entityId, list)
  }
  return byEntity
}

/** Whether an entity's own measurement stands ten times above its peers: read from the row, so no cap applies. */
function standsOut(entry: LedgerEntry): boolean {
  return entry.outlierOn.length > 0 || ((entry.ratioToMedian ?? 0) >= OUTLIER_RATIO && (entry.population ?? 0) >= MIN_POPULATION)
}

export function ledgerView(input: {
  readonly ledger: HuntLedger
  readonly events: readonly HuntEvent[]
  /** The label an entity carries now, from the rules and entries in force; undefined when those could not be read. */
  readonly labelNow: ((entry: LedgerEntry) => string | undefined) | undefined
  readonly group?: LedgerGroup
  readonly page?: number
  readonly pageSize?: number
  readonly nextCount?: number
}): LedgerPage {
  const investigations = investigationsOf(input.events)
  const rows: LedgerRow[] = input.ledger.entries.map((entry) => {
    const ordered = investigations.get(entry.entityId) ?? []
    // A rule this hunt found broken for the value does not label it here, whatever the rules say now.
    const labelBroken = input.ledger.unlabelled?.find((own) => own.value === entry.value)?.reason
    const labelNow = labelBroken !== undefined ? undefined : input.labelNow === undefined ? entry.label : input.labelNow(entry)
    const answered = ordered.some((investigation) => investigation.searches.some((search) => search.status === "ok"))
    const group: LedgerGroup = entry.steps.length > 0 || answered ? "investigated" : labelNow !== undefined ? "whitelisted" : standsOut(entry) ? "outlier" : "measured"
    return { ...entry, group, ...(labelNow === undefined ? {} : { labelNow }), ...(labelBroken === undefined ? {} : { labelBroken }), investigations: ordered }
  })
  const counts: Record<LedgerGroup, number> = { investigated: 0, whitelisted: 0, outlier: 0, measured: 0 }
  for (const row of rows) counts[row.group] += 1
  const open = [...rows.filter((row) => row.group === "outlier"), ...rows.filter((row) => row.group === "measured")]
  // Only an entity a ranking measured in a source can be investigated: the investigation reads that source and period.
  const next = open.filter((row) => row.source !== undefined && row.window !== undefined).slice(0, Math.max(0, input.nextCount ?? 3)).map((row) => row.entityId)
  const shown = input.group === undefined ? rows : rows.filter((row) => row.group === input.group)
  const pageSize = Math.min(200, Math.max(1, Math.floor(input.pageSize ?? 50)))
  const page = Math.max(1, Math.floor(input.page ?? 1))
  return {
    rows: shown.slice((page - 1) * pageSize, page * pageSize),
    total: shown.length,
    page,
    pageSize,
    counts,
    next,
    omitted: input.ledger.omitted,
  }
}
