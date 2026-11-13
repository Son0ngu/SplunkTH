/**
 * Checks what an `isolated` whitelist rule claims: that its members talk only
 * to each other.
 *
 * In a source whose events carry two address fields, a member seen in one
 * field beside an address outside the rule in the other has talked outside the
 * set. Two aggregates, one per direction, each built by the one builder and
 * guarded: members in the first field with the second field outside the rule,
 * then the reverse. A member either search returns no longer carries the
 * label; the others keep it. A search that is refused, fails or is partial
 * leaves the rule unverified: its label is applied as written, and said to be
 * unverified.
 *
 * Bounded: one check per rule and source, and a hunt makes at most a few. The
 * events must carry both fields, so an event without the second field is not
 * read as "outside the rule".
 */

import { isIP } from "node:net"

import type { WhitelistRule } from "../analysis/whitelist.ts"
import { fieldKind } from "../planning/field-kinds.ts"
import { QueryGuard } from "../planning/query-guard.ts"
import { SplOptimizer } from "../planning/spl-optimizer.ts"
import { guardedSearch, type SplunkProvider } from "../splunk/splunk-provider.ts"
import { live } from "../types/provenance.ts"
import type { QueryBudget, QueryIntent, SearchWindow } from "../types/query.ts"
import type { FieldProfile, SplunkEnvironmentProfile, TelemetryMapping } from "../types/telemetry.ts"

export const ISOLATION_STATES = ["holds", "broken", "unverified"] as const
export type IsolationState = (typeof ISOLATION_STATES)[number]

export interface IsolationResult {
  readonly ruleId: string
  readonly ruleName: string
  /** The source the check read, as `index/sourcetype`. */
  readonly source: string
  readonly status: IsolationState
  /** Members seen beside an address outside the rule, with how many events. */
  readonly broken: readonly { readonly value: string; readonly events: number }[]
  /** Why the rule could not be checked here. */
  readonly reason?: string
  readonly searches: readonly { readonly spl: string; readonly status: "ok" | "refused" | "failed"; readonly reason?: string }[]
}

/** The members of a rule that are addresses or ranges: what an address field can be compared with. */
export function addressMembers(rule: Pick<WhitelistRule, "members">): string[] {
  return rule.members.filter((member) => {
    const slash = member.lastIndexOf("/")
    return isIP(slash > 0 ? member.slice(0, slash) : member) !== 0
  })
}

/** The two address fields of a source, when it has exactly two: the pair a connection is read from. */
export function addressPair(mapping: Pick<TelemetryMapping, "sourcetype" | "fieldMapping">, fields: readonly FieldProfile[]): readonly [string, string] | undefined {
  const own = [...new Set(Object.values(mapping.fieldMapping))]
  const addresses = own.filter((name) => {
    const profile = fields.find((field) => field.name === name && (mapping.sourcetype === undefined || field.sourcetype === mapping.sourcetype))
    return profile !== undefined && fieldKind(profile.sampleValues) === "address"
  })
  return addresses.length === 2 ? [addresses[0]!, addresses[1]!] : undefined
}

export class IsolationChecker {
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

  async check(input: {
    readonly rule: WhitelistRule
    readonly index: string
    readonly sourcetype?: string
    /** The two address fields of the source. */
    readonly fields: readonly [string, string] | undefined
    readonly window: SearchWindow
  }): Promise<IsolationResult> {
    const source = `${input.index}/${input.sourcetype ?? ""}`
    const base = { ruleId: input.rule.id, ruleName: input.rule.name, source }
    const members = addressMembers(input.rule)
    if (members.length === 0) return { ...base, status: "unverified", broken: [], reason: "the rule has no address or range among its members", searches: [] }
    if (input.fields === undefined) return { ...base, status: "unverified", broken: [], reason: "this source does not carry exactly two address fields", searches: [] }

    const searches: { spl: string; status: "ok" | "refused" | "failed"; reason?: string }[] = []
    const broken = new Map<string, number>()
    let complete = true
    for (const [inside, outside] of [input.fields, [input.fields[1], input.fields[0]] as const]) {
      const rows = await this.#members(input, members, inside, outside, searches)
      if (rows === undefined) {
        complete = false
        continue
      }
      for (const row of rows) {
        const value = String(row[inside] ?? "")
        const events = Number(row["count"])
        if (value !== "" && Number.isFinite(events) && events > 0) broken.set(value, (broken.get(value) ?? 0) + events)
      }
    }
    const list = [...broken].map(([value, events]) => ({ value, events })).sort((left, right) => right.events - left.events)
    // A member found outside the set is a finding whatever the other search did; "holds" needs both to have completed.
    if (list.length > 0) return { ...base, status: "broken", broken: list, searches }
    if (!complete) return { ...base, status: "unverified", broken: [], reason: "a search of the check did not complete", searches }
    return { ...base, status: "holds", broken: [], searches }
  }

  /** Members in `inside` whose events carry, in `outside`, an address that is no member. */
  async #members(
    input: { readonly rule: WhitelistRule; readonly index: string; readonly sourcetype?: string; readonly window: SearchWindow },
    members: readonly string[],
    inside: string,
    outside: string,
    searches: { spl: string; status: "ok" | "refused" | "failed"; reason?: string }[],
  ): Promise<readonly Readonly<Record<string, string | number>>[] | undefined> {
    const id = `isolation:${input.rule.id}`
    const environment: SplunkEnvironmentProfile = {
      indexes: [],
      sourcetypes: [],
      fields: [],
      dataModels: [],
      guidelines: [],
      disagreements: [],
      lastVerifiedAt: this.#now().toISOString(),
    }
    const provenance = live(`${this.#provider.sourceId}#isolation`, 1, environment.lastVerifiedAt)
    const intent: QueryIntent = {
      id: `${id}:${searches.length + 1}`,
      hypothesisId: id,
      purpose: `members of whitelist rule ${input.rule.name} in ${inside} beside an address outside the rule in ${outside}`,
      concept: "whitelist isolation",
      stage: "AGGREGATION",
      indexes: [input.index],
      ...(input.sourcetype === undefined ? {} : { sourcetypes: [input.sourcetype] }),
      timeRangeSeconds: input.window.widthSeconds,
      window: input.window,
      groupBy: [inside],
      requiredFields: [],
      entities: members.map((value) => ({ field: inside, value })),
      exclude: members.map((value) => ({ field: outside, value })),
      // An event without the second address is not a connection to "outside the rule".
      present: [outside],
      provenance,
    }
    const mapping: TelemetryMapping = {
      id: `${id}:mapping`,
      hypothesisId: id,
      observable: intent.purpose,
      concept: "whitelist isolation",
      index: input.index,
      ...(input.sourcetype === undefined ? {} : { sourcetype: input.sourcetype }),
      fieldMapping: { inside, outside },
      confidence: 1,
      provenance,
      verification: "verified",
      reason: "the source the hunt ranked the member in",
    }
    let spl = ""
    try {
      const candidate = this.#optimizer.optimize(intent, mapping, environment)
      spl = candidate.spl
      const decision = this.#guard.evaluate(candidate, intent, this.#budget, environment)
      if (decision.status === "DENY") {
        searches.push({ spl, status: "refused", reason: decision.reasons.map((reason) => reason.message).join("; ") })
        return undefined
      }
      spl = decision.rewrittenSpl ?? candidate.spl
      const result = await this.#provider.runAggregateSearch(guardedSearch(spl, this.#budget, decision, candidate.window))
      if (result.meta.outcome !== "complete" && result.meta.outcome !== "no-data") {
        searches.push({ spl, status: "failed", reason: `the search ended ${result.meta.outcome}` })
        return undefined
      }
      searches.push({ spl, status: "ok" })
      return result.rows
    } catch (error) {
      searches.push({ spl, status: "failed", reason: error instanceof Error ? error.message : String(error) })
      return undefined
    }
  }
}
