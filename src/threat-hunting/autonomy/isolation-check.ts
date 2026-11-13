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
 * Bounded: one check per rule and source, over the window of the ranking that
 * first met a member, and a hunt makes at most a few. The events must carry
 * both fields, so an event without the second field is not read as "outside
 * the rule". Only address members can be read this way: a member that is a
 * name is never checked.
 *
 * A caller that keeps a record of its searches passes `hooks`: each search is
 * offered before it runs and reported once it has settled.
 */

import { isIP } from "node:net"

import type { WhitelistRule } from "../analysis/whitelist.ts"
import { QueryGuard } from "../planning/query-guard.ts"
import { SplOptimizer } from "../planning/spl-optimizer.ts"
import { accountsForEmptyResult, guardedSearch, type SplunkProvider } from "../splunk/splunk-provider.ts"
import { live } from "../types/provenance.ts"
import type { GuardDecision, QueryBudget, QueryIntent, SearchWindow } from "../types/query.ts"
import type { FieldProfile, SplunkEnvironmentProfile, TelemetryMapping } from "../types/telemetry.ts"

export const ISOLATION_STATES = ["holds", "broken", "unverified"] as const
export type IsolationState = (typeof ISOLATION_STATES)[number]

export interface IsolationResult {
  readonly ruleId: string
  readonly ruleName: string
  /** The source the check read, as `index/sourcetype`, and the period. */
  readonly source: string
  readonly window: { readonly earliest: string; readonly latest: string }
  readonly status: IsolationState
  /** Members seen beside an address outside the rule, with how many events. */
  readonly broken: readonly { readonly value: string; readonly events: number }[]
  /** Set on `broken` when one direction was not read: the members not listed are unverified, not cleared. */
  readonly partial?: true
  /** Why the rule could not be checked here. */
  readonly reason?: string
  readonly searches: readonly { readonly spl: string; readonly status: "ok" | "refused" | "failed"; readonly reason?: string }[]
}

/** One search of a check, as the caller's own record keeps it. */
export interface IsolationSearch {
  readonly intent: QueryIntent
  readonly generatedSpl: string
  readonly executedSpl: string
  readonly window: SearchWindow
  readonly decision: GuardDecision
}

export interface IsolationHooks {
  /** Before a guarded search runs. Returns why it may not, or nothing. */
  before(search: IsolationSearch): Promise<string | undefined>
  /** Once it has settled: `rows` and `events` when it completed, `reason` when it did not. */
  after(search: IsolationSearch, outcome: { readonly ok: boolean; readonly rows?: number; readonly events?: number; readonly reason?: string; readonly elapsedMs: number }): void
}

/** The members of a rule that are addresses or ranges: what an address field can be compared with. */
export function addressMembers(rule: Pick<WhitelistRule, "members">): string[] {
  return rule.members.filter((member) => {
    const slash = member.lastIndexOf("/")
    return isIP(slash > 0 ? member.slice(0, slash) : member) !== 0
  })
}

/**
 * The two address fields of a source: the pair a connection is read from.
 *
 * A field counts when every sample of it is an IP address: a hardware address
 * is not one. Where the mapping names the two ends by role (a `source…` and a
 * `destination…` role), those are the pair: a source may carry a third address
 * (the packet's sender beside the client's) and the roles say which two a
 * connection runs between. Without roles: a source often names one end twice,
 * so when more than two fields qualify, a field whose samples repeat an earlier
 * field's is that same end and is left out. Exactly two ends, or no pair.
 */
export function addressPair(mapping: Pick<TelemetryMapping, "sourcetype" | "fieldMapping">, fields: readonly FieldProfile[]): readonly [string, string] | undefined {
  const samplesOf = (name: string): string[] => {
    const profile = fields.find((field) => field.name === name && (mapping.sourcetype === undefined || field.sourcetype === mapping.sourcetype))
    return (profile?.sampleValues ?? []).map((sample) => sample.trim()).filter((sample) => sample !== "" && sample !== "-")
  }
  const holdsAddresses = (name: string): boolean => {
    const samples = samplesOf(name)
    return samples.length > 0 && samples.every((sample) => isIP(sample) !== 0)
  }
  const end = (role: string): string | undefined => Object.entries(mapping.fieldMapping).find(([name, field]) => name.startsWith(role) && name !== field && holdsAddresses(field))?.[1]
  const source = end("source")
  const destination = end("destination")
  if (source !== undefined && destination !== undefined && source !== destination) return [source, destination]

  const own = [...new Set(Object.values(mapping.fieldMapping))]
  const sampled = own.flatMap((name) => (holdsAddresses(name) ? [{ name, signature: [...samplesOf(name)].sort().join("\u0000") }] : []))
  if (sampled.length === 2) return [sampled[0]!.name, sampled[1]!.name]
  const ends = sampled.filter((field, index) => sampled.findIndex((other) => other.signature === field.signature) === index)
  return ends.length === 2 ? [ends[0]!.name, ends[1]!.name] : undefined
}

export class IsolationChecker {
  readonly #provider: SplunkProvider
  readonly #budget: QueryBudget
  readonly #now: () => Date
  readonly #hooks: IsolationHooks | undefined
  readonly #guard = new QueryGuard()
  readonly #optimizer = new SplOptimizer()

  constructor(options: { readonly provider: SplunkProvider; readonly budget: QueryBudget; readonly now: () => Date; readonly hooks?: IsolationHooks }) {
    this.#provider = options.provider
    this.#budget = options.budget
    this.#now = options.now
    this.#hooks = options.hooks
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
    const base = { ruleId: input.rule.id, ruleName: input.rule.name, source, window: { earliest: input.window.earliest, latest: input.window.latest } }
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
    if (list.length > 0) return { ...base, status: "broken", broken: list, ...(complete ? {} : { partial: true as const }), searches }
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
    let offered: IsolationSearch | undefined
    const started = Date.now()
    try {
      const candidate = this.#optimizer.optimize(intent, mapping, environment)
      spl = candidate.spl
      const decision = this.#guard.evaluate(candidate, intent, this.#budget, environment)
      if (decision.status === "DENY") {
        searches.push({ spl, status: "refused", reason: decision.reasons.map((reason) => reason.message).join("; ") })
        return undefined
      }
      spl = decision.rewrittenSpl ?? candidate.spl
      const search: IsolationSearch = { intent, generatedSpl: candidate.spl, executedSpl: spl, window: candidate.window, decision }
      const refusal = await this.#hooks?.before(search)
      if (refusal !== undefined) {
        searches.push({ spl, status: "refused", reason: refusal })
        return undefined
      }
      offered = search
      const result = await this.#provider.runAggregateSearch(guardedSearch(spl, this.#budget, decision, candidate.window))
      // A result that is clipped, unread, or empty without the server saying the window held nothing is no reading.
      const outcome = result.meta.outcome
      if ((outcome !== "complete" && outcome !== "no-data") || (result.rows.length === 0 && !accountsForEmptyResult(outcome, 0))) {
        const reason = `the search ended ${outcome}${result.rows.length === 0 ? " with no rows" : ""}`
        searches.push({ spl, status: "failed", reason })
        this.#hooks?.after(search, { ok: false, reason, elapsedMs: Date.now() - started })
        return undefined
      }
      searches.push({ spl, status: "ok" })
      this.#hooks?.after(search, { ok: true, rows: result.rows.length, events: result.rows.reduce((sum, row) => sum + (Number(row["count"]) || 0), 0), elapsedMs: Date.now() - started })
      return result.rows
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error)
      searches.push({ spl, status: "failed", reason })
      if (offered !== undefined) this.#hooks?.after(offered, { ok: false, reason, elapsedMs: Date.now() - started })
      return undefined
    }
  }
}
