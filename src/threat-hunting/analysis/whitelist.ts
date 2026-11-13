/**
 * Whitelist rules: what an analyst says about their own network.
 *
 * A rule is a named set of values (addresses, ranges, accounts, hosts) with
 * the reason they are trusted. A value of a hunt that belongs to an approved
 * rule is labelled: it stays in every ranking and list with its measurements,
 * and the hunt does not investigate it further by itself; an analyst may still
 * order that. A label never hides anything.
 *
 * `condition` is what would make the reason stop holding. `isolated`: the
 * members talk only to each other; a member seen talking outside the set no
 * longer carries the label. `none`: the rule states nothing a search can check.
 *
 * Pure: parsing and matching only.
 */

import { BlockList, isIP } from "node:net"

export const WHITELIST_CONDITIONS = ["none", "isolated"] as const
export type WhitelistCondition = (typeof WHITELIST_CONDITIONS)[number]
export const WHITELIST_STATES = ["proposed", "approved", "revoked"] as const
export type WhitelistState = (typeof WHITELIST_STATES)[number]

/** A rule is reviewed again after this many days: past it, the rule no longer applies. */
export const WHITELIST_DAYS = 90
export const MAX_WHITELIST_MEMBERS = 50
const MAX_MEMBER_CHARS = 200
/** The widest range one member may name: a wider one would label most of an estate. */
const MIN_PREFIX = { ipv4: 8, ipv6: 32 } as const
/** Where IPv6 writes the IPv4 addresses. A member that reaches into it would cover IPv4 addresses under an IPv6 name. */
const MAPPED_IPV4 = new BlockList()
MAPPED_IPV4.addSubnet("::ffff:0:0", 96, "ipv6")

export interface WhitelistRule {
  readonly id: string
  readonly name: string
  readonly reason: string
  readonly condition: WhitelistCondition
  /** Addresses, CIDR ranges and exact values, as `parseMember` normalised them. */
  readonly members: readonly string[]
  readonly state: WhitelistState
  readonly createdBy: string
  readonly createdAt: string
  readonly decidedBy?: string
  readonly decidedAt?: string
  /** Set on approval. Past it the rule is listed and not applied. */
  readonly expiresAt?: string
  readonly note?: string
}

/** Where a hunt reads the rules that apply: approved and not expired. */
export interface WhitelistRegistry {
  rules(): Promise<readonly WhitelistRule[]>
}

type Parsed = { readonly ok: true; readonly member: string } | { readonly ok: false; readonly reason: string }

/** One member as a request gives it: an address, a range in CIDR form, or an exact value. */
export function parseMember(raw: unknown): Parsed {
  if (typeof raw !== "string") return { ok: false, reason: "a member is text" }
  const member = raw.trim()
  if (member === "" || member.length > MAX_MEMBER_CHARS) return { ok: false, reason: `a member is 1 to ${MAX_MEMBER_CHARS} characters` }
  if (/[\u0000-\u001f\u007f]/.test(member)) return { ok: false, reason: "a member holds no control character" }
  const slash = member.lastIndexOf("/")
  if (slash > 0 && isIP(member.slice(0, slash)) !== 0) {
    const family = isIP(member.slice(0, slash)) === 4 ? "ipv4" : "ipv6"
    const prefix = member.slice(slash + 1)
    const bits = family === "ipv4" ? 32 : 128
    if (!/^\d{1,3}$/.test(prefix) || Number(prefix) > bits) return { ok: false, reason: `${member} is not a range: the prefix is 0 to ${bits}` }
    if (Number(prefix) < MIN_PREFIX[family]) return { ok: false, reason: `${member} is too wide: a range is at least /${MIN_PREFIX[family]}` }
  }
  const address = slash > 0 && isIP(member.slice(0, slash)) !== 0 ? member.slice(0, slash) : member
  if (isIP(address) === 6) {
    // An IPv6 range that holds the mapped block, or lies in it, matches IPv4 addresses the approver never reads.
    try {
      const own = new BlockList()
      own.addSubnet(address, address === member ? 128 : Number(member.slice(slash + 1)), "ipv6")
      if (MAPPED_IPV4.check(address, "ipv6") || own.check("::ffff:0:0", "ipv6")) {
        return { ok: false, reason: `${member} covers IPv4 addresses written as IPv6: name the IPv4 address or range itself` }
      }
    } catch {
      return { ok: false, reason: `${member} is not an address a rule can match` }
    }
  }
  return { ok: true, member }
}

interface Compiled {
  readonly rule: WhitelistRule
  /** One list per family: a list asked about the other family answers through the IPv4-mapped form. */
  readonly ipv4: BlockList
  readonly ipv6: BlockList
  readonly exact: ReadonlySet<string>
}

/**
 * Matches a hunt's values against the rules in force. An address in a field
 * that holds addresses matches an address or range of its own family; anything
 * else matches a member by its exact value, whatever the case.
 *
 * shortcut: an exact member matches its value in whatever field it appears, so
 * a free-text field holding a whitelisted name is labelled too. Upgrade to
 * members that name a field role when rules for accounts and hosts need it.
 */
export class WhitelistMatcher {
  readonly #rules: readonly Compiled[]

  constructor(rules: readonly WhitelistRule[]) {
    this.#rules = rules.map((rule) => {
      const ipv4 = new BlockList()
      const ipv6 = new BlockList()
      const exact = new Set<string>()
      for (const member of rule.members) {
        const slash = member.lastIndexOf("/")
        const address = slash > 0 ? member.slice(0, slash) : member
        const family = isIP(address) === 4 ? "ipv4" : isIP(address) === 6 ? "ipv6" : undefined
        if (family === undefined) {
          exact.add(member.toLowerCase())
          continue
        }
        // A stored member the list refuses labels nothing; it must not end every hunt that reads the rules.
        try {
          const list = family === "ipv4" ? ipv4 : ipv6
          if (slash > 0) list.addSubnet(address, Number(member.slice(slash + 1)), family)
          else list.addAddress(address, family)
        } catch {
          continue
        }
      }
      return { rule, ipv4, ipv6, exact }
    })
  }

  get size(): number {
    return this.#rules.length
  }

  /**
   * The first rule the value belongs to. An address or range labels a value
   * only where the field is seen to hold addresses: the same text in a field a
   * client writes freely (a header, a name) is not that address.
   */
  match(value: string, field: { readonly holdsAddresses: boolean }): WhitelistRule | undefined {
    const family = !field.holdsAddresses ? undefined : isIP(value) === 4 ? "ipv4" : isIP(value) === 6 ? "ipv6" : undefined
    const lowered = value.toLowerCase()
    return this.#rules.find(
      (compiled) => (family !== undefined && (family === "ipv4" ? compiled.ipv4 : compiled.ipv6).check(value, family)) || compiled.exact.has(lowered),
    )?.rule
  }
}

/** The label a rule gives an entity, as a report and the planner read it. */
export function whitelistLabel(rule: WhitelistRule): string {
  return `whitelisted by rule "${rule.name}": ${rule.reason}`
}
