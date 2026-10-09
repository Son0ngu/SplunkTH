/**
 * PEAK-02-02: the outlier ranker.
 *
 * WHAT THIS FILE IS DEFENDING AGAINST
 *
 * The ranker is where PEAK's own warning — *"abnormal is not malicious"* — meets
 * a rule this repository already learned the hard way
 * (`AUTONOMOUS-HUNTING.md` §3, "high volume is not suspicion"). The failure it
 * guards against is not a crash. It is a later author deciding that a ranker
 * ought to weight by frequency, because frequency is *right there* in the search
 * result and a host that does 400 unusual things does look more interesting than
 * one that does 3. That change would pass every other test in this repository
 * and would file a finding about the domain controller, the build agent and the
 * backup server, on every threat, forever.
 *
 * So the load-bearing assertion is **volume invariance**, and it is written the
 * only way that can actually hold: the same membership with wildly different
 * counts, and with the count column absent entirely, must produce byte-identical
 * rankings. `CrossTabPair` has no `count` field for this reason, and the totals
 * arrive in a separate argument documented as report-only — so the mistake has to
 * be made deliberately, in a signature, rather than by reaching for a column.
 *
 * The second assertion is **scale invariance**: an entity with 3 values and 3
 * exclusive ones must outrank one with 300 values and 3 exclusive ones. That is
 * what stops "busiest" from winning even when volume never enters the code.
 *
 * The third is that a TIE-BREAK IS RECORDED. Lexicographic order is not better
 * than array order, and the only honest thing to do with an arbitrary fallback is
 * to say it happened — the rule `selectConcept` already established.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import {
  DEFAULT_HIGH_CARDINALITY,
  DEFAULT_MAX_EXCLUSIVE_VALUES,
  DEFAULT_MAX_OUTLIERS,
  rankOutliers,
  stampFields,
  type CrossTabPair,
  type RankingResult,
} from "../../../src/threat-hunting/baseline/outlier-ranker.ts"

// ── fixtures ────────────────────────────────────────────────────────────────

/**
 * Three hosts and five command lines, §29 synthetic only.
 *
 * Membership, chosen so that exclusivity and volume DISAGREE: `host-014` is the
 * quietest of the three and carries the two command lines nobody else runs.
 */
const PAIRS: readonly CrossTabPair[] = [
  { entity: "host-001", value: "Get-Process" },
  { entity: "host-001", value: "Get-Service" },
  { entity: "host-001", value: "Inventory.ps1" },
  { entity: "host-014", value: "Get-Service" },
  { entity: "host-014", value: "payload.ps1" },
  { entity: "host-014", value: "Disable-Defender.ps1" },
  { entity: "host-022", value: "Get-Process" },
  { entity: "host-022", value: "Inventory.ps1" },
]

/** The same estate, with volume that contradicts the ranking on purpose. */
const COUNTS_THAT_CONTRADICT: ReadonlyMap<string, number> = new Map([
  ["host-001", 4_000_000],
  ["host-014", 7],
  ["host-022", 900_000],
])

/** The same estate, with the volume relationship INVERTED. */
const COUNTS_INVERTED: ReadonlyMap<string, number> = new Map([
  ["host-001", 7],
  ["host-014", 4_000_000],
  ["host-022", 900_000],
])

function entities(result: RankingResult): readonly string[] {
  return result.profiles.map((profile) => profile.entity)
}

function shares(result: RankingResult): readonly number[] {
  return result.profiles.map((profile) => profile.exclusiveShare)
}

// ── volume invariance: the milestone's central claim ────────────────────────

describe("the ranker cannot read volume", () => {
  it("ranks identically however the counts are rewritten", () => {
    const none = rankOutliers(PAIRS)
    const contradicting = rankOutliers(PAIRS, COUNTS_THAT_CONTRADICT)
    const inverted = rankOutliers(PAIRS, COUNTS_INVERTED)

    // The order is the signal. If a future author adds a frequency term, this
    // is the assertion that fails — and it fails loudly, on three fixtures.
    assert.deepEqual(entities(contradicting), entities(none))
    assert.deepEqual(entities(inverted), entities(none))

    // The SCORES must be identical too, not merely the order: a ranker that
    // produced the same sequence from different numbers would be a coincidence,
    // and the next fixture would expose it.
    assert.deepEqual(shares(contradicting), shares(none))
    assert.deepEqual(shares(inverted), shares(none))
  })

  it("puts the quietest host first when the quietest host is the odd one", () => {
    const ranked = rankOutliers(PAIRS, COUNTS_THAT_CONTRADICT)

    // host-014 carries two command lines no other host runs, out of three. It is
    // also, by this fixture, the least busy host in the estate by six orders of
    // magnitude — which is the point. §3: high volume is not suspicion, and its
    // converse is not suspicion either.
    assert.equal(ranked.profiles[0]?.entity, "host-014")
    assert.equal(ranked.profiles[0]?.exclusiveShare, 0.667)
  })

  it("reports the totals it was given, and ranks the same without them", () => {
    const withTotals = rankOutliers(PAIRS, COUNTS_THAT_CONTRADICT)
    const byEntity = new Map(withTotals.profiles.map((profile) => [profile.entity, profile]))

    assert.equal(byEntity.get("host-001")?.totalEvents, 4_000_000)
    assert.equal(byEntity.get("host-014")?.totalEvents, 7)

    // The totals are REPORTED. The same input with no totals at all must rank
    // the same way — otherwise the counts were load-bearing after all, and the
    // second argument was ceremony rather than a boundary.
    const withoutTotals = rankOutliers(PAIRS)
    assert.deepEqual(entities(withoutTotals), entities(withTotals))
    assert.deepEqual(
      withoutTotals.profiles.map((profile) => profile.totalEvents),
      [0, 0, 0],
    )
  })
})

// ── scale invariance: "busiest" cannot win on diversity either ──────────────

describe("the score is a share, not a count", () => {
  it("outranks a 300-value entity with a 3-value one, when the 3 are all exclusive", () => {
    const wide: CrossTabPair[] = [
      // 300 distinct values, 3 of them exclusive — a host that does a great
      // deal, almost all of it shared with the estate.
      ...Array.from({ length: 297 }, (_unused, index) => ({
        entity: "host-wide",
        value: `shared-${index}`,
      })),
      ...Array.from({ length: 297 }, (_unused, index) => ({
        entity: "host-peer",
        value: `shared-${index}`,
      })),
      { entity: "host-wide", value: "wide-only-1" },
      { entity: "host-wide", value: "wide-only-2" },
      { entity: "host-wide", value: "wide-only-3" },
      // 3 distinct values, all exclusive.
      { entity: "host-narrow", value: "narrow-only-1" },
      { entity: "host-narrow", value: "narrow-only-2" },
      { entity: "host-narrow", value: "narrow-only-3" },
    ]

    const ranked = rankOutliers(wide)
    assert.equal(ranked.profiles[0]?.entity, "host-narrow")
    assert.equal(ranked.profiles[0]?.exclusiveShare, 1)
    assert.equal(ranked.profiles[0]?.distinctValues, 3)

    const wide_ = ranked.profiles.find((profile) => profile.entity === "host-wide")
    assert.equal(wide_?.distinctValues, 300)
    assert.equal(wide_?.exclusiveShare, 0.01)
  })
})

// ── a population is required before exclusivity means anything ──────────────

describe("exclusivity without a population", () => {
  it("ranks nothing when there is only one entity, because everything is exclusive", () => {
    const ranked = rankOutliers([
      { entity: "host-only", value: "a" },
      { entity: "host-only", value: "b" },
      { entity: "host-only", value: "c" },
    ])

    // One entity in the estate makes every value vacuously exclusive, and a
    // finding manufactured from the absence of a population is not a finding.
    assert.deepEqual(ranked.outliers, [])
    assert.deepEqual(ranked.ambiguous, [])
    assert.equal(ranked.profiles.length, 1)
    assert.equal(ranked.profiles[0]?.exclusiveShare, 0)
    assert.deepEqual(ranked.profiles[0]?.exclusiveValues, [])
    // The profile is still complete — the entity is described, just not ranked.
    assert.equal(ranked.profiles[0]?.distinctValues, 3)
  })

  it("is total: an empty estate is an empty answer, not an error", () => {
    const ranked = rankOutliers([])
    assert.deepEqual(ranked, {
      profiles: [],
      outliers: [],
      ambiguous: [],
      warnings: [],
    })
  })

  it("treats a repeated pair as membership, not as a second observation", () => {
    const once = rankOutliers([
      { entity: "host-001", value: "Get-Process" },
      { entity: "host-014", value: "Get-Service" },
    ])
    const repeated = rankOutliers([
      { entity: "host-001", value: "Get-Process" },
      { entity: "host-001", value: "Get-Process" },
      { entity: "host-001", value: "Get-Process" },
      { entity: "host-014", value: "Get-Service" },
    ])

    assert.deepEqual(repeated.profiles, once.profiles)
    assert.equal(repeated.profiles[0]?.distinctValues, 1)
  })
})

// ── the tie-break, recorded rather than assumed ─────────────────────────────

describe("a fallback that decided is said so", () => {
  it("names the entities the name tie-break decided between", () => {
    const ranked = rankOutliers([
      // Two hosts with an identical (share, diversity) pair, and one that is
      // clearly behind them. The order of the first two comes from the NAME.
      { entity: "host-b", value: "shared" },
      { entity: "host-b", value: "shared-2" },
      { entity: "host-b", value: "b-only" },
      { entity: "host-a", value: "shared" },
      { entity: "host-a", value: "shared-2" },
      { entity: "host-a", value: "a-only" },
      { entity: "host-z", value: "shared" },
      { entity: "host-z", value: "shared-2" },
    ])

    assert.deepEqual(entities(ranked), ["host-a", "host-b", "host-z"])
    // host-a and host-b share (0.333, 3). The winner was chosen by codepoint
    // order, and that is recorded rather than presented as a signal.
    assert.deepEqual(ranked.ambiguous, ["host-a", "host-b"])
  })

  it("leaves `ambiguous` empty when the ranking came from the score", () => {
    const ranked = rankOutliers([
      { entity: "host-a", value: "shared" },
      { entity: "host-a", value: "a-only" },
      { entity: "host-b", value: "shared" },
      { entity: "host-b", value: "b-only-1" },
      { entity: "host-b", value: "b-only-2" },
    ])

    // host-b (0.667) beats host-a (0.5) on the score. Nothing was arbitrary.
    assert.deepEqual(entities(ranked), ["host-b", "host-a"])
    assert.deepEqual(ranked.ambiguous, [])
  })
})

// ── bounds that bind are reported ───────────────────────────────────────────

describe("no silent caps", () => {
  it("caps the outlier list and says how many were cut", () => {
    const shared = Array.from({ length: 20 }, (_unused, index) => index)
    const pairs: CrossTabPair[] = []
    for (let entity = 1; entity <= 40; entity += 1) {
      for (const value of shared) pairs.push({ entity: `host-${entity}`, value: `shared-${value}` })
      // Each host also runs its own `entity` command lines — so the exclusive
      // SHARE rises with the index and the ranking is not a wall of ties.
      for (let own = 1; own <= entity; own += 1) {
        pairs.push({ entity: `host-${entity}`, value: `own-${entity}-${own}` })
      }
    }

    const ranked = rankOutliers(pairs)
    assert.equal(ranked.outliers.length, DEFAULT_MAX_OUTLIERS)

    const truncation = ranked.warnings.find((warning) => warning.code === "distribution-truncated")
    assert.ok(truncation !== undefined, "cutting the list must be reported")
    assert.match(truncation.message, /40 entities carry at least one value seen on no other entity/)
    assert.match(truncation.message, /25 highest-ranked were kept/)
  })

  it("caps an entity's exclusive values and the cap is visible", () => {
    const pairs: CrossTabPair[] = [
      { entity: "host-peer", value: "shared" },
      { entity: "host-001", value: "shared" },
      ...Array.from({ length: 50 }, (_unused, index) => ({
        entity: "host-001",
        value: `only-${index}`,
      })),
    ]

    const ranked = rankOutliers(pairs)
    const outlier = ranked.outliers.find((candidate) => candidate.entity === "host-001")
    assert.ok(outlier !== undefined)

    // The LIST is bounded, so "this host does ten unique things" and "this host
    // does fifty" are not the same sentence — but `distinctValues` still carries
    // the truth, and the share is computed from the full set rather than from
    // the visible ten.
    assert.equal(outlier.exclusiveValues.length, DEFAULT_MAX_EXCLUSIVE_VALUES)
    assert.equal(outlier.distinctValues, 51)
    assert.equal(outlier.exclusiveShare, 0.98)
  })

  it("warns when cardinality is so high that exclusivity stops discriminating", () => {
    const pairs: CrossTabPair[] = Array.from(
      { length: DEFAULT_HIGH_CARDINALITY + 1 },
      (_unused, index) => ({ entity: `host-${index}`, value: `v-${index}` }),
    )

    const ranked = rankOutliers(pairs)
    const warning = ranked.warnings.find((candidate) => candidate.code === "high-cardinality")
    assert.ok(warning !== undefined, "high cardinality must be reported, not silently tolerated")
    assert.match(warning.message, /nearly unique per event/)
  })

  it("does not warn about cardinality on a small estate", () => {
    const ranked = rankOutliers(PAIRS)
    assert.deepEqual(ranked.warnings, [])
  })
})

// ── determinism and the field stamp ────────────────────────────────────────

describe("two runs over one estate agree exactly", () => {
  it("produces identical results from identical input", () => {
    const first = rankOutliers(PAIRS, COUNTS_THAT_CONTRADICT)
    const second = rankOutliers(PAIRS, COUNTS_THAT_CONTRADICT)
    assert.deepEqual(first, second)
  })

  it("stamps the field names the ranker does not know", () => {
    const ranked = rankOutliers(PAIRS, COUNTS_THAT_CONTRADICT)
    // The ranker leaves these blank — they are properties of the REQUEST, and a
    // pure function that never reads them should not be handed them.
    assert.equal(ranked.outliers[0]?.entityField, "")
    assert.equal(ranked.outliers[0]?.valueField, "")

    const stamped = stampFields(ranked.outliers, "host_name", "process_command_line")
    assert.equal(stamped[0]?.entityField, "host_name")
    assert.equal(stamped[0]?.valueField, "process_command_line")
    // Stamping is a fill-in, not a re-rank: the order and the numbers survive.
    assert.deepEqual(
      stamped.map((outlier) => outlier.entity),
      ranked.outliers.map((outlier) => outlier.entity),
    )
    assert.equal(stamped[0]?.exclusiveShare, ranked.outliers[0]?.exclusiveShare)
  })

  it("gives every outlier a deterministic reason derived from its own numbers", () => {
    const ranked = rankOutliers(PAIRS, COUNTS_THAT_CONTRADICT)
    const reason = ranked.outliers[0]?.reason ?? ""

    assert.match(reason, /host-014 carries 2 of 3 values seen on no other entity/)
    assert.match(reason, /67% of its repertoire, against 3 entities in the estate/)
    // PEAK's warning, in the artefact rather than only in a comment.
    assert.match(reason, /This is a lead, not a verdict/)
  })
})
