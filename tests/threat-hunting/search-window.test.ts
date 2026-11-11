/**
 * The time contract, TW-01 — `planning/search-window.ts`.
 *
 * This file tests the DECISIONS the contract makes, one describe per decision,
 * because each of them replaced a specific wrong behaviour that shipped:
 *
 *   parsing        a regex over the raw string read a time term out of a quoted
 *                  value (D6) and read `earliest=-30d latest=-29d` as thirty days
 *                  when the query means one day, twenty-nine days back.
 *   resolution     `relative` carries a REACH and a reach is not a window. The
 *                  thing that filled the gap was the wall clock, which is how an
 *                  estate in 2016 came to be searched in 2026 (D1).
 *   anchoring      one clock. `windowFromLookback` reads the estate's present, and
 *                  a relative term against an ANCHORED estate is refused rather
 *                  than resolved, because Splunk will read that term against its
 *                  own clock and the two would be ten years apart.
 *   the ceiling    `0 < width <= effectiveMaxSeconds`, on WIDTH and not on age, so
 *                  one hour of 2016 is allowed and eight days of anything is not.
 *   generation     a 30-day repository default is CLAMPED before a window exists,
 *                  which is generation rather than rewrite — the planner never
 *                  states a window its own guard would refuse.
 *   rendering      the absolute epoch pair, and the round-trip that makes "the
 *                  executed window is the recorded window" an equality.
 *   the boundary   half-open, and the +1s correction that keeps the estate's last
 *                  second from being silently excluded.
 *
 * The BOTSv1 figures throughout are the measured ones: the corpus spans
 * 2016-08-01T00:00:00Z to a last event at 2016-08-29T05:58:59Z, and the hour
 * starting 2016-08-01T00:00:00Z holds exactly 35,540 events.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import {
  clampLookbackSeconds,
  effectiveMaxSeconds,
  epochSecondsOf,
  estateAnchor,
  estateWindowField,
  estateWindowFromExtent,
  extractLookbackSeconds,
  isRefusal,
  isoOf,
  parseWindow,
  renderWindow,
  resolveWindow,
  sameWindow,
  searchWindow,
  trySearchWindow,
  windowContains,
  windowForIntent,
  windowFromLookback,
  windowsIntersect,
  type CostBound,
} from "../../src/threat-hunting/planning/search-window.ts"
import { MAX_SEARCH_WINDOW_SECONDS, type QueryBudget } from "../../src/threat-hunting/types/query.ts"

// ── fixtures ────────────────────────────────────────────────────────────────

const DAY = 24 * 60 * 60
const HOUR = 60 * 60

/** BOTSv1's first event, and the first hour of it — the measured 35,540. */
const BOTS_FIRST = "2016-08-01T00:00:00.000Z"
const BOTS_SECOND_HOUR = "2016-08-01T01:00:00.000Z"

/** The LAST event `list_indexes` reports — inclusive, hence "observed". */
const BOTS_LAST_OBSERVED = "2016-08-29T05:58:59.000Z"
/** The DOMAIN's end, one second later, so the final second is included. */
const BOTS_DOMAIN_END = "2016-08-29T05:59:00.000Z"

const BOTS_DOMAIN = { earliest: BOTS_FIRST, latest: BOTS_DOMAIN_END }

/** The operator's cost knob, as the brief's §15 ships it: thirty days. */
const BUDGET: QueryBudget = {
  maxLookbackSeconds: 30 * DAY,
  maxResultRows: 100,
  maxRawEvents: 20,
  maxConcurrentSearches: 1,
  allowAllIndexes: false,
  allowRawEvidence: true,
  maxEvidenceSamples: 10,
}

/** The ceiling alone, for callers that hold no budget at all. */
const CEILING: CostBound = { maxLookbackSeconds: MAX_SEARCH_WINDOW_SECONDS }

// ── parsing ─────────────────────────────────────────────────────────────────

describe("parseWindow — the one reader of time out of SPL text", () => {
  it("reads a lone relative reach", () => {
    assert.deepEqual(parseWindow("search index=endpoint earliest=-30d | stats count"), {
      kind: "relative",
      reachSeconds: 30 * DAY,
    })
  })

  it("reads `earliest=-30d latest=now` as relative, because `now` IS the anchor", () => {
    // The pair names one anchor between them, not two. Refusing this would refuse
    // the historical normal form for no gain.
    assert.deepEqual(parseWindow("search index=endpoint earliest=-30d latest=now"), {
      kind: "relative",
      reachSeconds: 30 * DAY,
    })
  })

  it("REFUSES a relative pair rather than reading it as the first term's reach", () => {
    // The defect this pins: the old regex read `earliest=-30d` and ignored
    // `latest=-29d`, so a query meaning ONE day, twenty-nine days ago, was
    // recorded and enforced as a THIRTY-day window. It ran either way.
    const parsed = parseWindow("search index=endpoint earliest=-30d latest=-29d | stats count")
    assert.equal(parsed.kind, "invalid")
    assert.match(
      parsed.kind === "invalid" ? parsed.reason : "",
      /second anchor/,
      "the reason must name the second anchor, because that is what makes it unreadable",
    )
  })

  it("REFUSES any relative `latest` other than `now`", () => {
    assert.equal(parseWindow("search index=endpoint earliest=-7d latest=-1d").kind, "invalid")
    // ...including when there is no `earliest` to pair it with: `latest=-1d` is
    // still an anchor, and a lone one is still a second clock.
    assert.equal(parseWindow("search index=endpoint latest=-1d").kind, "none")
  })

  it("reads a closed absolute epoch pair", () => {
    const from = epochSecondsOf(BOTS_FIRST) ?? 0
    const to = epochSecondsOf(BOTS_SECOND_HOUR) ?? 0
    assert.deepEqual(parseWindow(`search index=endpoint earliest=${from} latest=${to}`), {
      kind: "closed-absolute",
      earliest: BOTS_FIRST,
      latest: BOTS_SECOND_HOUR,
    })
  })

  it("REFUSES ISO 8601 in the query text", () => {
    // Measured, not assumed: Splunk rejects it as a time term —
    // `Invalid value "2016-08-01T00:00:00.000+00:00" for time term 'earliest'`.
    // Reading it here would produce a window the server will not run.
    const parsed = parseWindow(
      'search index=endpoint earliest="2016-08-01T00:00:00.000+00:00" latest="2016-08-01T01:00:00.000+00:00"',
    )
    assert.equal(parsed.kind, "invalid")
  })

  it("REFUSES a snap-to modifier, whose instant depends on the reader's timezone", () => {
    // `earliest=-90d@d` names a midnight, and WHICH midnight is a property of
    // Splunk's configured timezone. The old regex returned 90 days for it.
    assert.equal(parseWindow("search index=endpoint earliest=-90d@d").kind, "invalid")
    assert.equal(extractLookbackSeconds("search index=endpoint earliest=-90d@d"), undefined)
  })

  it("REFUSES a bare absolute earliest with no latest, and a lone latest", () => {
    const from = epochSecondsOf(BOTS_FIRST) ?? 0
    // Unbounded to the RIGHT: `earliest=0` reaches to the present.
    assert.equal(parseWindow(`search index=endpoint earliest=${from}`).kind, "none")
    assert.equal(parseWindow(`search index=endpoint latest=${from}`).kind, "none")
    assert.equal(parseWindow("search index=endpoint | stats count").kind, "none")
  })

  it("REFUSES a repeated term, and a mixed relative/absolute pair", () => {
    assert.equal(parseWindow("search index=endpoint earliest=-7d earliest=-3d").kind, "invalid")
    const from = epochSecondsOf(BOTS_FIRST) ?? 0
    assert.equal(parseWindow(`search index=endpoint earliest=${from} latest=-1d`).kind, "invalid")
  })

  it("does NOT read a time term out of a quoted value (D6)", () => {
    // `process_command_line="earliest=-7d"` matches a command line that CONTAINS
    // that text. Reading the bound from it would enforce a window the rule never
    // asked for, and the query would search a different period than it records.
    assert.deepEqual(parseWindow('search index=endpoint process_command_line="earliest=-7d"'), {
      kind: "none",
      reason: "no earliest/latest bound",
    })
    // ...and the same value does not stop a REAL bound beside it from being read.
    assert.deepEqual(
      parseWindow('search index=endpoint process_command_line="latest=-1d" earliest=-7d'),
      { kind: "relative", reachSeconds: 7 * DAY },
    )
  })

  it("REFUSES any subsearch — the bound on one cannot be proven from this text", () => {
    // Denied outright rather than parsed. None is generated anywhere in this
    // repository, so the fail-closed option costs nothing and is the honest one:
    // a parser that propagated bounds into a subsearch it does not generate would
    // be enforcement nobody could test.
    const parsed = parseWindow("search index=endpoint [ search index=auth earliest=-7d | stats count ]")
    assert.equal(parsed.kind, "invalid")
    assert.match(parsed.kind === "invalid" ? parsed.reason : "", /subsearch/)
  })

  it("REFUSES a zero-width pair rather than treating it as empty", () => {
    const from = epochSecondsOf(BOTS_FIRST) ?? 0
    // Half-open: `earliest == latest` matches nothing BY CONSTRUCTION (measured).
    // Accepting it would record a window and search nothing, which reads as a
    // quiet estate.
    assert.equal(parseWindow(`search index=endpoint earliest=${from} latest=${from}`).kind, "invalid")
  })
})

// ── resolution and the anchor ───────────────────────────────────────────────

describe("resolveWindow — the step that turns a reach into two instants", () => {
  it("resolves a FOREIGN relative term against the wall clock, the only clock it has", () => {
    // This is the caller's `BoundedQuery` path, not the generated one: a hand
    // written `earliest=-24h` with no estate anchor configured. The two clocks
    // are the same clock here, so the term resolves honestly — asserted on the
    // width and on the recency of `latest` rather than on a frozen instant.
    const resolved = resolveWindow({ kind: "relative", reachSeconds: HOUR }, undefined)
    assert.ok(!isRefusal(resolved))
    if (isRefusal(resolved)) return
    assert.equal(resolved.widthSeconds, HOUR)
    const latest = epochSecondsOf(resolved.latest) ?? 0
    assert.ok(
      Math.abs(latest - Math.floor(Date.now() / 1000)) < 5,
      "an unanchored relative term resolves against now, the one clock available",
    )
  })

  it("REFUSES a relative term when the estate has its own present", () => {
    // The load-bearing refusal, and the reason `resolveWindow` is not where a
    // generated window is built. `earliest=-24h` means "24 hours before now" to
    // SPLUNK. On an estate whose present is August 2016, resolving it against the
    // anchor would produce a window Splunk will not run, and the executed
    // interval would be a different decade from the recorded one. There is no
    // rewrite that fixes a term whose meaning is fixed by the server — so an
    // ANCHORED estate resolves its generated windows by subtraction instead,
    // in `windowFromLookback`, and renders the absolute pair.
    const resolved = resolveWindow({ kind: "relative", reachSeconds: HOUR }, BOTS_DOMAIN_END)
    assert.ok(isRefusal(resolved))
    if (!isRefusal(resolved)) return
    assert.match(resolved.refusal, /anchor|absolute/i)
  })

  it("passes a closed absolute pair through unchanged", () => {
    const resolved = resolveWindow(
      { kind: "closed-absolute", earliest: BOTS_FIRST, latest: BOTS_SECOND_HOUR },
      // An anchor is irrelevant to a pair that already names both its ends.
      BOTS_DOMAIN_END,
    )
    assert.ok(!isRefusal(resolved))
    if (isRefusal(resolved)) return
    assert.equal(resolved.earliest, BOTS_FIRST)
    assert.equal(resolved.widthSeconds, HOUR)
  })

  it("REFUSES to resolve `none` and `invalid`, which are instructions to the caller", () => {
    // Neither is a window and neither may become one: `none` would be resolved
    // by whatever default the reader reached for, and `invalid` names a bound
    // that cannot be trusted, so any window built from it would be a guess.
    assert.ok(isRefusal(resolveWindow({ kind: "none", reason: "no bound" }, undefined)))
    assert.ok(isRefusal(resolveWindow({ kind: "invalid", reason: "two anchors" }, BOTS_DOMAIN_END)))
  })
})

describe("the anchor — one clock, read in one place", () => {
  it("IS the estate domain's end, not a second configured field", () => {
    assert.equal(estateAnchor({ estateWindow: BOTS_DOMAIN }), BOTS_DOMAIN_END)
    // `+0000` is what `list_indexes` emits and is not a valid RFC 3339 offset;
    // normalising on read is what stops the two spellings becoming two instants.
    assert.equal(
      epochSecondsOf(estateAnchor({ estateWindow: { latest: "2016-08-29T05:59:00+0000" } }) ?? ""),
      epochSecondsOf(BOTS_DOMAIN_END),
    )
  })

  it("is ABSENT when no domain is configured — meaning the wall clock, not midnight 1970", () => {
    assert.equal(estateAnchor({}), undefined)
  })

  it("is carried from the provider onto the profile, or left absent", () => {
    // The rule the three profile builders share. A profile that silently drops
    // the domain anchors every window to the wall clock, and the result reads as
    // a quiet estate rather than as a mis-anchored one.
    assert.deepEqual(estateWindowField({ estateWindow: BOTS_DOMAIN }), { estateWindow: BOTS_DOMAIN })
    assert.deepEqual(estateWindowField({}), {})
  })
})

// ── the window itself ───────────────────────────────────────────────────────

describe("the window is half-open, and its width is derived", () => {
  it("computes width from the bounds, so the two cannot disagree", () => {
    const window = searchWindow(BOTS_FIRST, BOTS_SECOND_HOUR)
    assert.equal(window.widthSeconds, HOUR)
    assert.deepEqual(window, { earliest: BOTS_FIRST, latest: BOTS_SECOND_HOUR, widthSeconds: HOUR })
  })

  it("REFUSES a zero-width and an inverted pair", () => {
    assert.ok(isRefusal(trySearchWindow(BOTS_FIRST, BOTS_FIRST)))
    assert.ok(isRefusal(trySearchWindow(BOTS_SECOND_HOUR, BOTS_FIRST)))
  })

  it("corrects the estate's INCLUSIVE last event to an EXCLUSIVE bound (+1s)", () => {
    // `list_indexes` reports the timestamp of the last EVENT. Taking it directly
    // would exclude the final second of the estate — silent truncation arriving
    // through the boundary arithmetic, which is the one door nobody watches.
    const domain = estateWindowFromExtent(BOTS_FIRST, BOTS_LAST_OBSERVED)
    assert.ok(!isRefusal(domain))
    if (isRefusal(domain)) return
    assert.equal(domain.latest, BOTS_DOMAIN_END)
    // ...so the window ending at the reported instant is INSIDE the domain.
    assert.ok(windowContains(domain, searchWindow(BOTS_DOMAIN_END.replace("05:59", "05:58"), BOTS_DOMAIN_END)))
  })

  it("distinguishes equality, containment and intersection", () => {
    const day = searchWindow(BOTS_FIRST, "2016-08-02T00:00:00.000Z")
    const hour = searchWindow(BOTS_FIRST, BOTS_SECOND_HOUR)
    assert.ok(sameWindow(day, searchWindow(BOTS_FIRST, "2016-08-02T00:00:00.000Z")))
    assert.ok(!sameWindow(day, hour))
    assert.ok(windowContains(day, hour))
    assert.ok(!windowContains(hour, day))
    assert.ok(windowsIntersect(hour, searchWindow("2016-08-01T00:30:00.000Z", "2016-08-01T02:00:00.000Z")))
    // Adjacent is NOT intersecting: half-open, so `latest` belongs to neither.
    assert.ok(!windowsIntersect(hour, searchWindow(BOTS_SECOND_HOUR, "2016-08-01T02:00:00.000Z")))
  })

  it("treats an unreadable instant as NOT equal and NOT contained — never as satisfied", () => {
    const window = searchWindow(BOTS_FIRST, BOTS_SECOND_HOUR)
    // An unreadable bound makes the comparison FALSE rather than throwing: the
    // guard's job is to deny an unusable bound, and a helper that threw here
    // would move that decision into the comparator.
    // `widthSeconds` is required by the type but read by none of these three
    // comparisons — they parse the two instants and nothing else. It is stated
    // rather than derived because an unreadable instant has no derivable width.
    const unreadable = { earliest: "not-a-time", latest: BOTS_DOMAIN_END, widthSeconds: DAY }
    assert.ok(!sameWindow({ earliest: "not-a-time", latest: BOTS_SECOND_HOUR, widthSeconds: HOUR }, window))
    assert.ok(!windowContains(unreadable, window))
    assert.ok(!windowsIntersect(unreadable, window))
    assert.equal(epochSecondsOf("not-a-time"), undefined)
    assert.equal(epochSecondsOf(isoOf(1_470_009_600)), 1_470_009_600)
  })
})

// ── the ceiling ─────────────────────────────────────────────────────────────

describe("the 7-day ceiling — on width, not on age", () => {
  it("is 604800 seconds, hard-coded and named once", () => {
    assert.equal(MAX_SEARCH_WINDOW_SECONDS, 604_800)
  })

  it("takes the SMALLER of the ceiling and the operator's budget", () => {
    assert.equal(effectiveMaxSeconds(BUDGET), MAX_SEARCH_WINDOW_SECONDS)
    assert.equal(effectiveMaxSeconds({ maxLookbackSeconds: DAY }), DAY)
    // A budget wider than the ceiling cannot raise it: the budget is what the
    // operator will spend, the ceiling is what no one may pass.
    assert.equal(effectiveMaxSeconds({ maxLookbackSeconds: 400 * DAY }), MAX_SEARCH_WINDOW_SECONDS)
  })

  it("CLAMPS a generated 30-day default to seven days", () => {
    // Generation, not rewrite: the pipeline's own constant is its stated intent
    // about how much history is worth hunting, and clamping here means the
    // planner never states a window its own guard would deny. That is why none of
    // those 30-day constants had to change.
    assert.equal(clampLookbackSeconds(30 * DAY, BUDGET), MAX_SEARCH_WINDOW_SECONDS)
    assert.equal(clampLookbackSeconds(30 * DAY, { maxLookbackSeconds: DAY }), DAY)
    // A request already under both is untouched.
    assert.equal(clampLookbackSeconds(HOUR, BUDGET), HOUR)
  })

  it("does NOT make an unreadable or zero-width window into a one-second search", () => {
    // `Math.max(1, …)` here would turn a broken window into a search that runs,
    // returns nothing, and reads as "the rule is quiet". Absence is reported.
    assert.ok(isRefusal(trySearchWindow("not-a-time", BOTS_DOMAIN_END)))
    // A zero reach is refused rather than floored to a one-second window: one
    // second matches as little as zero does, and reads as a quiet estate.
    assert.ok(isRefusal(windowFromLookback(0, { estateWindow: BOTS_DOMAIN }, CEILING)))
    // A negative reach starts AFTER the present.
    assert.ok(isRefusal(windowFromLookback(-DAY, { estateWindow: BOTS_DOMAIN }, CEILING)))
    // The floor still applies to a request that is merely tiny.
    const tiny = windowFromLookback(0.4, { estateWindow: BOTS_DOMAIN }, CEILING)
    assert.ok(!isRefusal(tiny))
    if (isRefusal(tiny)) return
    assert.equal(tiny.widthSeconds, 1)
  })

  it("gives a window one second past the ceiling a width the guard must refuse", () => {
    const past = searchWindow(
      BOTS_FIRST,
      isoOf((epochSecondsOf(BOTS_FIRST) ?? 0) + MAX_SEARCH_WINDOW_SECONDS + 1),
    )
    assert.equal(past.widthSeconds, MAX_SEARCH_WINDOW_SECONDS + 1)
    assert.ok(past.widthSeconds > effectiveMaxSeconds(BUDGET))
    // Exactly seven days is the last admissible width.
    assert.equal(
      searchWindow(BOTS_FIRST, isoOf((epochSecondsOf(BOTS_FIRST) ?? 0) + MAX_SEARCH_WINDOW_SECONDS))
        .widthSeconds,
      MAX_SEARCH_WINDOW_SECONDS,
    )
  })
})

// ── generation ──────────────────────────────────────────────────────────────

describe("windowFromLookback and windowForIntent — generation", () => {
  it("anchors a relative request at the estate's own present", () => {
    const window = windowFromLookback(DAY, { estateWindow: BOTS_DOMAIN }, CEILING)
    assert.ok(!isRefusal(window))
    if (isRefusal(window)) return
    assert.equal(window.latest, BOTS_DOMAIN_END)
    assert.equal(window.earliest, "2016-08-28T05:59:00.000Z")
  })

  it("clamps a 30-day default BEFORE the window exists, so nothing over-ceiling is stated", () => {
    const window = windowFromLookback(30 * DAY, { estateWindow: BOTS_DOMAIN }, CEILING)
    assert.ok(!isRefusal(window))
    if (isRefusal(window)) return
    assert.equal(window.widthSeconds, MAX_SEARCH_WINDOW_SECONDS)
  })

  it("lets an EXPLICIT window win over the reach, because two instants mean those two instants", () => {
    const stated = searchWindow(BOTS_FIRST, BOTS_SECOND_HOUR)
    const window = windowForIntent({ window: stated, timeRangeSeconds: 30 * DAY }, {}, BUDGET)
    assert.ok(!isRefusal(window))
    if (isRefusal(window)) return
    assert.ok(sameWindow(window, stated))
  })

  it("REFUSES an intent that states neither, rather than inventing a period", () => {
    // A default here would be the pipeline choosing a period on the operator's
    // behalf and then reporting it as though they had.
    const window = windowForIntent({}, {}, BUDGET)
    assert.ok(isRefusal(window))
    if (!isRefusal(window)) return
    assert.match(window.refusal, /neither a window nor a lookback/)
  })

  it("refuses when the estate anchor itself is unreadable", () => {
    const window = windowFromLookback(DAY, { estateWindow: { earliest: "x", latest: "not-a-time" } }, CEILING)
    assert.ok(isRefusal(window))
  })
})

// ── rendering ───────────────────────────────────────────────────────────────

describe("renderWindow — the only way a window becomes SPL text", () => {
  it("emits an absolute EPOCH pair, because Splunk rejects ISO in a time term", () => {
    const rendered = renderWindow(searchWindow(BOTS_FIRST, BOTS_SECOND_HOUR))
    assert.equal(rendered, "earliest=1470009600 latest=1470013200")
  })

  it("never emits `latest=now` or a relative `earliest`", () => {
    // D1: `now` anchored every composed window to wall-clock present. It is read
    // once, in `windowFromLookback`, and never written into SPL.
    for (const window of [
      searchWindow(BOTS_FIRST, BOTS_SECOND_HOUR),
      searchWindow("2026-08-31T00:00:00.000Z", "2026-09-01T00:00:00.000Z"),
    ]) {
      const rendered = renderWindow(window)
      assert.ok(!/now/.test(rendered), `rendered ${rendered} names a clock`)
      assert.ok(!/-[0-9]+[smhd]/.test(rendered), `rendered ${rendered} is relative`)
    }
  })

  it("ROUND-TRIPS: the parser reads back exactly the window that was rendered", () => {
    // This is what makes the guard's consistency check an EQUALITY of two
    // integers rather than a re-resolution of a relative form that two clocks
    // could disagree about.
    const window = searchWindow(BOTS_FIRST, BOTS_SECOND_HOUR)
    const parsed = parseWindow(`search index=endpoint ${renderWindow(window)} | stats count`)
    assert.equal(parsed.kind, "closed-absolute")
    if (parsed.kind !== "closed-absolute") return
    const read = trySearchWindow(parsed.earliest, parsed.latest)
    assert.ok(!isRefusal(read))
    if (isRefusal(read)) return
    assert.ok(sameWindow(read, window))
  })

  it("survives a window whose epoch form is worth checking twice", () => {
    // The measured 35,540 case: the first hour of BOTSv1, rendered and read back.
    const hour = searchWindow(BOTS_FIRST, BOTS_SECOND_HOUR)
    assert.equal(renderWindow(hour), "earliest=1470009600 latest=1470013200")
    assert.equal(
      epochSecondsOf(hour.earliest),
      Date.parse(BOTS_FIRST) / 1000,
      "the renderer and the instant must agree about the same second",
    )
  })
})
