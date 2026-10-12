/**
 * The time contract — TW-01.
 *
 * This file tests the module that decides what a time bound MEANS, and it is
 * deliberately offline. Every assertion here is arithmetic or a verdict, so the
 * whole contract can be pinned without a Splunk: the one thing that cannot be
 * checked without a server is whether Splunk agrees, and that is a single
 * end-to-end count rather than a replacement for these.
 *
 * WHY THE VERDICT TABLE IS THE POINT
 *
 * The defect that produced this module was not a missing feature. It was that
 * `earliest=-30d latest=-29d` was read by a regex as "30 days back", when the
 * query means one day, 29 days ago. Nothing failed; the search ran; the recorded
 * window was wrong and looked right. So most of this file asserts on REFUSALS —
 * the forms the contract will not guess at — because those are the cases where a
 * plausible-looking answer is the bug.
 *
 *   READ THE VERDICTS AS: which forms may be resolved, and what happens to the
 *   ones that may not. `invalid` and `none` are kept apart on purpose: they have
 *   different remedies, and only one of them is "add a bound".
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import {
  MAX_SEARCH_WINDOW_SECONDS,
  clampLookbackSeconds,
  effectiveMaxSeconds,
  epochSecondsOf,
  estateAnchor,
  estateWindowFromExtent,
  estateWindowFromExtent as fromExtent,
  extractLookbackSeconds,
  isRefusal,
  isoOf,
  normaliseInstant,
  parseWindow,
  renderWindow,
  resolveWindow,
  searchWindow,
  trySearchWindow,
  windowContains,
  windowFromLookback,
  windowsIntersect,
} from "../../src/threat-hunting/planning/search-window.ts"
import type { QueryBudget } from "../../src/threat-hunting/types/query.ts"

// ── fixtures ────────────────────────────────────────────────────────────────

const DAY = 86_400
const BUDGET: QueryBudget = {
  maxLookbackSeconds: 30 * DAY,
  maxResultRows: 100,
  maxRawEvents: 20,
  maxConcurrentSearches: 2,
  allowAllIndexes: false,
  allowRawEvidence: false,
  maxEvidenceSamples: 10,
}

/** The instant BOTSv1's first event is stamped with. Ground truth, measured. */
const BOTS_EPOCH = 1_470_009_600 // 2016-08-01T00:00:00Z
/** The instant one hour later. The window `[BOTS_EPOCH, +3600)` holds 35,540. */
const BOTS_EPOCH_PLUS_HOUR = 1_470_013_200

/** A window as a caller would state it, from two instants. */
function windowOf(earliest: string, latest: string) {
  const built = trySearchWindow(earliest, latest)
  assert.ok(!isRefusal(built), `fixture window should build: ${JSON.stringify(built)}`)
  return built
}

// ── instants ────────────────────────────────────────────────────────────────

describe("instants", () => {
  it("normalises the +0000 offset spelling that list_indexes emits", () => {
    // `+0000` is ISO 8601 basic format, not the RFC 3339 profile `Date.parse` is
    // specified against. Engines happen to accept it; the contract does not rely
    // on that, which is why this is normalised rather than passed through.
    assert.equal(normaliseInstant("2016-08-01T00:00:00+0000"), "2016-08-01T00:00:00+00:00")
    assert.equal(normaliseInstant("2016-08-01T00:00:00.000Z"), "2016-08-01T00:00:00.000Z")
    assert.equal(normaliseInstant("not an instant"), "not an instant")
  })

  it("reads an epoch from either spelling", () => {
    assert.equal(epochSecondsOf("2016-08-01T00:00:00Z"), BOTS_EPOCH)
    assert.equal(epochSecondsOf("2016-08-01T00:00:00+0000"), BOTS_EPOCH)
  })

  it("says undefined rather than NaN for an instant it cannot read", () => {
    for (const bad of ["", "yesterday", "1470009600", "08/01/2016:00:00:00"]) {
      assert.equal(epochSecondsOf(bad), undefined, `${JSON.stringify(bad)} should not read`)
    }
  })

  it("round-trips through isoOf", () => {
    assert.equal(isoOf(BOTS_EPOCH), "2016-08-01T00:00:00.000Z")
    assert.equal(epochSecondsOf(isoOf(BOTS_EPOCH)), BOTS_EPOCH)
  })
})

// ── construction ────────────────────────────────────────────────────────────

describe("building a window", () => {
  it("derives the width rather than accepting one", () => {
    const built = windowOf("2016-08-01T00:00:00Z", "2016-08-01T01:00:00Z")
    assert.equal(built.widthSeconds, 3600)
    // Derived means a window whose width disagrees with its own bounds cannot be
    // constructed — there is no `widthSeconds` parameter to disagree with.
    assert.equal(built.widthSeconds, epochSecondsOf(built.latest)! - epochSecondsOf(built.earliest)!)
  })

  it("refuses a zero-width window, because half-open makes it match nothing", () => {
    const refused = trySearchWindow("2016-08-01T00:00:00Z", "2016-08-01T00:00:00Z")
    assert.ok(isRefusal(refused))
    // The measurement this encodes: `earliest == latest` returned 0 events while
    // `[X, X+1)` returned 12. Zero-width is a real state, and it is never what a
    // caller meant, so it is refused at construction rather than silently run.
    assert.match(refused.refusal, /not after earliest/)
  })

  it("refuses a reversed window", () => {
    const refused = trySearchWindow("2016-08-01T01:00:00Z", "2016-08-01T00:00:00Z")
    assert.ok(isRefusal(refused))
  })

  it("refuses unreadable instants by naming which one", () => {
    const badFrom = trySearchWindow("whenever", "2016-08-01T01:00:00Z")
    assert.ok(isRefusal(badFrom))
    assert.match(badFrom.refusal, /earliest/)

    const badTo = trySearchWindow("2016-08-01T00:00:00Z", "later")
    assert.ok(isRefusal(badTo))
    assert.match(badTo.refusal, /latest/)
  })

  it("throws where the total form refuses, for callers that already validated", () => {
    assert.throws(
      () => searchWindow("2016-08-01T01:00:00Z", "2016-08-01T00:00:00Z"),
      RangeError,
    )
  })
})

describe("the estate extent, corrected to an exclusive bound", () => {
  it("pushes the observed last event one second past itself", () => {
    // The half-open boundary correction. list_indexes reports the LAST EVENT's
    // timestamp, which is inclusive; a SearchWindow's latest is not. Taking the
    // reported instant directly would drop the final second of the estate — the
    // silent truncation arriving through the one door nobody watches.
    const domain = fromExtent("2016-08-01T00:00:00Z", "2016-08-29T05:58:59Z")
    assert.ok(!isRefusal(domain))
    if (isRefusal(domain)) return
    assert.equal(domain.latest, "2016-08-29T05:59:00.000Z")
    assert.equal(domain.earliest, "2016-08-01T00:00:00.000Z")
  })

  it("accepts the +0000 spelling from list_indexes", () => {
    const domain = estateWindowFromExtent(
      "2016-08-01T00:00:00+0000",
      "2016-08-29T05:58:59+0000",
    )
    assert.ok(!isRefusal(domain))
    if (isRefusal(domain)) return
    assert.equal(domain.earliest, "2016-08-01T00:00:00.000Z")
    assert.equal(domain.latest, "2016-08-29T05:59:00.000Z")
  })

  it("does not invent a width limit — a 29-day domain is not a search window", () => {
    // The ceiling is on SearchWindow width. A domain is a different kind of
    // thing: this is the shape the ceiling must NOT be applied to.
    const domain = fromExtent("2016-08-01T00:00:00Z", "2016-08-29T05:58:59Z")
    assert.ok(!isRefusal(domain))
    if (isRefusal(domain)) return
    assert.ok(domain.widthSeconds > MAX_SEARCH_WINDOW_SECONDS)
  })
})

describe("the estate anchor", () => {
  it("is the domain's end, because that is where the present is", () => {
    const anchor = estateAnchor({ estateWindow: { latest: "2016-08-29T05:59:00+0000" } })
    assert.equal(anchor, "2016-08-29T05:59:00+00:00")
  })

  it("is undefined when no domain is configured, rather than the wall clock", () => {
    // Undefined means "the wall clock is the present". Stamping a time HERE would
    // be a second clock: the caller reads the clock once, when it resolves.
    assert.equal(estateAnchor({}), undefined)
    assert.equal(estateAnchor({ estateWindow: undefined }), undefined)
  })
})

// ── reading time out of SPL ─────────────────────────────────────────────────

describe("parseWindow — the forms it resolves", () => {
  it("reads a bare relative earliest", () => {
    assert.deepEqual(parseWindow("search index=endpoint earliest=-30d | stats count"), {
      kind: "relative",
      reachSeconds: 30 * DAY,
    })
  })

  it("reads a relative earliest paired with latest=now, which shares its anchor", () => {
    // Not a second anchor: `now` IS the clock a relative term is read against.
    assert.deepEqual(parseWindow("search index=endpoint earliest=-24h latest=now | stats count"), {
      kind: "relative",
      reachSeconds: 24 * 3600,
    })
  })

  it("reads a closed absolute pair", () => {
    assert.deepEqual(
      parseWindow(`search index=botsv1 earliest=${BOTS_EPOCH} latest=${BOTS_EPOCH_PLUS_HOUR}`),
      {
        kind: "closed-absolute",
        earliest: "2016-08-01T00:00:00.000Z",
        latest: "2016-08-01T01:00:00.000Z",
      },
    )
  })

  it("reads a quoted epoch pair the same way as a bare one", () => {
    assert.deepEqual(
      parseWindow(`search index=botsv1 earliest="${BOTS_EPOCH}" latest="${BOTS_EPOCH_PLUS_HOUR}"`),
      {
        kind: "closed-absolute",
        earliest: "2016-08-01T00:00:00.000Z",
        latest: "2016-08-01T01:00:00.000Z",
      },
    )
  })

  it("reads earliest_time/latest_time, the job-parameter spelling", () => {
    assert.deepEqual(parseWindow(`search index=x earliest_time=${BOTS_EPOCH} latest_time=${BOTS_EPOCH_PLUS_HOUR}`), {
      kind: "closed-absolute",
      earliest: "2016-08-01T00:00:00.000Z",
      latest: "2016-08-01T01:00:00.000Z",
    })
  })
})

describe("parseWindow — the forms it refuses to guess at", () => {
  it("refuses a relative pair, rather than reading the first term as the window", () => {
    // THE defect. A regex reads `earliest=-30d` and reports a 30-day window; the
    // query means one day, 29 days ago. Both are plausible; only one is true.
    const parsed = parseWindow("search index=endpoint earliest=-30d latest=-29d")
    assert.equal(parsed.kind, "invalid")
    if (parsed.kind !== "invalid") return
    assert.match(parsed.reason, /second anchor/)
  })

  it("refuses a relative latest paired with a relative earliest", () => {
    const parsed = parseWindow("search index=x earliest=-2d latest=-1d")
    assert.equal(parsed.kind, "invalid")
    if (parsed.kind !== "invalid") return
    assert.match(parsed.reason, /second anchor/)
  })

  it("reports a lone relative latest as none, not invalid — the remedy differs", () => {
    // `latest=-1d` with no `earliest` is unbounded to the LEFT: the query is not
    // contradictory, it is missing a bound. Calling that `invalid` would send the
    // caller to fix a conflict that is not there.
    assert.equal(parseWindow("search index=x latest=-1d").kind, "none")
  })

  it("refuses an absolute earliest with no latest, which is unbounded to the right", () => {
    assert.deepEqual(parseWindow(`search index=x earliest=${BOTS_EPOCH}`), {
      kind: "none",
      reason: "an absolute earliest with no latest is unbounded to the right",
    })
  })

  it("refuses a latest with no earliest, which is unbounded to the left", () => {
    assert.deepEqual(parseWindow(`search index=x latest=${BOTS_EPOCH}`), {
      kind: "none",
      reason: "a latest with no earliest is unbounded to the left",
    })
  })

  it("reports no bound at all as none, not as invalid", () => {
    // The two are kept apart because the remedies differ: this one is "add a
    // bound", the other is "your query contradicts itself".
    assert.deepEqual(parseWindow("search index=x | stats count"), {
      kind: "none",
      reason: "no earliest/latest bound",
    })
  })

  it("refuses two earliest terms as ambiguous", () => {
    const parsed = parseWindow("search index=x earliest=-1d earliest=-2d")
    assert.equal(parsed.kind, "invalid")
    if (parsed.kind !== "invalid") return
    assert.match(parsed.reason, /ambiguous/)
  })

  it("refuses a mix of an absolute earliest with a relative latest", () => {
    const parsed = parseWindow(`search index=x earliest=${BOTS_EPOCH} latest=-1d`)
    assert.equal(parsed.kind, "invalid")
  })

  it("refuses earliest=now, which names a zero-width window at the present", () => {
    const parsed = parseWindow("search index=x earliest=now latest=now")
    assert.equal(parsed.kind, "invalid")
  })

  it("refuses ISO 8601 in SPL, with the measured reason", () => {
    // Measured: `Invalid value "2016-08-01T00:00:00.000+00:00" for time term
    // 'earliest'`. Splunk's SPL time parser does not accept it, so a contract
    // that accepted it would be naming instants the server cannot be given.
    const parsed = parseWindow('search index=x earliest="2016-08-01T00:00:00.000+00:00" latest="2016-08-01T01:00:00.000+00:00"')
    assert.equal(parsed.kind, "invalid")
    if (parsed.kind !== "invalid") return
    assert.match(parsed.reason, /ISO 8601/)
    assert.match(parsed.reason, /epoch seconds/)
  })

  it("refuses the timezone-naive MM/DD/YYYY form, which names a different instant per reader", () => {
    const parsed = parseWindow('search index=x earliest="08/01/2016:00:00:00" latest="08/01/2016:01:00:00"')
    assert.equal(parsed.kind, "invalid")
    if (parsed.kind !== "invalid") return
    assert.match(parsed.reason, /timezone-naive/)
  })

  it("refuses relative units it cannot resolve", () => {
    for (const term of ["-3mon", "-1y", "-1q", "-90"]) {
      const parsed = parseWindow(`search index=x earliest=${term}`)
      assert.equal(parsed.kind, "invalid", `${term} should not resolve`)
    }
  })

  it("refuses a snap-to term, whose instant depends on the reader's timezone", () => {
    const parsed = parseWindow("search index=x earliest=-90d@d latest=now")
    assert.equal(parsed.kind, "invalid")
    if (parsed.kind !== "invalid") return
    assert.match(parsed.reason, /timezone/)
  })

  it("refuses any subsearch, because a bound inside one cannot be proven from here", () => {
    // Fail-closed rather than a nested parser. Nothing in this repository
    // generates a subsearch, so the honest move is to say the bound is
    // unverifiable — not to assume the outer bound applies inside.
    const parsed = parseWindow("search index=x [ search index=y earliest=-1d | return host_name ] earliest=-1d")
    assert.equal(parsed.kind, "invalid")
    if (parsed.kind !== "invalid") return
    assert.match(parsed.reason, /subsearch/)
  })

  it("does not read a time term out of a quoted VALUE (D6)", () => {
    // The old guard regex scanned the whole SPL. A query hunting for the literal
    // text `earliest=-90d` in a field would have been read as a 90-day window.
    assert.deepEqual(parseWindow('search index=x process_command_line="earliest=-90d" earliest=-1d'), {
      kind: "relative",
      reachSeconds: DAY,
    })
  })
})

// ── resolution ──────────────────────────────────────────────────────────────

describe("resolveWindow", () => {
  it("REFUSES a relative term when the estate has its own anchor", () => {
    // `earliest=-30d` means "30 days before now" *to Splunk*. Resolving it against
    // an August-2016 anchor would record a window Splunk will not run: it runs the
    // term against wall-clock now. The recorded window and the executed one would
    // be a decade apart, and both would look reasonable. Fail-closed is the only
    // honest answer, and the remedy is to render the absolute pair.
    const refused = resolveWindow(
      { kind: "relative", reachSeconds: 3600 },
      "2016-08-01T01:00:00.000Z",
    )
    assert.ok(isRefusal(refused))
    if (!isRefusal(refused)) return
    assert.match(refused.refusal, /2016-08-01T01:00:00.000Z/)
    assert.match(refused.refusal, /absolute epoch pair/)
  })

  it("resolves a relative term against the wall clock only when there is no anchor", () => {
    const before = Math.floor(Date.now() / 1000)
    const resolved = resolveWindow({ kind: "relative", reachSeconds: 3600 }, undefined)
    const after = Math.floor(Date.now() / 1000)
    assert.ok(!isRefusal(resolved))
    if (isRefusal(resolved)) return
    assert.equal(resolved.widthSeconds, 3600)
    const latest = epochSecondsOf(resolved.latest)!
    assert.ok(latest >= before && latest <= after + 1, "latest should be now")
  })

  it("passes a closed absolute pair through unchanged", () => {
    const resolved = resolveWindow(
      { kind: "closed-absolute", earliest: "2016-08-01T00:00:00Z", latest: "2016-08-01T01:00:00Z" },
      "2016-08-29T05:59:00.000Z",
    )
    assert.ok(!isRefusal(resolved))
    if (isRefusal(resolved)) return
    assert.equal(resolved.earliest, "2016-08-01T00:00:00.000Z")
  })

  it("carries the parse refusal through, so the reason reaches the caller", () => {
    const refused = resolveWindow({ kind: "none", reason: "no earliest/latest bound" }, undefined)
    assert.ok(isRefusal(refused))
    if (!isRefusal(refused)) return
    assert.equal(refused.refusal, "no earliest/latest bound")
  })
})

// ── generation: a lookback the pipeline chose becomes a window ──────────────

describe("windowFromLookback", () => {
  /** The BOTSv1 domain, as `estateWindowFromExtent` would build it. */
  const BOTS_ESTATE = {
    estateWindow: { earliest: "2016-08-01T00:00:00.000Z", latest: "2016-08-29T05:59:00.000Z" },
  }

  it("anchors the window at the ESTATE's present, not at the wall clock", () => {
    // THE defect this whole contract exists to fix. The estate's present is
    // August 2016; the wall clock is not, and a window anchored to the wall clock
    // searches a decade of nothing while reporting a perfectly reasonable band.
    const window = windowFromLookback(3600, BOTS_ESTATE, BUDGET)
    assert.ok(!isRefusal(window))
    if (isRefusal(window)) return
    assert.equal(window.latest, "2016-08-29T05:59:00.000Z")
    assert.equal(window.earliest, "2016-08-29T04:59:00.000Z")
    assert.equal(window.widthSeconds, 3600)
  })

  it("clamps a 30-day repository default to the ceiling, at generation", () => {
    // The conflict register's defaults. They are not denied — the planner is not
    // a caller making a request, it is the pipeline sizing its own search — so the
    // window is narrowed before it exists.
    const window = windowFromLookback(30 * DAY, BOTS_ESTATE, BUDGET)
    assert.ok(!isRefusal(window))
    if (isRefusal(window)) return
    assert.equal(window.widthSeconds, MAX_SEARCH_WINDOW_SECONDS)
    // Ends where the domain ends, and reaches exactly seven days back from it.
    assert.equal(renderWindow(window), "earliest=1471845540 latest=1472450340")
    assert.equal(window.latest, "2016-08-29T05:59:00.000Z")
    assert.equal(window.earliest, "2016-08-22T05:59:00.000Z")
  })

  it("preserves a budget smaller than the ceiling", () => {
    const window = windowFromLookback(30 * DAY, BOTS_ESTATE, { ...BUDGET, maxLookbackSeconds: DAY })
    assert.ok(!isRefusal(window))
    if (isRefusal(window)) return
    assert.equal(window.widthSeconds, DAY)
  })

  it("produces a window that lies inside the estate domain it was anchored to", () => {
    // The property the domain exists for: a generated window is contained by the
    // domain by construction, because its end IS the domain's end.
    const domain = windowOf(BOTS_ESTATE.estateWindow.earliest, BOTS_ESTATE.estateWindow.latest)
    const window = windowFromLookback(7 * DAY, BOTS_ESTATE, BUDGET)
    assert.ok(!isRefusal(window))
    if (isRefusal(window)) return
    assert.ok(windowContains(domain, window))
  })

  it("falls back to the wall clock only when no domain is configured", () => {
    const before = Math.floor(Date.now() / 1000)
    const window = windowFromLookback(3600, {}, BUDGET)
    const after = Math.floor(Date.now() / 1000)
    assert.ok(!isRefusal(window))
    if (isRefusal(window)) return
    assert.equal(window.widthSeconds, 3600)
    const latest = epochSecondsOf(window.latest)!
    assert.ok(latest >= before && latest <= after + 1)
  })

  it("refuses an unreadable configured anchor rather than falling back silently", () => {
    // Falling back to the wall clock here would be the worst outcome: a typo in
    // configuration silently searching a different decade.
    const refused = windowFromLookback(3600, { estateWindow: { earliest: "x", latest: "whenever" } }, BUDGET)
    assert.ok(isRefusal(refused))
  })
})

// ── the ceiling, and the two other mechanisms ───────────────────────────────
describe("the ceiling", () => {
  it("is seven days, and is not any budget's value", () => {
    assert.equal(MAX_SEARCH_WINDOW_SECONDS, 604_800)
    assert.equal(MAX_SEARCH_WINDOW_SECONDS, 7 * DAY)
  })

  it("is the smaller of itself and the budget", () => {
    assert.equal(effectiveMaxSeconds(BUDGET), MAX_SEARCH_WINDOW_SECONDS)
    assert.equal(effectiveMaxSeconds({ ...BUDGET, maxLookbackSeconds: DAY }), DAY)
    // A budget LARGER than the ceiling does not raise it.
    assert.equal(effectiveMaxSeconds({ ...BUDGET, maxLookbackSeconds: 400 * DAY }), MAX_SEARCH_WINDOW_SECONDS)
  })

  it("clamps a repo default down to the ceiling, at generation time", () => {
    // The conflict register's 30-day defaults. They are not denied — the planner
    // never gets to state a window it cannot run — because the clamp happens
    // before a SearchWindow exists. That is generation, not rewrite.
    assert.equal(clampLookbackSeconds(30 * DAY, BUDGET), MAX_SEARCH_WINDOW_SECONDS)
  })

  it("preserves a budget smaller than the ceiling", () => {
    assert.equal(clampLookbackSeconds(3 * DAY, { ...BUDGET, maxLookbackSeconds: DAY }), DAY)
  })

  it("leaves an acceptable request alone", () => {
    assert.equal(clampLookbackSeconds(3600, BUDGET), 3600)
    assert.equal(clampLookbackSeconds(7 * DAY, BUDGET), 7 * DAY)
  })

  it("floors at one second rather than producing a window that matches nothing", () => {
    assert.equal(clampLookbackSeconds(0, BUDGET), 1)
    assert.equal(clampLookbackSeconds(-5, BUDGET), 1)
    assert.equal(clampLookbackSeconds(0.5, BUDGET), 1)
  })

  it("treats an unbounded request as the ceiling, not as zero", () => {
    assert.equal(clampLookbackSeconds(Number.POSITIVE_INFINITY, BUDGET), MAX_SEARCH_WINDOW_SECONDS)
  })
})

// ── rendering ───────────────────────────────────────────────────────────────

describe("renderWindow — the only way a window becomes SPL", () => {
  it("renders an absolute epoch pair, unquoted", () => {
    const window = windowOf("2016-08-01T00:00:00Z", "2016-08-01T01:00:00Z")
    // The load-bearing form. 1470009600/1470013200 was measured three ways —
    // in-SPL MM/DD/YYYY, in-SPL epoch, and job-param epoch — and all three
    // returned 35,540 events. Reproducing this pair offline means the format and
    // the arithmetic are pinned before the live count confirms them.
    assert.equal(renderWindow(window), "earliest=1470009600 latest=1470013200")
  })

  it("never emits latest=now, on any window it can be given", () => {
    // The single defect that anchored every composed window to wall-clock present
    // (D1). Absolute on both ends is what makes the guard's window check an
    // EQUALITY rather than a re-derivation of a relative form.
    const window = windowOf("2016-08-01T00:00:00Z", "2016-08-01T00:00:01Z")
    const rendered = renderWindow(window)
    assert.doesNotMatch(rendered, /now/)
    assert.doesNotMatch(rendered, /-\d+[smhdw]/)
    assert.deepEqual(Object.keys(window).sort(), ["earliest", "latest", "widthSeconds"])
  })
})

// ── relations ───────────────────────────────────────────────────────────────

describe("relations between windows", () => {
  const domain = windowOf("2016-08-01T00:00:00Z", "2016-08-29T05:59:00Z")

  it("contains a window inside it", () => {
    assert.ok(windowContains(domain, windowOf("2016-08-01T00:00:00Z", "2016-08-01T01:00:00Z")))
  })

  it("contains itself", () => {
    assert.ok(windowContains(domain, domain))
  })

  it("does not contain a window that starts before it", () => {
    assert.equal(windowContains(domain, windowOf("2016-07-01T00:00:00Z", "2016-08-01T01:00:00Z")), false)
  })

  it("does not contain a window that ends after it", () => {
    assert.equal(windowContains(domain, windowOf("2016-08-29T00:00:00Z", "2016-09-29T00:00:00Z")), false)
  })

  it("treats a shared exclusive end as not contained", () => {
    // Half-open: `[a, b)` does not contain `[b, c)` even though they touch.
    const other = windowOf("2016-08-01T01:00:00Z", "2016-08-01T02:00:00Z")
    assert.equal(windowContains(other, windowOf("2016-08-01T01:00:00Z", "2016-08-01T02:00:00Z")), true)
    assert.equal(
      windowContains(other, windowOf("2016-08-01T02:00:00Z", "2016-08-01T03:00:00Z")),
      false,
    )
  })

  it("reports intersection, which is a different and weaker claim than coverage", () => {
    // Intersecting says only "these share an instant". It never says "the search
    // saw all the data", and the provider must not report that it does.
    assert.ok(windowsIntersect(domain, windowOf("2016-08-29T00:00:00Z", "2016-09-29T00:00:00Z")))
    assert.equal(windowsIntersect(domain, windowOf("2016-09-01T00:00:00Z", "2016-09-02T00:00:00Z")), false)
  })

  it("treats touching intervals as not intersecting", () => {
    const a = windowOf("2016-08-01T00:00:00Z", "2016-08-01T01:00:00Z")
    const b = windowOf("2016-08-01T01:00:00Z", "2016-08-01T02:00:00Z")
    assert.equal(windowsIntersect(a, b), false)
  })
})

// ── the compatibility reader ────────────────────────────────────────────────

describe("extractLookbackSeconds — one reader, two callers", () => {
  it("reads a relative reach", () => {
    assert.equal(extractLookbackSeconds("search index=x earliest=-24h"), 24 * 3600)
    assert.equal(extractLookbackSeconds("search index=x earliest=-30d | stats count"), 30 * DAY)
    assert.equal(extractLookbackSeconds("search index=x earliest=-1w"), 7 * DAY)
  })

  it("says undefined for a query with no time term", () => {
    // §26 B depends on this: a query with no time term genuinely has no bound,
    // and neither the guard nor the fake provider may substitute a default one.
    assert.equal(extractLookbackSeconds("search index=x | stats count"), undefined)
  })

  it("flattens a closed absolute pair and a refusal alike into undefined", () => {
    // Deliberate, and documented on the function: this reader answers the REACH
    // question only. The guard reads `parseWindow` directly where the difference
    // between "did not say" and "said something contradictory" changes the remedy.
    assert.equal(
      extractLookbackSeconds(`search index=x earliest=${BOTS_EPOCH} latest=${BOTS_EPOCH_PLUS_HOUR}`),
      undefined,
    )
    assert.equal(extractLookbackSeconds("search index=x earliest=-30d latest=-29d"), undefined)
    assert.equal(extractLookbackSeconds("search index=x earliest=-90d@d latest=now"), undefined)
  })

  it("does not read a time term out of a quoted value", () => {
    assert.equal(extractLookbackSeconds('search index=x process_command_line="earliest=-90d"'), undefined)
  })
})
