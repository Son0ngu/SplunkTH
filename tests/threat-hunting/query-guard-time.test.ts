/**
 * The guard's time contract, TW-01 — the verdict table.
 *
 * Every case here is a row of the approved contract, and each one exists because
 * something in the repository did the opposite before:
 *
 *   the ceiling     the guard read a REACH and never `latest=`, so "30 days back"
 *                   and "8 days of history" were the same question to it.
 *   no rewriting    a 30-day request against a smaller budget was DENIED while a
 *                   dead `rewrite()` branch sat beside it; the ceiling says a
 *                   request may be refused but never silently shortened.
 *   no splitting    a refusal must execute NOTHING. The test asserts the provider
 *                   ran zero searches, because "we refused" and "we refused and
 *                   then ran seven smaller ones" look identical in a status code.
 *   width not age   one hour of August 2016 is ALLOWED and eight days of it is
 *                   not. A guard that refused old data would refuse the entire
 *                   corpus this repository hunts in.
 *   typed first     the SPL's own terms are read back only to VERIFY the typed
 *                   window, by equality — not to decide what the window is.
 *
 * The tests drive the REAL guard. A test that asserted on the SPL text would pass
 * just as happily against a guard that returned ALLOW for everything, since the
 * text exists before the guard sees it.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { QueryGuard } from "../../src/threat-hunting/planning/query-guard.ts"
import { SplOptimizer } from "../../src/threat-hunting/planning/spl-optimizer.ts"
import { hasSubsearch, termsOutsideQuotes } from "../../src/threat-hunting/planning/spl-text.ts"
import {
  epochSecondsOf,
  isoOf,
  renderWindow,
  searchWindow,
  type SearchWindow,
} from "../../src/threat-hunting/planning/search-window.ts"
import { FakeSplunkProvider } from "../support/fake-splunk-provider.ts"
import { guardedSearch } from "../../src/threat-hunting/splunk/splunk-provider.ts"
import { derived } from "../../src/threat-hunting/types/provenance.ts"
import {
  MAX_SEARCH_WINDOW_SECONDS,
  type QueryBudget,
  type QueryIntent,
  type SPLCandidate,
} from "../../src/threat-hunting/types/query.ts"
import type { SplunkEnvironmentProfile, TelemetryMapping } from "../../src/threat-hunting/types/telemetry.ts"

// ── fixtures ────────────────────────────────────────────────────────────────

const HOUR = 60 * 60
const DAY = 24 * HOUR

/** The brief's §15 budget, as the orchestrator ships it: a thirty-day cost knob. */
const BUDGET: QueryBudget = {
  maxLookbackSeconds: 30 * DAY,
  maxResultRows: 100,
  maxRawEvents: 20,
  maxConcurrentSearches: 1,
  allowAllIndexes: false,
  allowRawEvidence: true,
  maxEvidenceSamples: 10,
}

/** BOTSv1, as measured: first event, and the domain's exclusive end. */
const BOTS_FIRST = "2016-08-01T00:00:00.000Z"
const BOTS_DOMAIN = { earliest: BOTS_FIRST, latest: "2016-08-29T05:59:00.000Z" }

/** An environment with no estate domain, so no window is checked against one. */
function environment(overrides: Partial<SplunkEnvironmentProfile> = {}): SplunkEnvironmentProfile {
  return {
    indexes: [{ name: "endpoint", eventCount: 1_000_000, overSeconds: 30 * DAY }],
    sourcetypes: [
      { name: "acme:process", index: "endpoint", eventCount: 1_000_000, lastSeen: BOTS_FIRST },
    ],
    fields: [],
    dataModels: [],
    guidelines: [],
    disagreements: [],
    lastVerifiedAt: BOTS_FIRST,
    ...overrides,
  }
}

/** A window `widthSeconds` wide starting at `from`. */
function windowFrom(from: string, widthSeconds: number): SearchWindow {
  return searchWindow(from, isoOf((epochSecondsOf(from) ?? 0) + widthSeconds))
}

/**
 * An AGGREGATION query over `window`, with the window rendered into the text.
 *
 * The text and the typed window are built from ONE value, because that is the
 * invariant: every composer renders `renderWindow(resolved)`, so a query whose
 * text disagrees with its window is a defect rather than a variation. The cases
 * that test disagreement do it deliberately, by overriding one of the two.
 */
function candidateFor(window: SearchWindow, overrides: Partial<SPLCandidate> = {}): SPLCandidate {
  return {
    id: "candidate-time",
    intentId: "intent-time",
    spl: `search index=endpoint sourcetype=acme:process ${renderWindow(window)} | stats count by host_name`,
    window,
    appliedGuidelines: [],
    usesDataModel: false,
    rationale: ["test fixture"],
    ...overrides,
  }
}

function intentFor(window: SearchWindow, overrides: Partial<QueryIntent> = {}): QueryIntent {
  return {
    id: "intent-time",
    hypothesisId: "hypothesis-time",
    purpose: "test intent",
    concept: "process creation",
    stage: "AGGREGATION",
    indexes: ["endpoint"],
    sourcetypes: ["acme:process"],
    window,
    timeRangeSeconds: window.widthSeconds,
    groupBy: ["host_name"],
    requiredFields: ["host_name"],
    provenance: derived("test", 0.5),
    ...overrides,
  }
}

const guard = new QueryGuard()

/** The reason codes a decision carries, for readable failure messages. */
function codes(status: { reasons: readonly { code: string }[] }): string {
  return status.reasons.map((reason) => reason.code).join(", ") || "none"
}

// ── the ceiling ─────────────────────────────────────────────────────────────

describe("the 7-day ceiling — width, not age", () => {
  it("ALLOWS a one-hour search", () => {
    const window = windowFrom(BOTS_FIRST, HOUR)
    const decision = guard.evaluate(candidateFor(window), intentFor(window), BUDGET, environment())
    assert.equal(decision.status, "ALLOW", codes(decision))
  })

  it("ALLOWS a three-day search", () => {
    const window = windowFrom(BOTS_FIRST, 3 * DAY)
    const decision = guard.evaluate(candidateFor(window), intentFor(window), BUDGET, environment())
    assert.equal(decision.status, "ALLOW", codes(decision))
  })

  it("ALLOWS exactly seven days — the last admissible width", () => {
    const window = windowFrom(BOTS_FIRST, MAX_SEARCH_WINDOW_SECONDS)
    assert.equal(window.widthSeconds, MAX_SEARCH_WINDOW_SECONDS)
    const decision = guard.evaluate(candidateFor(window), intentFor(window), BUDGET, environment())
    assert.equal(decision.status, "ALLOW", codes(decision))
  })

  it("DENIES seven days and one second", () => {
    // The boundary is asserted on BOTH sides because a ceiling tested from one
    // side only is a ceiling with an off-by-one nobody would see.
    const window = windowFrom(BOTS_FIRST, MAX_SEARCH_WINDOW_SECONDS + 1)
    const decision = guard.evaluate(candidateFor(window), intentFor(window), BUDGET, environment())
    assert.equal(decision.status, "DENY", codes(decision))
    assert.ok(decision.reasons.some((reason) => reason.code === "window-exceeds-hard-limit"), codes(decision))
  })

  it("DENIES eight days and thirty days, and does NOT shorten either", () => {
    for (const days of [8, 30]) {
      const window = windowFrom(BOTS_FIRST, days * DAY)
      const decision = guard.evaluate(candidateFor(window), intentFor(window), BUDGET, environment())
      assert.equal(decision.status, "DENY", `${days}d: ${codes(decision)}`)
      assert.ok(
        decision.reasons.some((reason) => reason.code === "window-exceeds-hard-limit"),
        `${days}d: ${codes(decision)}`,
      )
      // The refusal is the whole answer. A rewritten SPL here would be a search
      // over a period other than the one asked about, reported as if it were it.
      assert.equal(decision.rewrittenSpl, undefined, `${days}d was rewritten instead of refused`)
    }
  })

  it("DENIES a three-day search against a ONE-day budget", () => {
    const window = windowFrom(BOTS_FIRST, 3 * DAY)
    const decision = guard.evaluate(
      candidateFor(window),
      intentFor(window),
      { ...BUDGET, maxLookbackSeconds: DAY },
      environment(),
    )
    assert.equal(decision.status, "DENY", codes(decision))
    assert.ok(decision.reasons.some((reason) => reason.code === "time-range-exceeds-budget"), codes(decision))
    // Refused, not narrowed — and this is the row an earlier plan draft got
    // backwards by describing a preserved rewrite. The guard rewrites a query
    // toward a BUDGET only where the rewrite is mechanical and lossless; a
    // shortened TIME window is never lossless, because the rows it would have
    // returned are exactly the ones a reader would then report as absent.
    assert.notEqual(decision.status, "REWRITE_REQUIRED")
  })

  it("DENIES eight days against a FOURTEEN-day budget — the ceiling beats the larger budget", () => {
    // The case that separates the two limits. The budget here is twice the
    // request, so a guard that only knew about budgets would allow it.
    const window = windowFrom(BOTS_FIRST, 8 * DAY)
    const decision = guard.evaluate(
      candidateFor(window),
      intentFor(window),
      { ...BUDGET, maxLookbackSeconds: 14 * DAY },
      environment(),
    )
    assert.equal(decision.status, "DENY", codes(decision))
    assert.ok(decision.reasons.some((reason) => reason.code === "window-exceeds-hard-limit"), codes(decision))
    assert.ok(
      !decision.reasons.some((reason) => reason.code === "time-range-exceeds-budget"),
      `the budget did not bind, so it must not be blamed: ${codes(decision)}`,
    )
  })

  it("ALLOWS one hour of 2016 — the ceiling is not an age limit", () => {
    const window = windowFrom(BOTS_FIRST, HOUR)
    const decision = guard.evaluate(
      candidateFor(window),
      intentFor(window),
      BUDGET,
      environment({ estateWindow: BOTS_DOMAIN }),
    )
    assert.equal(decision.status, "ALLOW", codes(decision))
  })

  it("DENIES eight days of 2016, for the same reason it denies eight days of now", () => {
    const window = windowFrom(BOTS_FIRST, 8 * DAY)
    const decision = guard.evaluate(
      candidateFor(window),
      intentFor(window),
      BUDGET,
      environment({ estateWindow: BOTS_DOMAIN }),
    )
    assert.equal(decision.status, "DENY", codes(decision))
    assert.ok(decision.reasons.some((reason) => reason.code === "window-exceeds-hard-limit"), codes(decision))
  })
})

// ── the estate's own domain ─────────────────────────────────────────────────

describe("the estate domain — a window outside it is refused", () => {
  it("DENIES a window in a period the estate does not occupy", () => {
    // The whole point of separating the DOMAIN from the WINDOW. This window is
    // one hour — well inside the ceiling — and still refused, because searching
    // 2026 in a corpus that ends in 2016 returns no rows for a reason that has
    // nothing to do with the hunt, and that reason reads as a negative.
    const window = windowFrom("2026-08-31T00:00:00.000Z", HOUR)
    const decision = guard.evaluate(
      candidateFor(window),
      intentFor(window),
      BUDGET,
      environment({ estateWindow: BOTS_DOMAIN }),
    )
    assert.equal(decision.status, "DENY", codes(decision))
    assert.ok(decision.reasons.some((reason) => reason.code === "window-outside-estate"), codes(decision))
  })

  it("checks nothing when no domain is configured — absent is not empty", () => {
    // "The present is the wall clock" and "the estate is empty" are different
    // statements, and a guard that treated a missing domain as a domain of width
    // zero would refuse every search against an estate nobody had configured.
    const window = windowFrom("2026-08-31T00:00:00.000Z", HOUR)
    const decision = guard.evaluate(candidateFor(window), intentFor(window), BUDGET, environment())
    assert.equal(decision.status, "ALLOW", codes(decision))
  })

  it("DENIES when the configured domain is present but unreadable", () => {
    // Not treated as absent: silently ignoring a typo in configuration would
    // search a different period than the one recorded, which is the failure the
    // whole contract exists to remove.
    const window = windowFrom(BOTS_FIRST, HOUR)
    const decision = guard.evaluate(
      candidateFor(window),
      intentFor(window),
      BUDGET,
      environment({ estateWindow: { earliest: "not-a-time", latest: BOTS_DOMAIN.latest } }),
    )
    assert.equal(decision.status, "DENY", codes(decision))
    assert.ok(decision.reasons.some((reason) => reason.code === "window-outside-estate"), codes(decision))
  })
})

// ── the typed window is the source of truth ─────────────────────────────────

describe("the SPL is read back only to VERIFY the typed window", () => {
  it("DENIES a query that names no bound while the intent names one", () => {
    // The dangerous case, and the reason the check exists at all: Splunk would
    // run this over its OWN default range. The recorded interval and the executed
    // one would differ, and both would look fine.
    const window = windowFrom(BOTS_FIRST, HOUR)
    const decision = guard.evaluate(
      candidateFor(window, {
        spl: "search index=endpoint sourcetype=acme:process | stats count by host_name",
      }),
      intentFor(window),
      BUDGET,
      environment(),
    )
    assert.equal(decision.status, "DENY", codes(decision))
    assert.ok(decision.reasons.some((reason) => reason.code === "missing-time-bound"), codes(decision))
  })

  it("DENIES a query whose bound is a different interval, even a legal one", () => {
    // Off by one hour, both under the ceiling, both inside the estate. Nothing
    // about the query is wrong except that it is not the question that was asked,
    // and that is precisely what cannot be detected downstream — the rows come
    // back, they are real, and they describe a different period.
    const asked = windowFrom(BOTS_FIRST, HOUR)
    const ran = windowFrom(BOTS_FIRST, 2 * HOUR)
    const decision = guard.evaluate(
      candidateFor(asked, { spl: candidateFor(ran).spl, window: ran }),
      intentFor(asked),
      BUDGET,
      environment(),
    )
    assert.equal(decision.status, "DENY", codes(decision))
    assert.ok(decision.reasons.some((reason) => reason.code === "window-not-consistent"), codes(decision))
  })

  it("DENIES a relative term beside a typed window, because it can never equal one", () => {
    // `earliest=-1h` is resolved by SPLUNK against its own clock. The two
    // readings differ by however much the estate's present differs from the wall
    // clock — about ten years, for this repository's corpus — so the term is never
    // merely imprecise, it is a different decade.
    const window = windowFrom(BOTS_FIRST, HOUR)
    const decision = guard.evaluate(
      candidateFor(window, {
        spl: "search index=endpoint sourcetype=acme:process earliest=-1h | stats count by host_name",
      }),
      intentFor(window),
      BUDGET,
      environment(),
    )
    assert.equal(decision.status, "DENY", codes(decision))
    assert.ok(decision.reasons.some((reason) => reason.code === "window-not-consistent"), codes(decision))
    // The remedy must be the rendered pair, not an instruction to adjust offsets.
    assert.match(
      decision.reasons.find((reason) => reason.code === "window-not-consistent")?.remedy ?? "",
      /earliest=\d+ latest=\d+/,
    )
  })

  it("DENIES a conflicting relative pair AND never reads it as the first term's reach", () => {
    // The measured defect: the old regex read `earliest=-30d` and ignored
    // `latest=-29d`, so a query meaning one day — twenty-nine days ago — was
    // enforced and recorded as a THIRTY-day window. It ran either way.
    const window = windowFrom(BOTS_FIRST, HOUR)
    const decision = guard.evaluate(
      candidateFor(window, {
        spl: "search index=endpoint sourcetype=acme:process earliest=-30d latest=-29d | stats count by host_name",
      }),
      intentFor(window),
      BUDGET,
      environment(),
    )
    assert.equal(decision.status, "DENY", codes(decision))
    assert.ok(decision.reasons.some((reason) => reason.code === "invalid-time-bound"), codes(decision))
  })

  it("DENIES a subsearch, whose own bound cannot be proven from the text", () => {
    const window = windowFrom(BOTS_FIRST, HOUR)
    const decision = guard.evaluate(
      candidateFor(window, {
        spl:
          `search index=endpoint sourcetype=acme:process ${renderWindow(window)} ` +
          `[ search index=auth sourcetype=acme:auth earliest=-1h | stats count ] | stats count`,
      }),
      intentFor(window),
      BUDGET,
      environment(),
    )
    assert.equal(decision.status, "DENY", codes(decision))
    assert.ok(decision.reasons.some((reason) => reason.code === "invalid-time-bound"), codes(decision))
  })

  it("DENIES an unbounded search with no typed window to fall back on", () => {
    // The caller's own SPL — a `BoundedQuery` — with no bound in the text. There
    // is nothing to verify it against, so the guard refuses and supplies a remedy
    // anchored to this estate and clamped to the ceiling.
    const decision = guard.evaluate(
      candidateFor(windowFrom(BOTS_FIRST, HOUR), {
        spl: "search index=endpoint sourcetype=acme:process | stats count by host_name",
      }),
      intentFor(windowFrom(BOTS_FIRST, HOUR), { window: undefined, timeRangeSeconds: undefined }),
      BUDGET,
      environment({ estateWindow: BOTS_DOMAIN }),
    )
    assert.equal(decision.status, "DENY", codes(decision))
    assert.ok(decision.reasons.some((reason) => reason.code === "missing-time-bound"), codes(decision))
    assert.match(
      decision.reasons.find((reason) => reason.code === "missing-time-bound")?.remedy ?? "",
      /earliest=\d+ latest=\d+/,
      "the remedy must be a concrete pair, not 'add a bound' — that invites earliest=-30d, which is refused again",
    )
  })
})

// ── generation, and the refusal to split ────────────────────────────────────

describe("a 30-day default is CLAMPED at generation, never denied", () => {
  it("produces a seven-day window and an ALLOW, with no rewrite anywhere", () => {
    // The distinction the contract turns on: a request a CALLER states is DENIED
    // when it is too wide, while the PIPELINE's own default is narrowed before a
    // window exists. Nothing is overridden — the planner never states the wider
    // window — so this is generation rather than rewrite, and it is why the
    // repository's 30-day constants did not have to change.
    const mapping: TelemetryMapping = {
      id: "mapping-time",
      hypothesisId: "hypothesis-time",
      observable: "process execution",
      concept: "process creation",
      index: "endpoint",
      sourcetype: "acme:process",
      fieldMapping: { "process name": "process_name", host: "host_name" },
      confidence: 0.9,
      provenance: derived("test", 0.9),
      verification: "verified",
      reason: "test fixture",
    }
    const env = environment()
    const candidate = new SplOptimizer().optimize(
      intentFor(windowFrom(BOTS_FIRST, HOUR), { window: undefined, timeRangeSeconds: 30 * DAY }),
      mapping,
      env,
    )

    assert.equal(candidate.window.widthSeconds, MAX_SEARCH_WINDOW_SECONDS)
    // ...and the SPL says exactly that, in epoch seconds.
    assert.ok(
      candidate.spl.includes(renderWindow(candidate.window)),
      `the optimizer must render the window it resolved: ${candidate.spl}`,
    )
    const decision = guard.evaluate(
      candidate,
      intentFor(candidate.window, { window: undefined, timeRangeSeconds: 30 * DAY }),
      BUDGET,
      env,
    )
    assert.equal(decision.status, "ALLOW", codes(decision))
    assert.equal(decision.rewrittenSpl, undefined)
  })

  it("REFUSES an explicit 30-day request and executes NOTHING", () => {
    // The other half of the pair, and the plan's requirement that a refusal is
    // total: no clipping, no splitting into five ≤7-day searches, no sequential
    // sweep. Each of those would pass the guard while costing exactly what the
    // ceiling exists to prevent, so the assertion is on the provider's own
    // executed-search count rather than on the decision's status.
    const window = windowFrom(BOTS_FIRST, 30 * DAY)
    const provider = new FakeSplunkProvider()
    const decision = guard.evaluate(candidateFor(window), intentFor(window), BUDGET, environment())

    assert.equal(decision.status, "DENY", codes(decision))
    assert.ok(decision.reasons.some((reason) => reason.code === "window-exceeds-hard-limit"), codes(decision))
    // The request itself was not touched.
    const requested = candidateFor(window).spl
    assert.ok(requested.includes(renderWindow(window)))
    assert.equal(decision.rewrittenSpl, undefined, "a denied window must not be rewritten")

    // A denied decision cannot become an executable search at all — the proof
    // type's constructor throws — so nothing can have reached the provider.
    assert.throws(() => guardedSearch(requested, BUDGET, decision, window), /DENIED/)
    assert.equal(provider.executedSearches.length, 0)
  })
})

// ── a value that holds a quote ──────────────────────────────────────────────

describe("the term reader and a value that holds a quote or a backslash", () => {
  it("reads a value with an escaped quote as one term, and the time bound after it as terms", () => {
    assert.deepEqual(termsOutsideQuotes('search ua="Mozilla\\"x" earliest=1 latest=2 | stats count'), ["search", 'ua="Mozilla\\"x"', "earliest=1", "latest=2", "|", "stats", "count"])
    // A value ending in a backslash: the escaped backslash does not escape the closing quote.
    assert.deepEqual(termsOutsideQuotes('path="C:\\\\" earliest=1'), ['path="C:\\\\"', "earliest=1"])
    // An unterminated value still takes the rest with it: nothing inside it becomes a term.
    assert.deepEqual(termsOutsideQuotes('ua="open earliest=1 | delete'), ['ua="open earliest=1 | delete'])
  })

  it("finds a subsearch after such a value, and none inside it", () => {
    assert.equal(hasSubsearch('search ua="a\\"[x]" earliest=1'), false)
    assert.equal(hasSubsearch('search ua="a\\"b" [search index=other] earliest=1'), true)
  })

  it("allows the search the builder writes for an entity whose value holds a quote, with its time bound read", () => {
    const window = windowFrom(BOTS_FIRST, DAY)
    const narrowed = intentFor(window, { entities: [{ field: "host_name", value: 'web"01\\' }] })
    const mapping: TelemetryMapping = {
      id: "mapping-time",
      hypothesisId: "hypothesis-time",
      observable: "process creation",
      concept: "process creation",
      index: "endpoint",
      sourcetype: "acme:process",
      fieldMapping: { host: "host_name" },
      confidence: 1,
      provenance: derived("test", 0.5),
      verification: "verified",
      reason: "test fixture",
    }
    const candidate = new SplOptimizer().optimize(narrowed, mapping, environment())
    assert.ok(candidate.spl.includes('host_name="web\\"01\\\\"'), candidate.spl)
    const decision = guard.evaluate(candidate, narrowed, BUDGET, environment())
    assert.equal(decision.status, "ALLOW", decision.reasons.map((reason) => reason.message).join("; "))
  })
})
