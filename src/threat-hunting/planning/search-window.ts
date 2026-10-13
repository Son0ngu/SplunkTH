/**
 * THE TIME CONTRACT — TW-01.
 *
 * A search must have a time. This module is where "a time" is defined, resolved
 * and rendered, so that no other file has to decide what that means.
 *
 * ── WHAT WAS MEASURED, NOT ASSUMED ──────────────────────────────────────────
 *
 * Every rule here was established against the live server rather than read out
 * of documentation, because the documentation's shape and the server's behaviour
 * turned out to differ in ways that produced a wrong diagnosis once already.
 *
 *   in-SPL `earliest="2016-08-01T00:00:00"`  -> REJECTED
 *       `Invalid value "..." for time term 'earliest'`
 *   in-SPL `earliest=1470009600`             -> accepted, 35,540 events
 *   in-SPL `earliest="08/01/2016:00:00:00"`  -> accepted, same 35,540
 *   job param `earliest_time: 1470009600`    -> accepted, same 35,540
 *   job param `earliest_time: "08/01/2016…"` -> REJECTED
 *
 * So: **epoch is the form that works everywhere**, ISO is the form that works
 * nowhere in SPL, and the two absolute spellings that do work are not
 * interchangeable between SPL and the job parameters.
 *
 * ── WHICH OF THE TWO WINS, WHEN THEY DISAGREE ───────────────────────────────
 *
 * The in-SPL term. Measured with a deliberate conflict: the same 2016 window
 * sent alongside `earliest_time: "-24h"` returned the identical 35,540, so the
 * job parameter did not narrow it. This is worth stating because the opposite
 * was believed here and reported as the cause of a real bug — it was not the
 * cause, and the evidence that refuted it is one experiment wide.
 *
 * The trap that produced the wrong reading: the server echoes `Time: -24h → now`
 * **regardless of the SPL it ran**. That line reports the job parameter, not the
 * executed window, and a query genuinely scanning August 2016 prints it. It is
 * never evidence (D5).
 *
 * ── THE INTERVAL IS HALF-OPEN ───────────────────────────────────────────────
 *
 * `[earliest, latest)`. `latest` is EXCLUSIVE. Measured: `earliest == latest`
 * returns 0, and `[X, X+1)` returns the events in that one second.
 *
 * This has a consequence that is easy to get wrong by exactly one second: the
 * last event in an estate sits AT an instant, so a window that is meant to
 * include it must END one second after it. `estateWindowFromExtent` exists for
 * that arithmetic and nothing else.
 *
 * ── THE TWO WINDOWS ARE NOT THE SAME KIND OF THING ──────────────────────────
 *
 *   EstateWindow — the time DOMAIN an estate occupies. May span years. It is
 *                  configuration, it is authoritative, and it is NEVER sent to
 *                  Splunk and never handed to a composer. Its only job is to say
 *                  what "here" means and to bound what may be asked.
 *   SearchWindow — ONE query's interval. Always bounded, never wider than the
 *                  ceiling, always inside the estate. This is what executes.
 *
 * Collapsing them is the mistake that produced `latest=now`: a domain that
 * happens to end at the present got used as if it were a query, and every search
 * composed from it inherited wall-clock 2026 while the estate was 2016.
 *
 * ── WHY THE CEILING IS NOT A BUDGET ─────────────────────────────────────────
 *
 * `budget.maxLookbackSeconds` is an operator's statement about cost, and the
 * guard may satisfy it mechanically by narrowing a query — that is what a budget
 * is for. `MAX_SEARCH_WINDOW_SECONDS` is a policy limit, and narrowing a query
 * to satisfy it would be the guard inventing a question the caller did not ask.
 * So the guard REWRITES toward a budget and DENIES against the ceiling.
 */

import type {
  ParsedWindow,
  QueryBudget,
  SearchWindow,
  WindowRefusal,
} from "../types/query.ts"
import { MAX_SEARCH_WINDOW_SECONDS } from "../types/query.ts"
import { bareTerm, hasSubsearch, termsOutsideQuotes } from "./spl-text.ts"

/**
 * The vocabulary — `SearchWindow`, `ParsedWindow`, `WindowRefusal` and the
 * ceiling itself — is declared in `types/query.ts` and re-exported here.
 *
 * It lives there because `QueryIntent` carries a window, and a domain type that
 * imported the module implementing it would make `types/` depend on `planning/`
 * while `planning/` already depends on `types/`. The ceiling sits beside it for
 * the same reason `STAGE_COST` does: it is a fact the whole pipeline states, not
 * a detail of one algorithm.
 */
export type { ParsedWindow, SearchWindow, WindowRefusal }
export { MAX_SEARCH_WINDOW_SECONDS }

/** Scale for Splunk's relative time units. Mirrors the guard's historical set. */
const RELATIVE_SCALE: Readonly<Record<string, number>> = {
  s: 1,
  m: 60,
  h: 3600,
  d: 86400,
  w: 604800,
}

// ── instants ────────────────────────────────────────────────────────────────

/**
 * Normalise an instant to something `Date.parse` reads strictly.
 *
 * `list_indexes` emits `2016-08-01T00:00:00+0000`. The `+0000` spelling is a
 * valid ISO 8601 *basic* offset but not a valid RFC 3339 one, and `Date.parse`
 * is specified against the latter — engines accept it today, which is exactly
 * why this is normalised rather than relied upon.
 */
export function normaliseInstant(instant: string): string {
  return instant.replace(/([+-]\d{2})(\d{2})$/, "$1:$2")
}

/** The epoch SECONDS of an ISO instant, or `undefined` if it is not one. */
export function epochSecondsOf(instant: string): number | undefined {
  const parsed = Date.parse(normaliseInstant(instant))
  if (Number.isNaN(parsed)) return undefined
  return Math.floor(parsed / 1000)
}

/** An ISO 8601 UTC instant from epoch seconds. The inverse of `epochSecondsOf`. */
export function isoOf(epochSeconds: number): string {
  return new Date(epochSeconds * 1000).toISOString()
}

/**
 * THE clock read. The only `Date.now()` in the query path.
 *
 * Private on purpose. `now` entering a search in more than one place is how a
 * window ends up with an `earliest` from one instant and a `latest` from another,
 * which reads as a plausible window and is not one. Every path that needs the
 * present — resolving a foreign relative term, sizing a generated lookback — comes
 * through here.
 */
function nowInstant(): string {
  return isoOf(Math.floor(Date.now() / 1000))
}

// ── construction ────────────────────────────────────────────────────────────

/**
 * Build a window from two instants, or say why it is not one.
 *
 * Total rather than throwing, because its callers are reading values that came
 * from configuration or from a request — input a person typed — and a refusal
 * they can report is worth more than an exception they must catch.
 */
export function trySearchWindow(earliest: string, latest: string): SearchWindow | WindowRefusal {
  const from = epochSecondsOf(earliest)
  const to = epochSecondsOf(latest)
  if (from === undefined) return { refusal: `earliest ${JSON.stringify(earliest)} is not a readable instant` }
  if (to === undefined) return { refusal: `latest ${JSON.stringify(latest)} is not a readable instant` }
  if (to <= from) {
    return {
      refusal:
        `latest (${latest}) is not after earliest (${earliest}); the interval is half-open, ` +
        `so a zero-width window matches nothing by construction`,
    }
  }
  return { earliest: isoOf(from), latest: isoOf(to), widthSeconds: to - from }
}

/**
 * Build a window from two instants, for callers that have already validated.
 *
 * Throws where `trySearchWindow` refuses. Used by the composers, which construct
 * windows from a resolved `SearchWindow` rather than from raw input — an
 * unreadable instant there is a defect in this repository, not in a request.
 */
export function searchWindow(earliest: string, latest: string): SearchWindow {
  const built = trySearchWindow(earliest, latest)
  if ("refusal" in built) throw new RangeError(`not a search window: ${built.refusal}`)
  return built
}

/** Whether a construction attempt refused. The type guard for `WindowRefusal`. */
export function isRefusal(value: SearchWindow | WindowRefusal): value is WindowRefusal {
  return "refusal" in value
}

/**
 * The estate DOMAIN from an observed extent, correcting the half-open boundary.
 *
 * `list_indexes` reports the timestamp of the LAST EVENT — an inclusive instant.
 * A `SearchWindow` is exclusive. Taking the reported instant directly would
 * therefore exclude the final second of the estate, which is the silent
 * truncation this whole module exists to prevent, arriving through the one door
 * nobody watches: the boundary arithmetic.
 *
 *     observed last event  2016-08-29T05:58:59Z
 *     domain latest        2016-08-29T05:59:00Z   <- includes that second
 */
export function estateWindowFromExtent(
  earliest: string,
  latest: string,
): SearchWindow | WindowRefusal {
  const to = epochSecondsOf(latest)
  if (to === undefined) return { refusal: `latest ${JSON.stringify(latest)} is not a readable instant` }
  return trySearchWindow(earliest, isoOf(to + 1))
}

/**
 * The instant "now" means in this estate — the ONE anchor every window is
 * resolved against.
 *
 * A thin read, not a derivation: the anchor IS `estateWindow.latest`, because a
 * domain's end is where the present is. There is deliberately no `asOf` field
 * beside it on the profile — a field that is by construction equal to another
 * field on the same object is a second source of truth waiting to drift, and
 * this function is the one place that reads the first one.
 *
 * `undefined` means the wall clock is the present, which is the honest reading
 * for an estate being searched as it is lived in. That is why this returns
 * `undefined` rather than `new Date().toISOString()`: the caller
 * (`resolveWindow`) reads the clock once, at the moment it resolves, and a
 * helper that stamped a time at some earlier point would be a second clock.
 *
 * STRUCTURALLY TYPED on purpose. It needs exactly one optional field, and
 * naming `SplunkEnvironmentProfile` would make `planning/` import
 * `types/telemetry.ts` to read a string that a test fixture, a stub or a
 * partially-built profile can equally well supply.
 */
export function estateAnchor(profile: {
  estateWindow?: { readonly latest: string }
}): string | undefined {
  const latest = profile.estateWindow?.latest
  return latest === undefined ? undefined : normaliseInstant(latest)
}

/**
 * The estate domain a PROFILE should carry, given the provider that read it.
 *
 * The provider is the component that saw the index extents, so it is the one
 * that states the domain — and this helper exists because THREE places build a
 * `SplunkEnvironmentProfile` (the orchestrator, the hunt controller, and the CLI
 * tool wiring) and each one deciding separately whether to keep the field is
 * exactly how it gets dropped. The failure is invisible when it happens: a
 * profile with no domain resolves every window against the wall clock, which is
 * a search of a period the estate may not occupy, and the result reads as a
 * quiet estate rather than as a mis-anchored one. That is the defect TW-01
 * removes, and it would have returned through the profile builder.
 *
 * Returns `{}` — the field ABSENT rather than empty — when the provider declares
 * no domain. Absent means "the present is the wall clock", which is the honest
 * reading for an estate being searched as it is lived in; an empty object would
 * be a domain with no bounds.
 *
 * Returned as a spreadable partial rather than a value so each site writes
 * `...estateWindowField(provider)` in one line and cannot forget the guard.
 */
export function estateWindowField(provider: {
  estateWindow?: { readonly earliest: string; readonly latest: string }
}): { estateWindow?: { earliest: string; latest: string } } {
  const declared = provider.estateWindow
  if (declared === undefined) return {}
  return { estateWindow: { earliest: declared.earliest, latest: declared.latest } }
}

// ── reading time out of SPL ─────────────────────────────────────────────────

type TimeValue =
  | { kind: "relative"; seconds: number }
  | { kind: "now" }
  | { kind: "epoch"; seconds: number }
  | { kind: "unsupported"; reason: string }

/** Strip one layer of matching quotes, leaving anything else alone. */
function unquote(value: string): string {
  const first = value[0]
  const last = value[value.length - 1]
  if (value.length >= 2 && (first === '"' || first === "'") && last === first) {
    return value.slice(1, -1)
  }
  return value
}

function classifyValue(value: string): TimeValue {
  if (value === "now") return { kind: "now" }

  const relative = /^-(\d+)([smhdw])$/.exec(value)
  if (relative !== null) {
    const amount = Number(relative[1])
    const factor = RELATIVE_SCALE[relative[2] ?? ""]
    if (factor === undefined || !Number.isFinite(amount)) {
      return { kind: "unsupported", reason: `unreadable relative term ${JSON.stringify(value)}` }
    }
    return { kind: "relative", seconds: amount * factor }
  }

  // Bare digits are epoch seconds — the one absolute form that works in both SPL
  // and the job parameters. Quoted digits are the same value spelled defensively.
  if (/^\d+$/.test(value)) return { kind: "epoch", seconds: Number(value) }

  // Everything below is an absolute spelling this contract does NOT accept, and
  // each is refused for a reason rather than for being unrecognised.
  if (/^\d{4}-\d{2}-\d{2}T/.test(value)) {
    return {
      kind: "unsupported",
      reason:
        `${JSON.stringify(value)} is ISO 8601, which Splunk's time parser rejects in SPL ` +
        `(\`Invalid value ... for time term 'earliest'\`); render it as epoch seconds`,
    }
  }
  if (/^\d{1,2}\/\d{1,2}\/\d{4}:\d{2}:\d{2}:\d{2}$/.test(value)) {
    return {
      kind: "unsupported",
      reason:
        `${JSON.stringify(value)} is a timezone-naive absolute instant, so the window it names ` +
        `depends on the reader's zone; render it as epoch seconds`,
    }
  }
  if (/^-\d+$/.test(value) || /^-?\d+(\.\d+)?(mon|y|q)$/.test(value)) {
    return {
      kind: "unsupported",
      reason: `${JSON.stringify(value)} uses a relative unit this contract does not resolve (supported: s, m, h, d, w)`,
    }
  }
  // `-90d@d` is a real Splunk form, and it is refused for the same kind of reason
  // the timezone-naive absolute above is: the `@` snaps the instant to a unit
  // boundary *in Splunk's configured timezone*, so the offset alone does not name
  // an instant. Nothing here generates one, so refusing costs nothing.
  if (/^-?\d+[smhdw]@[a-z]+$/.test(value)) {
    return {
      kind: "unsupported",
      reason:
        `${JSON.stringify(value)} snaps to a unit boundary, so the instant it names depends on ` +
        `the reader's timezone rather than on the offset alone; render it as epoch seconds`,
    }
  }
  return { kind: "unsupported", reason: `${JSON.stringify(value)} is not a time this contract can read` }
}

/**
 * THE one reader of time out of SPL text.
 *
 * Quote-aware, because a value may contain something that looks like a time term
 * and a regex over the raw string would read it as one (D6).
 *
 * The verdicts, and why each is what it is:
 *
 *   earliest=-30d                    relative — the historical normal form
 *   earliest=-30d latest=now         relative — `now` IS the anchor, so consistent
 *   earliest=-30d latest=-29d        INVALID  — two relative terms imply a second
 *                                      anchor. Today's regex reads only the first
 *                                      and reports a 30-day window where the query
 *                                      means ONE day, 29 days ago
 *   earliest=<e> latest=<l>          closed-absolute — the only way to name a past
 *                                      interval, since Splunk's relative modifiers
 *                                      are always anchored to Splunk's own now
 *   earliest=<e> (no latest)         none     — unbounded to the right
 *   latest=<l> (no earliest)         none     — unbounded to the left
 *   two earliest=, or mixed          INVALID  — the query contradicts itself
 *   any subsearch                    INVALID  — a bound on one cannot be proven
 */
export function parseWindow(spl: string): ParsedWindow {
  if (hasSubsearch(spl)) {
    return {
      kind: "invalid",
      reason:
        "contains a subsearch, whose own time bound cannot be proven from this text; " +
        "this repository generates no subsearches, so the bound is unverifiable rather than absent",
    }
  }

  const earliestValues: string[] = []
  const latestValues: string[] = []

  for (const raw of termsOutsideQuotes(spl)) {
    const match = /^(earliest|latest|earliest_time|latest_time)\s*=\s*(.+)$/i.exec(bareTerm(raw))
    if (match === null) continue
    const key = (match[1] ?? "").toLowerCase()
    const value = unquote((match[2] ?? "").trim())
    if (key.startsWith("earliest")) earliestValues.push(value)
    else latestValues.push(value)
  }

  if (earliestValues.length > 1) {
    return { kind: "invalid", reason: `names earliest ${earliestValues.length} times, so the bound is ambiguous` }
  }
  if (latestValues.length > 1) {
    return { kind: "invalid", reason: `names latest ${latestValues.length} times, so the bound is ambiguous` }
  }

  const earliestText = earliestValues[0]
  const latestText = latestValues[0]

  if (earliestText === undefined && latestText === undefined) {
    return { kind: "none", reason: "no earliest/latest bound" }
  }
  if (earliestText === undefined) {
    return { kind: "none", reason: "a latest with no earliest is unbounded to the left" }
  }

  const earliest = classifyValue(earliestText)
  if (earliest.kind === "unsupported") return { kind: "invalid", reason: earliest.reason }
  if (earliest.kind === "now") {
    return { kind: "invalid", reason: "earliest=now names a zero-width window at the present" }
  }

  if (latestText === undefined) {
    if (earliest.kind === "relative") return { kind: "relative", reachSeconds: earliest.seconds }
    return { kind: "none", reason: "an absolute earliest with no latest is unbounded to the right" }
  }

  const latest = classifyValue(latestText)
  if (latest.kind === "unsupported") return { kind: "invalid", reason: latest.reason }

  if (earliest.kind === "relative") {
    if (latest.kind === "now") return { kind: "relative", reachSeconds: earliest.seconds }
    return {
      kind: "invalid",
      reason:
        `a relative earliest (${JSON.stringify(earliestText)}) with ${JSON.stringify(latestText)} ` +
        `implies a second anchor; only \`latest=now\` shares the anchor a relative term is read against`,
    }
  }

  if (latest.kind !== "epoch") {
    return {
      kind: "invalid",
      reason:
        `an absolute earliest (${JSON.stringify(earliestText)}) with ${JSON.stringify(latestText)} ` +
        `mixes an absolute bound with a relative one, so the two ends are anchored differently`,
    }
  }

  const built = trySearchWindow(isoOf(earliest.seconds), isoOf(latest.seconds))
  if (isRefusal(built)) return { kind: "invalid", reason: built.refusal }
  return { kind: "closed-absolute", earliest: built.earliest, latest: built.latest }
}

/**
 * Turn a parsed window into an actual interval.
 *
 * THIS IS THE STEP THAT WAS MISSING. `ParsedWindow.relative` carries only a
 * REACH — "30 days back from something" — and a reach is not a window. Without
 * this function the relative form has nowhere to become an instant, and the
 * thing that fills the gap by default is the wall clock, which is how an estate
 * in 2016 came to be searched at 2026.
 *
 * So the anchor is supplied here, explicitly, ONCE. Everything downstream —
 * the SPL text, the job parameters, the recorded metadata — is derived from the
 * single value this returns, which is what makes "the recorded window is the
 * executed window" checkable by equality rather than by re-deriving a relative
 * form and hoping the clocks agree.
 *
 * ── WHY A RELATIVE TERM IS REFUSED WHEN AN ESTATE ANCHOR EXISTS ─────────────
 *
 * `earliest=-30d` means "30 days before now" *to Splunk*. If this estate's
 * anchor is August 2016, resolving that term against the anchor would produce a
 * window Splunk will not run: it will run the term against wall-clock now, and
 * the executed interval would be a different decade from the recorded one. There
 * is no rewrite that fixes this — the term is what it is — so it is refused, and
 * the remedy is to render the absolute pair, which is what every composer in
 * this repository now does.
 *
 * With no configured anchor the two clocks are the same clock and the term
 * resolves honestly.
 */
export function resolveWindow(
  parsed: ParsedWindow,
  anchor: string | undefined,
): SearchWindow | WindowRefusal {
  switch (parsed.kind) {
    case "closed-absolute":
      return trySearchWindow(parsed.earliest, parsed.latest)

    case "relative": {
      if (anchor !== undefined) {
        return {
          refusal:
            `a relative time term is anchored to Splunk's own now, but this estate is anchored at ` +
            `${anchor}; the term would execute against a different clock than the one recorded. ` +
            `Render the window as an absolute epoch pair instead`,
        }
      }
      const latestSeconds = Math.floor(Date.parse(nowInstant()) / 1000)
      return trySearchWindow(
        isoOf(latestSeconds - parsed.reachSeconds),
        isoOf(latestSeconds),
      )
    }
    case "none":
    case "invalid":
      return { refusal: parsed.reason }
  }
}

/**
 * Size a GENERATED lookback into a window, against this estate's own present.
 *
 * The generation-side counterpart of `resolveWindow`, and the reason the two are
 * separate functions is the reason the whole contract exists. `resolveWindow`
 * handles text someone else wrote, where a relative term is a claim about
 * *Splunk's* clock. This handles a lookback the pipeline itself decided on — the
 * planner's 30 days, a baseline's retention probe — where nothing has been
 * written as SPL yet and the interval can therefore be chosen correctly the first
 * time instead of parsed back out of a string.
 *
 * Three things happen here, in this order, and the order matters:
 *
 *   1. CLAMP. `clampLookbackSeconds` narrows the request to
 *      `effectiveMaxSeconds(budget)`. A 30-day repository default becomes 7 days
 *      here, before any window exists, so the pipeline never states a window its
 *      own guard would refuse. This is generation, not rewrite.
 *   2. ANCHOR. `estateAnchor(estate)` supplies this estate's present — August
 *      2016 for a historical corpus — and only falls back to the wall clock when
 *      no domain is configured. Reading the clock HERE, once, is what stops an
 *      estate in 2016 being searched at 2026.
 *   3. BUILD. One instant, one subtraction, one window.
 *
 * A request wider than the ceiling is NOT split into several searches: it is
 * narrowed, because this is a generated request and the pipeline's own default is
 * not a caller's instruction. A request a CALLER stated is a different case and
 * is DENIED rather than narrowed — `QueryGuard` does that, and the line between
 * the two is that a budget may be satisfied mechanically while a ceiling may not.
 */
export function windowFromLookback(
  requestedSeconds: number,
  estate: { estateWindow?: { readonly earliest: string; readonly latest: string } },
  budget: CostBound,
): SearchWindow | WindowRefusal {
  // A reach that is not a positive period is REFUSED rather than floored.
  // `clampLookbackSeconds` floors at one second, which is the right answer for a
  // request that is merely tiny — but applying it to zero or a negative reach
  // would manufacture a one-second search that runs, matches nothing, and reads
  // as "the rule is quiet". That is the reassuring outcome this module refuses
  // everywhere else, and the direction of the error is what makes it worth a
  // branch rather than a comment.
  if (!Number.isFinite(requestedSeconds) || requestedSeconds <= 0) {
    return {
      refusal:
        `a lookback of ${requestedSeconds}s is not a period, so no window can be built from it; ` +
        `the alternate reading — a one-second search — runs, matches nothing, and reports the ` +
        `estate as quiet`,
    }
  }
  const anchor = estateAnchor(estate) ?? nowInstant()
  const latestSeconds = epochSecondsOf(anchor)
  if (latestSeconds === undefined) {
    return { refusal: `the estate anchor ${JSON.stringify(anchor)} is not a readable instant` }
  }
  const lookback = clampLookbackSeconds(requestedSeconds, budget)
  return trySearchWindow(isoOf(latestSeconds - lookback), isoOf(latestSeconds))
}

/**
 * THE GENERATION-TIME ENTRY POINT: an intent plus an estate becomes a window.
 *
 * This is the one function every site that BUILDS a query calls, and it exists
 * so the four separate decisions it encodes are made once:
 *
 *   1. `intent.window` WINS when the caller stated an interval outright. A
 *      caller who named two instants meant those two instants.
 *   2. Otherwise the intent's `timeRangeSeconds` is a REACH, and a reach needs
 *      an anchor — `windowFromLookback` supplies the estate's, falling back to
 *      the wall clock only when no domain is configured.
 *   3. `clampLookbackSeconds` reduces a reach wider than the ceiling BEFORE a
 *      `SearchWindow` exists. This is generation, not rewrite: the repository's
 *      30-day defaults are its stated intent about how much history is worth
 *      hunting, and clamping here means the pipeline never states a window it
 *      cannot run — so those constants stay exactly as they are.
 *   4. A failure is a REFUSAL, returned rather than thrown, so each caller
 *      reports it in its own vocabulary (`estate-profiler` has a `refused`
 *      status; the hunt controller has an action outcome).
 */
export function windowForIntent(
  intent: { readonly window?: SearchWindow; readonly timeRangeSeconds?: number },
  estate: { estateWindow?: { readonly earliest: string; readonly latest: string } },
  budget: CostBound,
): SearchWindow | WindowRefusal {
  if (intent.window !== undefined) return intent.window
  // An intent that states NO reach and no window is one nobody bounded. §16
  // refuses it, and the refusal is stated here rather than manufactured as some
  // default number of days — a default would be the pipeline choosing a period
  // on the operator's behalf and then reporting it as though they had.
  if (intent.timeRangeSeconds === undefined) {
    return { refusal: "the intent states neither a window nor a lookback, so it is unbounded" }
  }
  return windowFromLookback(intent.timeRangeSeconds, estate, budget)
}

/**
 * A relative reach, in seconds, or `undefined` — the COMPATIBILITY reader.
 *
 * This is `parseWindow` narrowed to the one question two existing callers ask of
 * it: "how far back does this text reach?". The guard asks it as a stand-in for a
 * width check, and the fake provider asks it to scale a synthetic row estimate.
 *
 * It exists so those two stop each carrying their own regex. There WAS a duplicate
 * — the guard's copy and the fake provider's were byte-identical with separate
 * `scale` tables — and a duplicated regex over time text is exactly the thing that
 * drifts apart and then disagrees about what the same query means.
 *
 * IT DELIBERATELY FLATTENS `none` AND `invalid` INTO `undefined`. That is what its
 * callers did before, so no behaviour moves, and it is NOT the distinction the
 * guard wants — a guard that cannot tell "the query did not say" from "the query
 * said something contradictory" cannot give the right remedy. The guard's own time
 * check reads `parseWindow` directly for that reason; this wrapper stays for the
 * reach question only, and for foreign SPL. One measured difference from the
 * regexes it replaces: `earliest=-90d@d` returned 90 days there and returns
 * `undefined` here, because a snap-to instant depends on Splunk's timezone and
 * cannot be read off the offset alone. Nothing in this repository generates one.
 */
export function extractLookbackSeconds(spl: string): number | undefined {
  const parsed = parseWindow(spl)
  return parsed.kind === "relative" ? parsed.reachSeconds : undefined
}

/**
 * The ceiling actually in force: the hard limit, or a smaller budget.
 *
 * A smaller `maxLookbackSeconds` still binds — the operator may spend less than
 * the ceiling allows, and this is the function that says so in one place rather
 * than at each call site.
 *
 * STRUCTURALLY TYPED, and the reason is worth stating: a caller that needs to
 * clamp a GENERATED window is not always holding a `QueryBudget`. The MCP
 * provider composes its own discovery queries and holds no budget at all — the
 * budget lives in the transport, which is the component that executes. Requiring
 * a whole `QueryBudget` there would mean fabricating row caps and a raw-evidence
 * flag that nothing reads, and a fabricated budget is exactly the kind of value
 * that later gets read. `QueryBudget` satisfies this shape, so every existing
 * caller is unchanged.
 */
export type CostBound = { readonly maxLookbackSeconds: number }

export function effectiveMaxSeconds(budget: CostBound): number {
  return Math.min(MAX_SEARCH_WINDOW_SECONDS, budget.maxLookbackSeconds)
}

/**
 * Narrow a GENERATED lookback to what is allowed.
 *
 * This is generation, not rewrite, and the distinction is the whole point: it is
 * called where a window is built from a repository default, so the pipeline
 * never states a window it cannot run. It is NOT a licence for the guard to
 * shorten a window a CALLER asked for — that is a DENY, and `QueryGuard` does it.
 *
 * Floors at 1 second rather than 0: a zero-width window matches nothing by
 * construction, so silently producing one would turn "you asked for too much"
 * into "there is no data here".
 *
 * A reach at or below zero does NOT reach this function — `windowFromLookback`
 * refuses it first, because one second is as empty as zero and is harder to
 * notice.
 */
export function clampLookbackSeconds(requested: number, budget: CostBound): number {
  const ceiling = effectiveMaxSeconds(budget)
  if (!Number.isFinite(requested)) return ceiling
  return Math.max(1, Math.min(Math.floor(requested), ceiling))
}

/**
 * THE renderer. The only way a window becomes SPL text.
 *
 * Epoch seconds, unquoted, because that is the one spelling measured to work in
 * SPL and in the job parameters alike. Absolute on both ends, always — a
 * generated query never contains `latest=now`, which is what lets the guard
 * verify the SPL against the typed window by EQUALITY rather than by resolving a
 * relative term and hoping it lands on the same second.
 */
export function renderWindow(window: SearchWindow): string {
  const from = epochSecondsOf(window.earliest)
  const to = epochSecondsOf(window.latest)
  if (from === undefined || to === undefined) {
    throw new RangeError(`window ${JSON.stringify(window)} is not renderable`)
  }
  return `earliest=${from} latest=${to}`
}

// ── relations between windows ───────────────────────────────────────────────

/**
 * Whether two windows are the SAME interval.
 *
 * Compared on instants rather than on the strings, so a `+0000` spelling and a
 * `Z` spelling of one moment are equal — the two arrive from different places
 * (`list_indexes` emits the first, `isoOf` the second) and a comparison that
 * called them different would report a consistency failure that is not one.
 *
 * This is the check the guard makes between the window an intent states and the
 * window its SPL renders. Equality is the whole point of rendering an absolute
 * pair: a relative form would have to be re-resolved and hoped to land on the
 * same second, while two epoch integers either match or do not.
 */
export function sameWindow(a: SearchWindow, b: SearchWindow): boolean {
  const aFrom = epochSecondsOf(a.earliest)
  const aTo = epochSecondsOf(a.latest)
  const bFrom = epochSecondsOf(b.earliest)
  const bTo = epochSecondsOf(b.latest)
  if (aFrom === undefined || aTo === undefined) return false
  if (bFrom === undefined || bTo === undefined) return false
  return aFrom === bFrom && aTo === bTo
}

/** Whether `inner` lies entirely within `outer`. Half-open on both ends. */
export function windowContains(outer: SearchWindow, inner: SearchWindow): boolean {
  const outerFrom = epochSecondsOf(outer.earliest)
  const outerTo = epochSecondsOf(outer.latest)
  const innerFrom = epochSecondsOf(inner.earliest)
  const innerTo = epochSecondsOf(inner.latest)
  if (outerFrom === undefined || outerTo === undefined) return false
  if (innerFrom === undefined || innerTo === undefined) return false
  return outerFrom <= innerFrom && innerTo <= outerTo
}

/**
 * Whether two intervals share any instant at all.
 *
 * Deliberately only this much. It answers "do these intersect", which is what
 * makes a configured estate domain and an observed extent mutually coherent —
 * and it does NOT answer "did the search see all the data", which is a different
 * question with a different answer and must never be inferred from this one.
 */
export function windowsIntersect(a: SearchWindow, b: SearchWindow): boolean {
  const aFrom = epochSecondsOf(a.earliest)
  const aTo = epochSecondsOf(a.latest)
  const bFrom = epochSecondsOf(b.earliest)
  const bTo = epochSecondsOf(b.latest)
  if (aFrom === undefined || aTo === undefined) return false
  if (bFrom === undefined || bTo === undefined) return false
  return aFrom < bTo && bFrom < aTo
}
