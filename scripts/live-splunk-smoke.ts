/**
 * Live BOTSv1 smoke test — OPT-IN, and skipped by default.
 *
 * WHAT THIS EXISTS TO PROVE, and why the offline suite cannot
 *
 * `MCP-ADAPTER.md` §1 says it plainly: *"Verified against a live Splunk server:
 * **NO**."* Every response in `live-adapter-integration.test.ts` is scripted, so
 * that file shows the adapter is correct against a DESCRIBED server, not that a
 * real one behaves as described. This script is the only thing in the repository
 * that runs against a real estate, and it exists because TW-01's central claim is
 * not about logic — it is about a fact of the world:
 *
 *   **an in-SPL epoch pair is honoured, and a window anchored to the ESTATE is
 *   not the same thing as a window anchored to the wall clock.**
 *
 * On BOTSv1 those two differ by about ten years. The estate is August 2016; the
 * wall clock is 2026. Every composed window before TW-01 was anchored to the
 * latter, so `discoverSourcetypes("botsv1")` returned `[]` — which is
 * indistinguishable from an empty index, and was read as one.
 *
 * So the checks below are ordered by how much they would hurt to get wrong:
 *
 *   1. the extent survives `list_indexes` → `discoverIndexes`. Defect D2 was that
 *      `LiveIndex` threw away the range `parseIndexList` had already parsed, so
 *      the pipeline knew when its data began and ended and searched as if it did
 *      not. If this fails, nothing below can mean anything.
 *   2. `discoverSourcetypes` is non-empty, WITH COUNTS. This is the live symptom
 *      D1 produced, and running it turned up two further defects the offline
 *      suite could not: D9, the transport's fixed `output_fields` list emptying
 *      every result row, and D10, the discovery query projecting away the count
 *      it had just computed. Both are described where they are fixed.
 *   3. a seven-day window inside the domain returns rows, and the window the
 *      result REPORTS is the window that was asked for — recorded, not derived,
 *      so the two can be compared for equality.
 *   4. the ground-truth hour. `2016-08-01T00:00:00Z`–`01:00:00Z` is **35,540**
 *      events, obtained live three independent ways (in-SPL `MM/DD/YYYY`, in-SPL
 *      epoch, job-parameter epoch). Reproducing it exercises format, interval
 *      semantics, the anchor and the ceiling at once, and it is the one number
 *      here that was measured BEFORE the code that reproduces it was written.
 *
 * A LIVE CONSTRAINT WORTH CARRYING, NOT BURYING. The MCP server abandons a search
 * job after 60 SECONDS (`search.js`: 60 polls at 1s), and no client setting can
 * move that wall. A seven-day raw-event aggregate over BOTSv1's 33,413,777 events
 * does not finish in it — measured, twice — so on this lab the ceiling-legal width
 * and the affordable width are different numbers, and the narrower one wins. That is
 * a property of the server, not of the contract TW-01 fixes: the failure is loud
 * (`search-failed`) and is never read as `no-data`, which is the whole point of
 * the outcome type. Checks 3 and 4 therefore run the forms that CAN complete:
 * `tstats` for the seven-day aggregate, and a one-hour raw search for the exact
 * count.
 *
 * RUN IT WITH
 *
 *   SPLUNK_MCP_ENDPOINT=http://127.0.0.1:3008/mcp node scripts/live-splunk-smoke.ts
 *
 * With the variable unset it prints SKIPPED and exits 0. That is the correct
 * outcome and not a failure: a lab that is not running is not a test failure, and
 * §27's implemented / offline-tested / live-verified distinction is the reason
 * this is a separate script rather than a test that would have to be skipped
 * anyway.
 *
 * NO CREDENTIAL IS READ OR PRINTED. The MCP server owns the Splunk credential —
 * this client is told an endpoint and nothing else, which is the whole point of
 * the split. There is consequently nothing here to redact, and
 * `SPLUNK_MCP_ENDPOINT` is an address, not a secret.
 */

import { QueryGuard } from "../src/threat-hunting/planning/query-guard.ts"
import { searchWindow, renderWindow, sameWindow } from "../src/threat-hunting/planning/search-window.ts"
import { HttpSplunkMCPTransport } from "../src/threat-hunting/splunk/mcp/splunk-mcp-client.ts"
import { SplunkMCPProvider } from "../src/threat-hunting/splunk/splunk-mcp-provider.ts"
import { guardedSearch } from "../src/threat-hunting/splunk/splunk-provider.ts"
import { live } from "../src/threat-hunting/types/provenance.ts"
import type { QueryBudget, QueryIntent, SPLCandidate } from "../src/threat-hunting/types/query.ts"
import type { SplunkEnvironmentProfile } from "../src/threat-hunting/types/telemetry.ts"

const DAY = 24 * 60 * 60

/**
 * BOTSv1's time DOMAIN, as `list_indexes` reports it.
 *
 * `latest` is `2016-08-29T05:59:00Z` and not `05:58:59Z`: the reported timestamp
 * is that of the LAST EVENT, which is inclusive, and this interval is half-open.
 * Taking the reported instant would exclude the final second of the estate.
 */
const BOTS_DOMAIN = {
  earliest: "2016-08-01T00:00:00.000Z",
  latest: "2016-08-29T05:59:00.000Z",
}

/** The measured hour, and the count three live runs agreed on. */
const GROUND_TRUTH_HOUR = {
  earliest: "2016-08-01T00:00:00.000Z",
  latest: "2016-08-01T01:00:00.000Z",
  events: 35_540,
}

const BUDGET: QueryBudget = {
  maxLookbackSeconds: 7 * DAY,
  maxResultRows: 100,
  maxRawEvents: 20,
  maxConcurrentSearches: 1,
  allowAllIndexes: false,
  allowRawEvidence: true,
  maxEvidenceSamples: 10,
}

const endpoint = process.env.SPLUNK_MCP_ENDPOINT?.trim() ?? ""

if (endpoint === "") {
  process.stdout.write("SKIPPED: SPLUNK_MCP_ENDPOINT is not set.\n")
  process.stdout.write("A lab that is not running is not a failure — the offline suite is the gate.\n")
  process.exit(0)
}

/** Discovery and profiling read no events, so the honest guard environment is empty. */
function emptyEnvironment(now: string): SplunkEnvironmentProfile {
  return {
    estateWindow: BOTS_DOMAIN,
    indexes: [],
    sourcetypes: [],
    fields: [],
    dataModels: [],
    guidelines: [],
    lastVerifiedAt: now,
    disagreements: [],
  }
}

let failures = 0

function check(description: string, ok: boolean, detail: string): void {
  process.stdout.write(`${ok ? "ok  " : "FAIL"}  ${description}\n`)
  process.stdout.write(`        ${detail}\n`)
  if (!ok) failures += 1
}

const transport = new HttpSplunkMCPTransport({
  endpoint,
  budget: BUDGET,
  environment: emptyEnvironment(new Date().toISOString()),
  serverId: "splunk-mcp-http",
  // NO `timeoutMs` OVERRIDE, AND ITS ABSENCE IS THE POINT. This script used to set
  // 300 s by hand because the transport's default was 30 s — BELOW the server's own
  // 60-second wall, so this client's impatience fired first and replaced the
  // server's explanation with its own. The first run of this script failed as "the
  // MCP call timed out after 30000ms without a response" while Splunk was still
  // working, where the honest report was the server's "Search job timed out after
  // 60 seconds". The default is now ten minutes for every caller, so the override is
  // gone rather than retuned: what this script needed was the right default, not a
  // private exception to a wrong one.
  //
  // What this still does NOT claim: nothing on this side can complete a job the
  // server has abandoned after 60 s. Such a run is `search-failed` — recorded by
  // the caller, never read as `no-data`.
  // The MCP server has no field-enumeration tool, so "profile what you can" is
  // not answerable there. Naming fields is the caller's job, and this caller
  // names the two BOTSv1 is known to carry.
  defaultProfileFields: ["host", "sourcetype"],
})

const provider = new SplunkMCPProvider({
  transport,
  discoveryIndexes: ["botsv1"],
  estateWindow: BOTS_DOMAIN,
})

/**
 * A guarded search, built the way the pipeline builds one.
 *
 * `QueryGuard.evaluate` really runs here — the script does not assert a decision —
 * and `guardedSearch` throws on DENY, so a query this script could not justify
 * never reaches the network.
 *
 * THE WINDOW IS HANDED IN, NOT ASSUMED. The first version of this helper took the
 * SPL as a finished string and passed the window alongside it, which is not how
 * the pipeline works and which the guard correctly refused: a search that STATES
 * a window on its intent while its SPL names no bound is a search Splunk would
 * run over its own default range. Every generated search carries its window as an
 * in-SPL absolute epoch pair, so the builder below cannot produce SPL without
 * being given that pair — and `renderWindow` is the only thing that renders it.
 * The position matters and is therefore the caller's to choose: the time term
 * belongs in the BASE search, before the first pipe.
 */
function guarded(
  compose: (windowText: string) => string,
  window: { earliest: string; latest: string },
  purpose: string,
): ReturnType<typeof guardedSearch> {
  const resolved = searchWindow(window.earliest, window.latest)
  const spl = compose(renderWindow(resolved))
  const candidate: SPLCandidate = {
    id: "smoke-candidate-1",
    intentId: "smoke-intent-1",
    spl,
    window: resolved,
    appliedGuidelines: [],
    usesDataModel: false,
    rationale: [purpose],
  }
  const intent: QueryIntent = {
    id: "smoke-intent-1",
    hypothesisId: "smoke-hypothesis-1",
    purpose,
    concept: "process creation",
    stage: "AGGREGATION",
    indexes: ["botsv1"],
    window: resolved,
    groupBy: [],
    requiredFields: [],
    provenance: live("smoke", 1),
  }
  const decision = new QueryGuard().evaluate(candidate, intent, BUDGET, emptyEnvironment(new Date().toISOString()))
  if (decision.status === "DENY") {
    throw new Error(
      `the smoke query was refused: ${decision.reasons.map((reason) => `${reason.code} (${reason.message})`).join("; ")}`,
    )
  }
  return guardedSearch(spl, BUDGET, decision, resolved)
}

// ── 1. the extent survives ──────────────────────────────────────────────────

const indexes = await provider.discoverIndexes()
const botsv1 = indexes.find((index) => index.name === "botsv1")

process.stdout.write(`\nindexes discovered: ${indexes.length}\n`)
check(
  "the index's extent survives list_indexes -> discoverIndexes",
  botsv1?.earliest !== undefined && botsv1.latest !== undefined,
  botsv1 === undefined
    ? "botsv1 was not discovered at all"
    : botsv1.earliest === undefined
      ? "botsv1 came back with no extent — this is defect D2, the range parseIndexList already read being discarded"
      : `botsv1 ${botsv1.earliest} -> ${botsv1.latest} (${botsv1.eventCount} events, overSeconds ${botsv1.overSeconds})`,
)

// ── 2. discovery is non-empty, which is what D1 broke ───────────────────────

const sourcetypes = await provider.discoverSourcetypes("botsv1")
process.stdout.write(`\nsourcetypes discovered: ${sourcetypes.length}\n`)
for (const sourcetype of sourcetypes.slice(0, 10)) {
  process.stdout.write(`        ${sourcetype.name} (${sourcetype.eventCount})\n`)
}
check(
  "discoverSourcetypes is non-empty",
  sourcetypes.length > 0,
  sourcetypes.length === 0
    ? "no sourcetypes — the live symptom of a window anchored to the wall clock instead of the estate"
    : `${sourcetypes.length} sourcetype(s); [].length here was the defect`,
)

// ── 3. a window inside the domain returns rows, and reports the same window ──

const week = searchWindow(BOTS_DOMAIN.earliest, "2016-08-08T00:00:00.000Z")
const weekSearch = guarded(
  // `tstats`, and NOT `stats count by sourcetype`, for a reason that is a live
  // finding rather than a preference: the MCP server caps a search job at 60
  // SECONDS (`search.js`: 60 polls × 1s) and a seven-day raw-event aggregate over
  // BOTSv1's 33,413,777 events does not finish inside that. No client timeout can
  // raise a wall the server imposes, so a seven-day ceiling-legal raw search is
  // simply unrunnable on this lab — loudly (`search-failed`), never as `no-data`.
  // `tstats` reads index metadata and answers in seconds, and it is the form the
  // composed discovery/denominator/numerator queries already use.
  (windowText) => `| tstats count WHERE index=botsv1 ${windowText} BY sourcetype | table sourcetype count`,
  { earliest: week.earliest, latest: week.latest },
  "confirm a seven-day window inside the domain returns rows",
)
const weekResult = await provider.runAggregateSearch(weekSearch)

process.stdout.write(`\nseven-day aggregate over ${week.earliest} -> ${week.latest}\n`)
process.stdout.write(`        outcome ${weekResult.meta.outcome}, totalEvents ${weekResult.meta.totalEvents}, rows ${weekResult.rows.length}\n`)
check(
  "a window one week wide inside the domain returns rows",
  weekResult.rows.length > 0,
  `${weekResult.rows.length} row(s), outcome ${weekResult.meta.outcome}`,
)
check(
  "the window the result reports EQUALS the window that was requested",
  sameWindow(weekResult.meta.window, week),
  `requested ${renderWindow(week)}; reported ${renderWindow(weekResult.meta.window)}`,
)

// ── 4. the ground-truth hour ────────────────────────────────────────────────

const hourSearch = guarded(
  (windowText) => `search index=botsv1 ${windowText} | stats count`,
  { earliest: GROUND_TRUTH_HOUR.earliest, latest: GROUND_TRUTH_HOUR.latest },
  "reproduce the measured one-hour count",
)
const hourResult = await provider.runAggregateSearch(hourSearch)
const counted = hourResult.rows[0]?.count
const total = typeof counted === "string" ? Number(counted) : counted

process.stdout.write(`\nground-truth hour ${GROUND_TRUTH_HOUR.earliest} -> ${GROUND_TRUTH_HOUR.latest}\n`)
process.stdout.write(`        counted ${String(counted)}, expected ${GROUND_TRUTH_HOUR.events}, outcome ${hourResult.meta.outcome}\n`)
check(
  `the measured hour returns exactly ${GROUND_TRUTH_HOUR.events}`,
  total === GROUND_TRUTH_HOUR.events,
  `got ${String(counted)} — measured live three independent ways before this code existed, so a different number is this pipeline's defect and not the estate's`,
)

// ── the ceiling, live: eight days is refused, and nothing is run ────────────

let refusedEightDays = false
try {
  guarded(
    (windowText) => `search index=botsv1 ${windowText} | stats count`,
    { earliest: BOTS_DOMAIN.earliest, latest: "2016-08-09T00:00:00.000Z" },
    "an eight-day request, which the ceiling must refuse",
  )
} catch {
  refusedEightDays = true
}
check(
  "an eight-day window is refused rather than shortened",
  refusedEightDays,
  refusedEightDays ? "refused by QueryGuard, before anything reached the network" : "the guard ADMITTED an eight-day window",
)

process.stdout.write(`\n${failures === 0 ? "all checks passed" : `${failures} check(s) FAILED`}\n`)
process.exitCode = failures === 0 ? 0 : 1
