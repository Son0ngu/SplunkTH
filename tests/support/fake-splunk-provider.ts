/**
 * `FakeSplunkProvider` — brief §8, §25, offline.
 *
 * Deterministic synthetic responses over `synthetic-environment.ts`. No network,
 * no MCP, no credential — §28's whole point is that the Splunk integration is
 * designed against this interface and implemented later, so the interface must
 * be exercisable now.
 *
 * IT PATTERN-MATCHES SPL, AND THAT IS DELIBERATE
 *
 * A fake that ignored its SPL could not test query planning: a hunt that names
 * the wrong index, forgets the time bound or narrows to the wrong field would
 * get exactly the same answer as one that does everything right, and every
 * efficiency test in §26 would pass vacuously. So this provider reads four
 * things out of the query text — the index, the sourcetype, the entity
 * narrowing, and whether it is a count or a raw retrieval — and answers from the
 * synthetic data accordingly.
 *
 * It is NOT an SPL parser and does not pretend to be. It extracts enough to make
 * a wrong query return a wrong answer, which is the property the tests need.
 */

import type { QueryBudget } from "../../src/threat-hunting/types/query.ts"
import type {
  ExistingDetection,
  FieldProfile,
  LiveIndex,
  LiveSourcetype,
} from "../../src/threat-hunting/types/telemetry.ts"
import { knowledge, live } from "../../src/threat-hunting/types/provenance.ts"
import {
  epochSecondsOf,
  extractLookbackSeconds,
  searchWindow,
  windowsIntersect,
  type SearchWindow,
} from "../../src/threat-hunting/planning/search-window.ts"
import type {
  AggregateSearchResult,
  EvidenceSearchResult,
  GuardedSearch,
  SearchEstimate,
  SplunkProvider,
} from "../../src/threat-hunting/splunk/splunk-provider.ts"
import {
  SYNTHETIC_ESTATE_WINDOW,
  SYNTHETIC_EVENTS,
  SYNTHETIC_EXISTING_DETECTIONS,
  SYNTHETIC_FIELDS,
  SYNTHETIC_INDEXES,
  SYNTHETIC_LIVE_ID,
  SYNTHETIC_NOW,
  SYNTHETIC_PROCESS_ROWS,
  SYNTHETIC_PROXY_ROWS,
  SYNTHETIC_SOURCETYPES,
} from "./synthetic-environment.ts"

/**
 * The synthetic estate's domain as a `SearchWindow`, so the temporal check below
 * is the SHARED intersection rule rather than a second implementation of it.
 *
 * Built at module load and allowed to THROW. A typo in the fixture's bounds is a
 * defect in this repository, and a fixture that silently stopped checking
 * whether a window touches the estate would disable exactly the offline guard
 * TW-01 adds — quietly, and in the direction of passing.
 */
const SYNTHETIC_DOMAIN = searchWindow(
  SYNTHETIC_ESTATE_WINDOW.earliest,
  SYNTHETIC_ESTATE_WINDOW.latest,
)

export interface FakeSplunkProviderOptions {
  sourceId?: string
  /**
   * Make `estimateSearch` report `reliable: false`. Exercises §15's rule that an
   * unreliable estimate is a DENY when bytes are budgeted — because "we could
   * not cost this" and "this is cheap" are not the same answer.
   */
  estimatesUnreliable?: boolean
  /**
   * TH6C §21/§25: make every ENVIRONMENT-READING call throw, as an outage does.
   *
   * The distinction this exists to preserve is the one §28 names: a provider
   * that cannot be reached is not an environment with nothing in it. Without a
   * way to simulate the outage, the only available "empty environment" is one
   * where the calls SUCCEED and return nothing — which is a different claim, and
   * testing the degraded path against it would assert the wrong thing while
   * looking green.
   *
   * Deliberately scoped to the discovery and profiling methods. `runAggregateSearch`
   * and its siblings still work, because a hunt that cannot see the environment
   * may still reach the search stage for concepts already mapped, and making
   * every method throw would collapse two distinct failures into one.
   */
  unavailable?: boolean
}

export class FakeSplunkProvider implements SplunkProvider {
  readonly sourceId: string
  /**
   * TW-01: the synthetic estate's own present, so the offline path resolves its
   * windows against a modelled clock instead of the machine's.
   *
   * Without this the fake is a provider whose data sits in August 2026 while
   * every window is anchored to the month the test happens to run in — the same
   * defect as searching BOTSv1 (2016) at wall-clock now, one level down, and the
   * reason it is declared rather than inferred from the event timestamps: an
   * inferred domain would move the moment a fixture event was added.
   */
  readonly estateWindow = SYNTHETIC_ESTATE_WINDOW
  #estimatesUnreliable: boolean
  #unavailable: boolean
  /** Counts every executed search, so tests can assert budget behaviour. */
  readonly executedSearches: GuardedSearch[] = []

  constructor(options: FakeSplunkProviderOptions = {}) {
    this.sourceId = options.sourceId ?? SYNTHETIC_LIVE_ID
    this.#estimatesUnreliable = options.estimatesUnreliable ?? false
    this.#unavailable = options.unavailable ?? false
  }

  /** §21: the outage, raised in the same shape a transport failure would be. */
  #guard(): void {
    if (this.#unavailable) {
      throw new Error(`splunk unreachable: ${this.sourceId}`)
    }
  }

  async discoverIndexes(): Promise<readonly LiveIndex[]> {
    this.#guard()
    return SYNTHETIC_INDEXES.map((index) => ({
      name: index.name,
      eventCount: index.eventCount,
      overSeconds: SYNTHETIC_DOMAIN.widthSeconds,
      // TW-01: the extent is REPORTED, not discarded — the same field
      // `list_indexes` emits and the live provider now keeps. Every synthetic
      // index covers the one synthetic corpus, so stating the domain per index
      // is what this fixture actually knows; inventing a different extent per
      // index would be a more detailed claim than the fixture can support.
      earliest: SYNTHETIC_DOMAIN.earliest,
      latest: SYNTHETIC_DOMAIN.latest,
    }))
  }

  async discoverSourcetypes(index?: string): Promise<readonly LiveSourcetype[]> {
    this.#guard()
    return SYNTHETIC_SOURCETYPES.filter(
      (sourcetype) => index === undefined || sourcetype.index === index,
    ).map((sourcetype) => ({
      name: sourcetype.name,
      index: sourcetype.index,
      eventCount: sourcetype.eventCount,
      lastSeen: "2026-08-31T23:58:00.000Z",
    }))
  }

  /**
   * §10: this is the method that turns a knowledge claim into a verified,
   * contradicted or absent fact. Coverage comes from the synthetic field table —
   * including the deliberate 12% on `parent_process_name` and the 0 on
   * `signature_status`.
   */
  async profileFields(
    sourcetype: string,
    index: string,
  ): Promise<readonly FieldProfile[]> {
    this.#guard()
    void index
    return SYNTHETIC_FIELDS.filter(
      (field) => field.sourcetype === sourcetype && !field.onlyKnowledge,
    ).map((field) => ({
      name: field.name,
      type: field.liveType,
      coverage: field.liveCoverage,
      sampleValues: [...field.sampleValues],
      sourcetype: field.sourcetype,
      verifiedAt: SYNTHETIC_NOW,
    }))
  }

  async estimateSearch(search: GuardedSearch): Promise<SearchEstimate> {
    if (this.#estimatesUnreliable) {
      return { estimatedRows: 0, reliable: false }
    }
    const index = extractIndex(search.spl)
    const known = SYNTHETIC_INDEXES.find((candidate) => candidate.name === index)
    // TW-01: the period comes from the WINDOW, not from a regex over the query
    // text. The old reader asked the SPL how far back it reached, which stopped
    // being answerable the moment generated SPL became an absolute epoch pair —
    // so every search would have been costed as the 30-day fallback regardless
    // of how narrow it actually was, and a one-hour hunt would be priced as a
    // month. The window is on the guarded search, so this is a field read.
    const fraction = search.window.widthSeconds / SYNTHETIC_DOMAIN.widthSeconds
    // A rough proportional estimate. Deterministic, and wrong in the direction
    // that matters: an unbounded or all-index search estimates large.
    const estimatedRows = Math.round(
      (known?.eventCount ?? 4_000_000) * fraction * (index === "*" ? 3 : 0.01),
    )
    return {
      estimatedRows,
      scannedBytes: estimatedRows * 420,
      reliable: true,
    }
  }

  /**
   * Whether a window touches the synthetic estate AT ALL.
   *
   * This is the temporal check the fake could not make before, and its absence
   * is why the offline path could not catch the defect TW-01 removes: a backtest
   * that executed `[anchor − width, anchor)` with a wall-clock anchor searched
   * October 2026 while reporting a period weeks earlier and got the SAME rows
   * back, because the fake ignored the bound entirely. Two different periods
   * were one run to it.
   *
   * INTERSECTION, NOT CONTAINMENT, and the reason is what this fixture knows.
   * Its aggregate rows carry no timestamps at all, so it cannot answer "which
   * events fall in this hour" — only "is this window in the period the corpus
   * covers". A containment test would refuse windows that legitimately clip the
   * estate's edge, which is a claim the fixture has no basis for. What it does
   * answer is the one that matters here: a window pointed at a period the estate
   * has no data in returns nothing, rather than the corpus.
   *
   * AN UNREADABLE INSTANT IS NOT "OUTSIDE". Returning `false` for a bound the
   * fake cannot parse would manufacture a `no-data` verdict out of the fixture's
   * own ignorance — §28's blindness-as-emptiness, arriving through the test
   * double. The guard is the authority on unreadable bounds and refuses them;
   * the fake simply does not filter.
   */
  #within(window: SearchWindow): boolean {
    if (epochSecondsOf(window.earliest) === undefined) return true
    if (epochSecondsOf(window.latest) === undefined) return true
    return windowsIntersect(window, SYNTHETIC_DOMAIN)
  }

  async runAggregateSearch(search: GuardedSearch): Promise<AggregateSearchResult> {
    this.executedSearches.push(search)
    const index = extractIndex(search.spl)
    const sourcetype = extractSourcetype(search.spl)
    const narrowed = extractEquals(search.spl, "host_name")
    const budget = search.budget

    if (index === "*" && !budget.allowAllIndexes) {
      // The guard should have caught this. If it did not, the provider refuses
      // anyway — two independent refusals is the correct number for a boundary.
      throw new Error("refusing aggregate search over index=* without budget approval")
    }

    // TW-01: a window the estate has no data in returns nothing. The row count
    // is 0 for the honest reason — the period was empty — and `outcome` says so
    // rather than leaving a caller to read an empty table as a quiet estate.
    const rows = this.#within(search.window)
      ? this.#projectAggregate(
          this.#aggregateRows(sourcetype, narrowed, budget),
          search,
        )
      : []
    const totalEvents = rows.reduce(
      (sum, row) => sum + Number(row["count"] ?? 0),
      0,
    )

    // §15: the provider enforces `maxResultRows` itself. A caller that forgot to
    // slice does not get an unbounded result by accident.
    const bounded = rows.slice(0, budget.maxResultRows)
    return {
      meta: {
        totalEvents,
        returnedRows: bounded.length,
        scannedBytes: totalEvents * 420,
        elapsedMs: 120 + bounded.length * 3,
        executedSpl: search.spl,
        // TW-01: the window that ran, and what the run DID. The fake previously
        // reported neither, which is why it could not catch a backtest searching
        // one period and reporting another: it ignored the time bound entirely,
        // so `[earliest, latest)` and `[anchor-width, anchor)` were the same run
        // to it. It reads the bound now — see `#within` — and reports the window.
        window: search.window,
        // Read from the RUN's rows, not from the capped ones: `no-data` is a
        // claim about the estate, and a cap is a claim about us. (They coincide
        // today, since `maxResultRows` is never 0 — but a provider whose
        // outcome moves when a budget knob moves is answering the wrong
        // question, and TW-08 is a milestone about exactly that confusion.)
        outcome: rows.length > 0 ? "complete" : "no-data",
      },
      columns: bounded.length > 0 ? Object.keys(bounded[0] ?? {}) : [],
      rows: bounded,
    }
  }

  async runEvidenceSearch(search: GuardedSearch): Promise<EvidenceSearchResult> {
    this.executedSearches.push(search)
    const budget = search.budget
    if (!budget.allowRawEvidence) {
      throw new Error("refusing raw evidence search: budget does not allow raw evidence")
    }

    // OR-groups per field, matching how the optimizer renders entities. Reading
    // only the FIRST `host_name=` term silently dropped every other host in a
    // narrowed query, so a hunt that correctly named three hosts was answered
    // as though it had named one — and the one it happened to read first was
    // the benign host.
    const narrowedHosts = extractValues(search.spl, "host_name")
    const narrowedUsers = extractValues(search.spl, "user_name")
    const suspiciousOnly = /192\.0\.2\.10/.test(search.spl)

    let events = SYNTHETIC_EVENTS.filter(
      (event) =>
        (narrowedHosts === undefined || narrowedHosts.includes(event.host)) &&
        (narrowedUsers === undefined || narrowedUsers.includes(event.user)) &&
        (!suspiciousOnly || event.suspicious),
    )

    // TW-01: a raw retrieval over a period the estate has no data in returns no
    // events — see `#within`. Applied here as well as to the aggregate path
    // because the two are the pair a backtest compares: a report that read an
    // empty period as "the rule did not fire" is the failure this closes.
    if (!this.#within(search.window)) events = []

    // §15: clamped to BOTH the budget's raw-event cap and its evidence-sample
    // cap. Either can bind; the provider honours the tighter one.
    const limit = Math.min(budget.maxRawEvents, budget.maxEvidenceSamples)
    // A bounded search returns the MOST RECENT events, not the first ones the
    // engine happens to hold. Taking fixture order made a 30-day bounded
    // retrieval return the earliest events in the window — which is a benign
    // period — so a hunt that had correctly narrowed to the right hosts still
    // saw nothing, and read that as evidence of absence.
    const ordered = [...events].sort((a, b) =>
      a.occurredAt < b.occurredAt ? 1 : a.occurredAt > b.occurredAt ? -1 : 0,
    )
    const returned = ordered.slice(0, limit)

    return {
      meta: {
        totalEvents: events.length,
        returnedRows: returned.length,
        scannedBytes: events.length * 420,
        elapsedMs: 90 + returned.length * 2,
        executedSpl: search.spl,
        window: search.window,
        // A raw retrieval that returns nothing over a window the estate has no
        // events in is `no-data`, not a failure — the distinction §28 asks for,
        // stated rather than left to the caller's row count.
        //
        // Read from the events the RUN matched, not from the ones the budget cap
        // let through — the mirror of the aggregate path above, and the same
        // reason. `returned` is ours (it is `min(maxRawEvents, maxEvidenceSamples)`
        // wide), while `no-data` is a statement about the estate. With either cap
        // at 0 the two disagree on every nonempty match, and the old reading
        // reported an estate full of matching events as one that had none. The
        // cap is this provider's own bounded query — we asked for that many — so
        // a nonempty match is `complete`, not `partial`.
        outcome: events.length > 0 ? "complete" : "no-data",
      },
      events: returned.map((event) => ({
        host_name: event.host,
        user_name: event.user,
        process_name: event.processName,
        process_command_line: event.commandLine,
        ...(event.destHost !== undefined ? { dest_host: event.destHost } : {}),
        _time: event.occurredAt,
      })),
    }
  }

  async lookupDetection(id: string): Promise<ExistingDetection | undefined> {
    const found = SYNTHETIC_EXISTING_DETECTIONS.find(
      (detection) => detection.id === id,
    )
    if (found === undefined) return undefined
    return {
      id: found.id,
      name: found.name,
      description: found.description,
      spl: found.spl,
      indexes: [...found.indexes],
      coversTelemetryConcepts: [...found.coversTelemetryConcepts],
      ...("falsePositiveNotes" in found && found.falsePositiveNotes !== undefined
        ? { falsePositiveNotes: found.falsePositiveNotes }
        : {}),
      // Live-sourced: the provider read it out of the running system (§10).
      provenance: live(`${this.sourceId}#detection.${found.id}`, 1, SYNTHETIC_NOW),
    }
  }

  // ── internals ───────────────────────────────────────────────────────────

  #aggregateRows(
    sourcetype: string | undefined,
    narrowedHost: string | undefined,
    budget: QueryBudget,
  ): Readonly<Record<string, string | number>>[] {
    if (sourcetype === "acme:proxy") {
      return SYNTHETIC_PROXY_ROWS.filter(
        (row) => narrowedHost === undefined || row.host === narrowedHost,
      ).map((row) => ({
        dest_host: row.destHost,
        url: row.url,
        host_name: row.host,
        count: row.count,
      }))
    }

    if (sourcetype === "acme:auth") {
      return [
        { user_name: "user-a", action: "logon", count: 1284 },
        { user_name: "user-b", action: "logon", count: 942 },
        { user_name: "user-c", action: "logon", count: 611 },
        { user_name: "user-b", action: "logon-failed", count: 4 },
      ].filter((row) => narrowedHost === undefined)
    }

    void budget
    return SYNTHETIC_PROCESS_ROWS.filter(
      (row) => narrowedHost === undefined || row.host === narrowedHost,
    ).map((row) => ({
      host_name: row.host,
      user_name: row.user,
      process_name: row.processName,
      process_command_line: row.commandLine,
      count: row.count,
    }))
  }

  /**
   * Project an aggregate result down to the columns the query actually asked
   * for: its group-by terms plus the count.
   *
   * A real `stats count by a, b` returns exactly `a`, `b` and `count`. The fake
   * returning every column it happens to hold is not a harmless convenience —
   * it hands the analyzer fields the aggregation never produced, so an
   * indicator can be "found" in a result that structurally could not contain
   * it. A `stats count by host_name` has no command line, and the fixture must
   * not invent one.
   */
  #projectAggregate(
    rows: Readonly<Record<string, string | number>>[],
    search: GuardedSearch,
  ): Readonly<Record<string, string | number>>[] {
    const grouped = search.spl.match(/\|\s*stats\s+count[^(]*?\bby\s+([^|]+)/i)
    if (grouped === null) {
      // A bare `stats count` returns ONE row with one column — including when the
      // total is zero.
      //
      // TW-08: this used to return `[]` for an empty run, and that guard is why
      // the whole offline suite could never see the defect TW-08 fixes. Splunk
      // reports `Results: 1` for a `{count: 0}` summary row, so the run is
      // `complete` with `totalEvents === 0` — the ordinary shape of a completed
      // search that found nothing. The fake collapsed it to the zero-ROW shape
      // instead, which is a different thing (a contradiction) and the only one
      // downstream was written to handle. The comment above always stated the
      // live rule; the code implemented its opposite.
      return [{ count: rows.reduce((sum, row) => sum + Number(row["count"] ?? 0), 0) }]
    }
    const fields = grouped[1]!
      .split(",")
      .map((field) => field.trim())
      .filter((field) => field.length > 0 && /^[A-Za-z0-9_]+$/.test(field))
    return rows.map((row) => {
      const projected: Record<string, string | number> = {}
      for (const field of fields) {
        if (row[field] !== undefined) projected[field] = row[field]!
      }
      projected["count"] = row["count"] ?? 0
      return projected
    })
  }
}

// ── minimal, honest SPL extraction ─────────────────────────────────────────
//
// Not a parser. Each function answers one question the synthetic data is keyed
// on, and returns `undefined` rather than guessing when it cannot tell.

/**
 * Every value declared for a field, honouring `(f="a" OR f="b")` groups and
 * repeated `f="a" f="b"` terms alike. `undefined` when the field is unmentioned,
 * which is the caller's signal to apply no filter rather than to apply an empty
 * one — those differ, and only the first is correct.
 */
export function extractValues(spl: string, field: string): string[] | undefined {
  const pattern = new RegExp(`${field}\\s*=\\s*"([^"]*)"`, "g")
  const values: string[] = []
  for (const match of spl.matchAll(pattern)) {
    const value = match[1]
    if (value !== undefined && !values.includes(value)) values.push(value)
  }
  return values.length === 0 ? undefined : values
}

export function extractIndex(spl: string): string | undefined {
  return extractEquals(spl, "index")
}

export function extractSourcetype(spl: string): string | undefined {
  return extractEquals(spl, "sourcetype")
}

/** Extract `key=value` for a bare term, honouring quotes. */
export function extractEquals(spl: string, key: string): string | undefined {
  const pattern = new RegExp(
    `(?:^|[\\s|(\\[])${key}\\s*=\\s*("([^"]*)"|'([^']*)'|([^\\s|)\\]"]+))`,
  )
  const match = pattern.exec(spl)
  if (match === null) return undefined
  return match[2] ?? match[3] ?? match[4]
}

/**
 * `earliest=-24h` / `earliest=-30d` → seconds, or `undefined` for no bound.
 *
 * §26 B is why the `undefined` matters: a query with no time term genuinely has
 * no bound, and the fake must not substitute a default one. Re-exported from
 * `planning/search-window.ts`, where it is one reader over the whole time
 * contract rather than a regex that the guard also carried a copy of.
 *
 * TW-01: this provider no longer CALLS it. The estimate reads the resolved
 * window (`search.window.widthSeconds`), because generated SPL is now an
 * absolute epoch pair — a form this reader deliberately does not price, since it
 * answers the reach question for a front end that types a relative bound. The
 * export stays for the tests that read it directly, and one reader over time
 * text is the point; a second copy inside this file is not.
 */
export { extractLookbackSeconds }

/** Knowledge-plane provenance for a synthetic field, for symmetry in tests. */
export function syntheticFieldKnowledge(sourcetype: string, name: string) {
  const field = SYNTHETIC_FIELDS.find(
    (candidate) => candidate.sourcetype === sourcetype && candidate.name === name,
  )
  if (field === undefined) return undefined
  return knowledge(
    `${SYNTHETIC_LIVE_ID}#field.${sourcetype}.${name}`,
    field.knowledgeConfidence ?? 0.5,
    SYNTHETIC_NOW,
  )
}
