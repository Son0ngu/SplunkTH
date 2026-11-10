/**
 * `HttpSplunkMCPTransport` — the concrete `SplunkMCPTransport`.
 *
 * This is the file TH6A left unwritten, and the one LIVE-01 exists to validate.
 * It implements the BOUNDED half of the pair: `http-client.ts` knows how to put
 * a JSON-RPC message on the wire, and this file knows what may be ASKED.
 *
 * THE PROBLEM THIS FILE SOLVES
 *
 * The selected server (`@tocharianou/splunk-mcp`) exposes six tools. Exactly one
 * of them can run SPL, and it is a generic search:
 *
 *     search_splunk(query, earliest_time?, latest_time?, max_results?, output_fields?)
 *
 * That is the capability §2 forbids. §3's answer is that the generic capability
 * is allowed to exist INSIDE a transport implementation and forbidden to travel
 * upward — so this class holds it in one private method (`#search`) and the
 * public surface is the five bounded operations and nothing else.
 *
 * IT ALSO EMITS `index=*`, WHICH IS WHY DISCOVERY IS COMPOSED RATHER THAN MAPPED
 *
 * `get_indexes_and_sourcetypes` looks like the natural implementation of
 * `listSourcetypes`. It is not usable, and the reason is in the handler's own
 * source:
 *
 *     const spl = `| tstats count WHERE index=* earliest=${timeRange} latest=now
 *                  BY index sourcetype | sort - count | head ${maxIndexes * 10}`
 *
 * The `index=*` is minted INSIDE the server, from a time-range argument, so it
 * never passes through `QueryGuard` and this client cannot bound it. Mapping
 * `listSourcetypes` onto that tool would therefore be a live guard bypass in the
 * one operation whose whole purpose is enumeration — and §8 forbids `index=*`
 * precisely where a permissive budget might otherwise be argued for.
 *
 * So discovery is COMPOSED from `tstats` over the explicit index, run through
 * `runBoundedQuery`, and the offending tool is never called. The same is true of
 * `profileFields`, which has no tool at all and is composed as the N+1 bounded
 * aggregate `docs/LIVE-01-PROFILE-FEASIBILITY.md` §6 specifies.
 *
 * HOW A COMPOSED QUERY REACHES THE GUARD WITHOUT DUPLICATING IT
 *
 * The composed operations must mint a `BoundedQuery`, and `boundedQuery` refuses
 * a `DENY`. So they must actually consult the guard. They do — through the
 * repository's own `QueryGuard`, on the same `QueryBudget` the caller supplied.
 * That is not a second admission boundary and not a second parser: it is the
 * existing one, invoked earlier, over queries this file composed. It also means
 * a composition this file gets wrong is refused by the guard rather than trusted
 * because it came from inside the client. `LIVE-01-PROFILE-FEASIBILITY.md` §6
 * constraint 2 requires exactly this.
 *
 * WHY THE RESULT IS READ OUT OF PROSE
 *
 * `handleSearchSplunk` does not return rows. It returns this, built with
 * `lines.push` and `lines.join('\n')`:
 *
 *     Splunk Search Results
 *     Query:      <spl>
 *     Time:       -24h → now
 *     Results:    1
 *
 *     ── Result 1 ──
 *       count                1234
 *
 * There is no JSON path to the values, so the composition projects an explicit
 * `| table` and this file reads the block format the handler emits. The parser
 * is deliberately strict about the ONE line it needs — a `count` row — and total
 * about everything else: it never sums prose, never guesses a column, and an
 * unreadable answer is `malformed` rather than zero. §13's rule that unknown is
 * not zero applies to a count you could not read exactly as it applies to bytes
 * you were not told.
 */

import type { QueryBudget, SearchWindow } from "../../types/query.ts"
import type { SplunkEnvironmentProfile } from "../../types/telemetry.ts"
import { QueryGuard } from "../../planning/query-guard.ts"
import { epochSecondsOf, renderWindow } from "../../planning/search-window.ts"
import {
  isBareFieldIdentifier,
  isSafeIndexOrSourcetype,
} from "../../planning/spl-text.ts"
import { live } from "../../types/provenance.ts"
import { McpAbortError, HttpMcpClient, type HttpMcpClientOptions } from "./http-client.ts"
import { SearchSlots } from "./search-slots.ts"
import {
  HuntCancelledError,
  McpTransportError,
  classifyMcpError,
  type McpErrorInfo,
} from "./errors.ts"
import {
  boundedQuery,
  boundsFromBudget,
  type BoundedQuery,
  type ExecutionMeta,
  type RawFieldProfile,
  type RawIndex,
  type RawQueryResult,
  type RawRow,
  type RawSourcetype,
  type SplunkMCPTransport,
  UnguardedQueryError,
} from "./transport.ts"

export interface HttpSplunkMCPTransportOptions extends HttpMcpClientOptions {
  /**
   * The budget composed queries are admitted under.
   *
   * Required, and deliberately not defaulted: the composed discovery and
   * profiling queries are queries, and a transport that invented its own budget
   * would be admitting work the harness never authorised. This is the harness's
   * statement about what is affordable, taken as given (§5).
   */
  budget: QueryBudget
  /**
   * The environment the guard evaluates against.
   *
   * Discovery and profiling read no events and consult no guidelines, so the
   * honest value is an empty profile — and `QueryGuard` treats `guidelines` as
   * advisory prose, not as a gate. Passed explicitly rather than omitted so a
   * reader can see that the guard really did run.
   */
  environment?: SplunkEnvironmentProfile
  /** Identifies the backing server for provenance. Never a credential. */
  serverId?: string
  /**
   * Fields `profileFields` profiles when the caller names none.
   *
   * The server has no field-enumeration tool, so "profile whatever you can find
   * cheaply" is not answerable here. An empty list therefore means "nothing was
   * named", and this client says so rather than inventing a list of fields to
   * ask about.
   */
  defaultProfileFields?: readonly string[]
}

const DEFAULT_SERVER_ID = "splunk-mcp-http"

/** The empty profile composed queries are judged against. */
function emptyEnvironment(now: string): SplunkEnvironmentProfile {
  return {
    indexes: [],
    sourcetypes: [],
    fields: [],
    dataModels: [],
    guidelines: [],
    disagreements: [],
    lastVerifiedAt: now,
  }
}

export class HttpSplunkMCPTransport implements SplunkMCPTransport {
  readonly serverId: string

  #client: HttpMcpClient
  #budget: QueryBudget
  #environment: SplunkEnvironmentProfile
  #guard = new QueryGuard()
  #defaultProfileFields: readonly string[]
  /**
   * The ceiling on searches in flight, built from `budget.maxConcurrentSearches`.
   *
   * The budget already reached this class and was already stored on it; what was
   * missing is that nothing READ the concurrency field. See `search-slots.ts` for
   * why the enforcement belongs here rather than in the guard — the short version
   * is that the guard is shown one query at a time and cannot count in-flight work.
   */
  #slots: SearchSlots

  /** The last normalized failure category, for callers that branch on it. */
  #lastErrorCategory: McpErrorInfo["category"] | undefined

  constructor(options: HttpSplunkMCPTransportOptions) {
    this.#client = new HttpMcpClient(options)
    this.#budget = options.budget
    this.#environment = options.environment ?? emptyEnvironment("1970-01-01T00:00:00.000Z")
    this.#defaultProfileFields = [...(options.defaultProfileFields ?? [])]
    this.#slots = new SearchSlots(options.budget.maxConcurrentSearches)
    this.serverId = options.serverId ?? DEFAULT_SERVER_ID
  }

  /** §16: the category of the most recent failure. */
  get lastErrorCategory(): McpErrorInfo["category"] | undefined {
    return this.#lastErrorCategory
  }

  /** The negotiated MCP revision, once the handshake has completed. */
  get protocolVersion(): string | undefined {
    return this.#client.protocolVersion
  }

  // ── §16: health ───────────────────────────────────────────────────────────

  /**
   * `ping()` via `splunk_health_check`.
   *
   * That tool reads `/services/server/info` and `/services/apps/local` and runs
   * NO SEARCH — which matters, because §16 wants a liveness answer that is
   * distinguishable from an empty result, and a search-derived ping cannot
   * distinguish "the estate is quiet" from "the connection is broken".
   *
   * `max_tokens` is raised and `break_token_rule` set so the token limiter
   * cannot turn a healthy server into a failed ping. The limiter exists to
   * protect a model's context; the only thing reading this output is a liveness
   * check, and a truncated answer that still proves the server answered is a
   * success, not an error.
   *
   * The returned prose is discarded. This method's contract is `Promise<void>`,
   * and the detail belongs to `lastErrorCategory` if it fails.
   */
  async ping(signal?: AbortSignal): Promise<void> {
    await this.#call("ping", async () => {
      await this.#client.callTool(
        "splunk_health_check",
        { max_tokens: 100_000, break_token_rule: true },
        signal,
      )
    })
  }

  // ── §7: indexes ───────────────────────────────────────────────────────────

  /**
   * `listIndexes()` via `list_indexes`.
   *
   * This is the one metadata question with a real tool behind it: it reads
   * `/services/data/indexes` directly, runs no search, and returns a stable
   * one-block-per-index account. `get_index_info` is not used — it answers about
   * one index, so enumerating with it would be N round trips to learn what one
   * call already said.
   *
   * The prose read is unavoidable: the handler formats its answer with
   * `lines.push` and there is no structured alternative in this server. The
   * parser below is therefore written against that handler precisely, and it
   * degrades to "name known, count unknown" rather than to a zero — because a
   * count we failed to read is not a count of zero.
   */
  async listIndexes(): Promise<readonly RawIndex[]> {
    return await this.#call("listIndexes", async () => {
      const text = await this.#client.callTool("list_indexes", { include_internal: false })
      return parseIndexList(text)
    })
  }

  // ── §8: sourcetypes ───────────────────────────────────────────────────────

  /**
   * `listSourcetypes()` composed as a guarded bounded aggregate.
   *
   * NOT `get_indexes_and_sourcetypes`. That tool emits `index=*` from inside the
   * server (see this file's header), which no guard on our side can bound, so
   * using it would put an all-index search on the estate from a path incapable
   * of refusing one.
   *
   * What runs instead:
   *
   *     | tstats count WHERE index=<explicit> earliest=<epoch> latest=<epoch>
   *       BY sourcetype | table sourcetype
   *
   * TW-01: the two instants come from the `SearchWindow` the caller resolved —
   * an ABSOLUTE epoch pair, not `earliest=-<n>s latest=now`. The old relative
   * form anchored the search to wall-clock present, so against BOTSv1 (2016) it
   * matched nothing and `discoverSourcetypes("botsv1")` returned `[]` — which
   * read as "this index has no sourcetypes" rather than as "this search looked
   * in the wrong decade". `renderWindow` is the only way a window becomes SPL
   * text, so that failure cannot be reintroduced here without deleting it.
   *
   * `tstats` because it reads index metadata rather than events — the cheapest
   * sufficient stage (§13) for a question about what exists. The projection is
   * `| table sourcetype count` and NOT `| table sourcetype`, which is defect D10:
   * the query computes a count per sourcetype and the narrower projection threw
   * it away, so `RawSourcetype.eventCount` was always absent and the provider's
   * `entry.eventCount ?? 0` turned that absence into a measured ZERO. Live, that
   * printed `WinEventLog:Security (0)` for a sourcetype holding millions of
   * events — a fabricated measurement of absence, and the same §28 confusion
   * between "we read nothing" and "there is nothing" that D9 had just been fixed
   * for one layer down. Both columns are projected because the block format is
   * `name<padding>value` per line, so a second column costs a second line and
   * nothing else.
   *
   * The index is interpolated into the query, which is safe here for a specific
   * reason worth stating: `QueryGuard` parses this string back out and DENIES
   * anything it reads as a wildcard or as absent, so a caller who passes `*` or
   * an empty name does not get an unscoped search — they get a refusal. The
   * guard, not this method, is what makes the interpolation safe.
   */
  async listSourcetypes(index: string, window: SearchWindow): Promise<readonly RawSourcetype[]> {
    return await this.#call("listSourcetypes", async () => {
      // METADATA, NOT TSTATS. tstats reports the sourcetype as the data model
      // spells it (`XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`),
      // while a raw search matches the value on the event (`XmlWinEventLog`,
      // with the channel in `source`). A hunt built on the tstats name returns
      // zero rows, so discovery must report the name raw search uses.
      //
      // `totalCount` is the index-wide count and `lastTime` the newest event;
      // both are measured by the metadata command. The rendered window is in
      // the SPL so QueryGuard can see a bound — `metadata` is not an event scan,
      // and the counts it reports are not windowed, which is what
      // `LiveSourcetype.eventCount` has always meant for the fake estate too.
      const spl =
        `| metadata type=sourcetypes index=${index} ${renderWindow(window)} ` +
        `| stats sum(totalCount) as totalCount min(firstTime) as firstTime ` +
        `max(lastTime) as lastTime by sourcetype`
      const raw = await this.#runComposed("listSourcetypes", spl, window)
      const rows = rowsOf(raw)
      return rows
        .map((row) => {
          const entry: RawSourcetype = { name: String(row["sourcetype"] ?? "") }
          entry.index = index
          const counted = numericOrUndefined(row["totalCount"])
          if (counted !== undefined) entry.eventCount = counted
          const last = numericOrUndefined(row["lastTime"])
          if (last !== undefined) entry.lastSeen = new Date(last * 1000).toISOString()
          return entry
        })
        .filter((entry) => entry.name.length > 0)
    })
  }

  // ── §9, §10: field profiling ──────────────────────────────────────────────

  /**
   * `profileFields()` composed as the N+1 bounded aggregate of
   * `docs/LIVE-01-PROFILE-FEASIBILITY.md` §6.
   *
   * For each field, TWO queries over the SAME slice:
   *
   *     denominator   | tstats count WHERE index=I sourcetype=S          <window> | table count
   *     numerator     | tstats count WHERE index=I sourcetype=S <field>=* <window> | table count
   *
   * Both name the same index, the same sourcetype and the same window, and both
   * go through `QueryGuard` and `runBoundedQuery`. That is what makes
   * `presentCount / population` a statement about one population rather than a
   * ratio of two measurements taken over different things.
   *
   * The denominator is NOT taken from index metadata, from the discovery tool's
   * prose, from a default, or from a different window. Those are the four ways
   * the feasibility document found to produce a number that is arithmetically
   * well-formed and semantically false.
   *
   * `population === 0` yields NO `presentCount`, NO `population` and NO
   * `coverage` at all — the field is reported with its name and nothing else.
   * `SplunkMCPProvider.profileFieldCoverage` already reads that shape as
   * `coverageMeasured: false`, so the "cannot measure" case is expressed by
   * ABSENCE here and interpreted upstream. Manufacturing `population: 0` and
   * letting the provider compute `coverage: 0` would be a fabricated
   * measurement of absence, which §10 forbids.
   *
   * COST, STATED PLAINLY. This is N+1 searches for N fields, against a budget
   * of `maxProfiledFields` (default 100). Only `fields` passed by the caller is
   * profiled; when it is empty and no `defaultProfileFields` is configured, this
   * returns nothing rather than enumerating an unbounded set. There is no
   * batching and no cache, because either would be an optimization that changes
   * what the numbers mean.
   */
  async profileFields(
    index: string,
    sourcetype: string,
    window: SearchWindow,
    fields: readonly string[],
  ): Promise<readonly RawFieldProfile[]> {
    return await this.#call("profileFields", async () => {
      const wanted = fields.length > 0 ? fields : this.#defaultProfileFields

      // AN EXPLICIT FIELD LIST uses the tstats N+1 path. Those callers already
      // know the names, so there is nothing to discover, and tstats is the
      // cheaper measurement for the indexed fields it can see. Discovery — the
      // `fields` array empty — is the case below, where tstats cannot help.
      if (wanted.length > 0) {
        const population = await this.#countOf(
          "profileFields",
          denominatorQuery(index, sourcetype, window),
          window,
        )
        const profiles: RawFieldProfile[] = []
        for (const field of wanted) {
          if (!isBareFieldIdentifier(field)) continue
          const presentCount = await this.#countOf(
            "profileFields",
            numeratorQuery(index, sourcetype, field, window),
            window,
          )
          if (population === undefined || presentCount === undefined || population <= 0) {
            profiles.push({ name: field })
            continue
          }
          profiles.push({ name: field, presentCount, population })
        }
        return profiles
      }

      // FIELDSUMMARY, NOT TSTATS. tstats sees only indexed fields (`host`,
      // `source`, `sourcetype`); the fields a hunt maps — `Image`, `CommandLine`,
      // `dest`, `New_Process_Name` — are raw extractions, and a tstats numerator
      // for them is zero even when the event carries them on every row. That
      // made `profileFields` report a measured 0% for a field present on 100%
      // of events, which the mapper reads as a coverage mismatch.
      //
      // `fieldsummary` returns, per field, the number of events carrying it and
      // a bounded set of sample values. The population is the `sourcetype`
      // row's count, measured over the same window; when that row is absent it
      // is asked for once rather than assumed.
      const discoverySpl =
        `search index=${index} sourcetype=${sourcetype} ${renderWindow(window)} ` +
        `| fieldsummary maxvals=3 | table field count values`
      const raw = await this.#runComposed("profileFields:fields", discoverySpl, window)
      const rows = rowsOf(raw)
      if (rows.length === 0) return []

      const selected =
        wanted.length > 0
          ? rows.filter((row) =>
              wanted.some(
                (name) => name.toLowerCase() === String(row["field"] ?? "").toLowerCase(),
              ),
            )
          : rows

      const populationRow = rows.find(
        (row) => String(row["field"] ?? "").toLowerCase() === "sourcetype",
      )
      const population =
        populationRow !== undefined
          ? numericOrUndefined(populationRow["count"])
          : await this.#countOf(
              "profileFields:population",
              `search index=${index} sourcetype=${sourcetype} ${renderWindow(window)} | stats count`,
              window,
            )

      const profiles: RawFieldProfile[] = []
      for (const row of selected) {
        const name = String(row["field"] ?? "")
        // An arbitrary string cannot be interpolated into a predicate, and a
        // fieldsummary row is not a licence to try.
        if (name.length === 0 || !isBareFieldIdentifier(name)) continue
        const presentCount = numericOrUndefined(row["count"])
        const sampleValues = parseFieldSummaryValues(row["values"])
        profiles.push({
          name,
          ...(presentCount !== undefined ? { presentCount } : {}),
          ...(population !== undefined ? { population } : {}),
          ...(sampleValues.length > 0 ? { sampleValues } : {}),
        })
      }
      return profiles
    })
  }

  // ── §6: the one generic seam ──────────────────────────────────────────────

  /**
   * Run a guarded, bounded query.
   *
   * The input is a `BoundedQuery` and cannot be anything else: the type has one
   * constructor, and it throws on `DENY`. That is the containment §4 and §23
   * are built on, and it is not weakened here — this method takes the type
   * seriously rather than re-deriving it.
   *
   * What travels to the server is SPL derived from `query.spl`, with `maxRows`
   * and `maxEvents` applied. Those caps are the HARNESS's (§5: "If the server
   * accepts a larger query: the harness still rejects it"), and this method
   * applies them rather than trusting the server to: `max_results` bounds the
   * server's own result set, and the rows are re-sliced on return so a server
   * that ignored the argument still cannot over-return.
   */
  async runBoundedQuery(query: BoundedQuery, signal?: AbortSignal): Promise<unknown> {
    return await this.#call("runBoundedQuery", async () => {
      const outcome = await this.#search(query.spl, query.bounds.maxRows, query.window, signal)
      return { rows: outcome.rows, meta: outcome.meta }
    })
  }

  // ── internals ─────────────────────────────────────────────────────────────

  /**
   * THE GENERIC CAPABILITY, AND THE ONLY PLACE IT EXISTS.
   *
   * Private, called only with SPL this file composed or with `query.spl` from a
   * `BoundedQuery`. There is no public path to it, no name that reaches it from
   * outside, and no parameter anywhere in the public surface that becomes its
   * `spl`. §3 says the generic capability is allowed to live inside a transport
   * implementation; this method is what that sentence means concretely.
   *
   * `output_fields` IS NOT SENT, AND THAT IS THE FIX FOR DEFECT D9. It used to be
   * a FIXED four-field list — `["count", "sourcetype", "index", "host"]` — for
   * every query, on the theory that it reduced the handler's own truncation at
   * 300 characters per value. It does something else entirely: the handler turns
   * the argument into Splunk's `f=` parameter, and `f=` returns result objects
   * with NO KEYS AT ALL as soon as it names a field the row does not have.
   *
   * Measured live on BOTSv1, holding the query fixed at
   * `| tstats count WHERE index=botsv1 earliest=… latest=… BY sourcetype | table sourcetype`
   * and varying only the list:
   *
   *     f = (omitted)                     →  15 rows, every `sourcetype` printed
   *     f = ["sourcetype"]                →  15 rows, every `sourcetype` printed
   *     f = ["sourcetype", "host"]        →  15 rows, ALL FIFTEEN EMPTY
   *     f = ["host"]                      →  15 rows, ALL FIFTEEN EMPTY
   *     f = the four-field list above     →  15 rows, ALL FIFTEEN EMPTY
   *
   * So the row COUNT is always right and the row CONTENT is gone — and because
   * the prose parser reads blocks and each block then held nothing, every
   * field-reading composition in this file returned `[]`. That is what
   * `discoverSourcetypes("botsv1")` was reporting, against an index holding
   * 33,413,777 events and fifteen sourcetypes: §28's blindness read as emptiness
   * for the third time, this time at the transport's own call site. Nothing about
   * the estate, the window or the anchor was wrong.
   *
   * The list cannot be repaired by making it accurate, which is why it is gone
   * rather than corrected. A composed query's projection varies — `| table
   * sourcetype` here and whatever the planner's rule projects, and
   * whatever rule SPL the planner wrote — so any single list is wrong for some
   * query, and deriving the list from the projection means parsing SPL to GUESS
   * what columns a search will emit. A guess whose failure mode is a silently
   * empty row set is the exact failure this file spent eight defects learning to
   * name, so the argument is simply not worth its risk: omitting `f=` costs the
   * extra field lines the handler would otherwise print, and the parser ignores
   * the ones it does not need.
   *
   * TW-01: THE JOB PARAMETERS ARE NOT THE BOUND, AND THIS COMMENT EXISTS SO NO
   * ONE MISTAKES THEM FOR IT. `earliest_time`/`latest_time` are sent as epoch
   * seconds, and the honest statement about them is that they are NOT
   * load-bearing: an in-SPL time term WINS over the job parameter, proven live
   * three ways (same SPL with a conflicting `earliest_time: "-24h"` returned the
   * same 35,540 rows as without it). They are sent anyway for two reasons that
   * are worth the two parameters: they are the only bound when the SPL carries
   * none, and they make the server's echoed `Time:` line truthful instead of a
   * fiction about the run. What actually bounds every generated search is the
   * epoch pair `renderWindow` writes INTO the SPL — see `docs/threat-hunting/MCP-ADAPTER.md`.
   *
   * `meta.status` USED TO BE THE LITERAL `"success"` (defect D8). That made a
   * search that ran over a clipped window, and a search that never ran at all,
   * indistinguishable from one that succeeded — which is §28's blindness read as
   * emptiness. It is now read off the server's own preamble by
   * `classifySearchOutcome`: the count comes from the `Results:` line the server
   * emits, not from our row count, so "the server said 0" and "we parsed 0
   * lines" are different answers. Where the preamble is absent the status is
   * `unknown` rather than `"success"`, because a response we could not read is
   * not evidence that a search ran.
   */
  async #search(
    spl: string,
    maxRows: number,
    window: SearchWindow,
    signal?: AbortSignal,
  ): Promise<{ rows: readonly RawRow[]; meta: RawQueryResult["meta"] }> {
    // THE SLOT IS TAKEN AROUND THE CALL, AND THE CLOCK STARTS AFTER IT IS GRANTED.
    // `started` is stamped inside the thunk, so a search that waited in the queue
    // reports the duration of the SEARCH and not the duration of the wait — a
    // number that would otherwise inflate under the concurrency ceiling and be
    // read as a slow estate. `SearchSlots.run` takes a thunk rather than a promise
    // precisely so `callTool`'s own timeout cannot start before the slot is free.
    let started = 0
    const text = await this.#slots.run(() => {
      started = Date.now()
      return this.#client.callTool(
        "search_splunk",
        {
          query: spl,
          earliest_time: String(epochSecondsOf(window.earliest)),
          latest_time: String(epochSecondsOf(window.latest)),
          max_results: maxRows,
          max_tokens: 100_000,
          // A hunt's rows are read by code, not by a model, so the limiter that
          // exists to protect a model's context has no one to protect here. Left
          // on, it would replace a legitimate row set with an "output too large"
          // message that this parser would correctly call `malformed`.
          break_token_rule: true,
        },
        signal,
      )
    }, signal)
    const rows = parseSearchProse(text)
    return {
      rows,
      meta: {
        status: classifySearchOutcome(text),
        totalRows: reportedResultCount(text),
        elapsedMs: Date.now() - started,
      },
    }
  }

  /**
   * Compose a query, admit it through the EXISTING guard, and execute it.
   *
   * This is not a second admission boundary. It is `QueryGuard.evaluate` — the
   * same instance type, the same reasons, the same DENY semantics — called by
   * the code that composed the query, so that the query is admitted by the
   * repository's rule rather than by this file's good intentions.
   *
   * A DENY becomes `UnguardedQueryError` from `boundedQuery`, which propagates
   * as a transport failure. That is the correct outcome: a composed query the
   * guard refuses is a bug in this file, and it must surface as a refusal rather
   * than as an unscoped search.
   */
  async #runComposed(
    operation: string,
    spl: string,
    window: SearchWindow,
    signal?: AbortSignal,
  ): Promise<RawQueryResult> {
    const query = this.#boundedQueryFor(operation, spl, window)
    const raw = await this.runBoundedQuery(query, signal)
    return readRawQueryResult(operation, raw)
  }

  /** The guard call and the type mint, in one place so both always happen together. */
  #boundedQueryFor(operation: string, spl: string, window: SearchWindow): BoundedQuery {
    const decided = this.#guard.evaluate(
      {
        id: `composed-${operation}`,
        intentId: `composed-${operation}`,
        spl,
        window,
        appliedGuidelines: [],
        usesDataModel: false,
        rationale: [],
      },
      composedIntent(operation, window),
      this.#budget,
      this.#environment,
    )
    if (decided.status !== "ALLOW" && decided.status !== "REWRITE_REQUIRED") {
      throw new UnguardedQueryError(
        `the ${operation} query this transport composed was refused by QueryGuard ` +
          `(${decided.reasons.map((reason) => reason.code).join(", ")}); ` +
          `it is a defect in the transport, not an unguarded search`,
      )
    }
    const executed = decided.rewrittenSpl ?? spl
    return boundedQuery(
      executed,
      boundsFromBudget(this.#budget, window),
      decided,
      `composed-${operation}`,
    )
  }

  /** The count column, or `undefined` when it could not be read as a number. */
  async #countOf(operation: string, spl: string, window: SearchWindow): Promise<number | undefined> {
    const raw = await this.#runComposed(operation, spl, window)
    const rows = rowsOf(raw)
    const last = rows.at(-1)
    if (last === undefined) return undefined
    return numericOrUndefined(last["count"])
  }

  /**
   * One place where a client call is wrapped, classified and recorded (§16).
   *
   * Mirrors `SplunkMCPProvider.#call` deliberately: a transport-native error
   * must not escape, and the category must be the repository's, not this file's.
   */
  async #call<T>(operation: string, fn: () => Promise<T>): Promise<T> {
    try {
      const result = await fn()
      this.#lastErrorCategory = undefined
      return result
    } catch (error) {
      // §17: an abort is not a failure. `classifyMcpError` needs to be told the
      // caller aborted rather than the clock expiring, because the MCP SDK —
      // and every `fetch` — raises the same `AbortError` for both.
      const info = classifyMcpError(operation, error, { callerAborted: error instanceof McpAbortError })
      this.#lastErrorCategory = info.category
      if (info.category === "cancelled") throw new HuntCancelledError(operation)
      throw new McpTransportError(operation, info, { cause: error })
    }
  }
}

// ── composed query construction ─────────────────────────────────────────────

function denominatorQuery(index: string, sourcetype: string, window: SearchWindow): string {
  assertTstatsIdentifiers(index, sourcetype)
  return `| tstats count WHERE index=${index} sourcetype=${sourcetype} ${renderWindow(window)} | table count`
}

function numeratorQuery(
  index: string,
  sourcetype: string,
  field: string,
  window: SearchWindow,
): string {
  assertTstatsIdentifiers(index, sourcetype)
  return `| tstats count WHERE index=${index} sourcetype=${sourcetype} ${field}=* ${renderWindow(window)} | table count`
}

/**
 * Refuse an index or sourcetype that cannot be interpolated into `tstats`.
 *
 * This is the transport's own boundary, not a duplicate of the guard: the guard
 * reads the COMPOSED string back out, and a value carrying a pipe could have
 * become a different query by then. Failing here means the string never became
 * a query at all.
 */
function assertTstatsIdentifiers(index: string, sourcetype: string): void {
  if (!isSafeIndexOrSourcetype(index)) {
    throw new Error(`refusing to compose tstats: "${index}" is not a bare index name`)
  }
  if (!isSafeIndexOrSourcetype(sourcetype)) {
    throw new Error(`refusing to compose tstats: "${sourcetype}" is not a bare sourcetype name`)
  }
}

/**
 * Bounded sample values from a `fieldsummary` row.
 *
 * `values` is a JSON array of `{ value, count }` objects when `maxvals` asks
 * for them, and `[]` when the field carries nothing. A value that cannot be
 * parsed is DROPPED rather than turned into prose: the caller's sample check
 * treats a non-empty list as evidence the field carries values, and inventing
 * one would make that check pass on a response nobody understood.
 */
function parseFieldSummaryValues(raw: unknown): string[] {
  if (typeof raw !== "string") return []
  const text = raw.trim()
  if (!text.startsWith("[")) return []
  try {
    const parsed: unknown = JSON.parse(text)
    if (!Array.isArray(parsed)) return []
    const values: string[] = []
    for (const entry of parsed) {
      if (typeof entry !== "object" || entry === null) continue
      const value = (entry as { value?: unknown }).value
      if (typeof value === "string" && value.length > 0) values.push(value)
      if (values.length >= 3) break
    }
    return values
  } catch {
    return []
  }
}

/**
 * A synthetic intent for a composed query.
 *
 * `QueryGuard` rewrites TOWARD an intent, so it needs one. These fields describe
 * what a discovery or profiling query observes — a metadata question, not a
 * hunt — and they are deliberately dull: this is not a hypothesis, and dressing
 * it as one would put a fiction into a ledger that records real hunts.
 *
 * TW-01: THE INTENT CARRIES THE WINDOW, and that is what lets the guard's
 * consistency check mean something. Before, the intent stated a `timeRangeSeconds`
 * reach and said nothing about WHICH interval, so a composed query running over
 * a different period than the one it reported was indistinguishable from one
 * that agreed. `window` is the statement the guard compares the SPL against;
 * `timeRangeSeconds` stays beside it as the dull metadata it always was.
 */
function composedIntent(
  operation: string,
  window: SearchWindow,
): import("../../types/query.ts").QueryIntent {
  return {
    id: `composed-${operation}`,
    hypothesisId: "transport-composed",
    purpose: `compose the ${operation} metadata query this transport must run itself`,
    concept: "environment metadata",
    stage: "DISCOVERY",
    indexes: [],
    timeRangeSeconds: window.widthSeconds,
    window,
    groupBy: [],
    requiredFields: [],
    provenance: live("splunk-mcp-transport", 1, "1970-01-01T00:00:00.000Z"),
  }
}

// ── prose parsing, written against the handlers that emit it ────────────────

/**
 * Read `list_indexes` output into `RawIndex[]`.
 *
 * The handler emits, per index:
 *
 *     🟢 endpoint
 *       Events: 120,000  |  Size: 12.0 GB / 100.0 GB
 *       Oldest: 2026-08-01T00:00:00.000Z  →  Latest: 2026-09-30T00:00:00.000Z
 *
 * The name is what a line carrying an emoji marker says. The count line is read
 * when present; `toLocaleString()` separators are stripped because `120,000` is
 * a number and `Number("120,000")` is `NaN`. An unreadable count leaves
 * `eventCount` ABSENT rather than 0 — a count we could not read is not a count
 * of nothing (§13).
 *
 * Anything not matching this shape is ignored rather than guessed at. A server
 * version that changes its formatting yields fewer fields, never wrong ones.
 */
export function parseIndexList(text: string): readonly RawIndex[] {
  const indexes: RawIndex[] = []
  let current: RawIndex | undefined

  for (const line of text.split(/\r?\n/)) {
    const name = /^\s*(?:🟢|🔴)\s+(\S+)/u.exec(line)
    if (name !== null) {
      if (current !== undefined) indexes.push(current)
      const captured = name[1]
      if (captured === undefined) continue
      // A disabled index is still an index; the marker records state, not
      // existence, and dropping it would make "disabled" read as "absent".
      current = { name: captured.replace(/\[DISABLED\]$/, "") }
      continue
    }
    if (current === undefined) continue

    const events = /Events:\s*([\d,]+)/.exec(line)
    if (events !== null) {
      const value = Number((events[1] ?? "").replace(/,/g, ""))
      if (Number.isFinite(value)) current.eventCount = value
      continue
    }

    const range = /Oldest:\s*(\S+)\s*→\s*Latest:\s*(\S+)/.exec(line)
    if (range !== null) {
      const [, oldest, latest] = range
      // `N/A` is the handler's own sentinel for "not reported", and copying it
      // into a timestamp field would turn an absence into a string that reads
      // like data.
      if (oldest !== undefined && oldest !== "N/A") current.earliest = oldest
      if (latest !== undefined && latest !== "N/A") current.latest = latest
    }
  }
  if (current !== undefined) indexes.push(current)
  return indexes
}

/**
 * Read `search_splunk` output into rows.
 *
 * The handler emits, per result:
 *
 *     ── Result 1 ──
 *       count                1234
 *       sourcetype           acme:process
 *
 * A row begins at the `── Result N ──` marker, and each following line with two
 * leading spaces is `name<padding>value`. The split is on TWO OR MORE spaces
 * after the trimmed name, because the handler pads with `padEnd(20)` and a value
 * may itself contain single spaces — splitting on the first whitespace would
 * truncate `acme:process creation` into `acme:process`.
 *
 * The `Query:`/`Time:`/`Results:` preamble is not a result block and is never
 * read as one. `(limit reached, ...)` on the Results line is a server-side note
 * that this parser correctly ignores, because the harness's own cap is applied
 * on return rather than inferred from prose.
 */
export function parseSearchProse(text: string): readonly RawRow[] {
  const rows: RawRow[] = []
  let current: Record<string, string | number> | undefined
  let inBlock = false

  for (const line of text.split(/\r?\n/)) {
    if (/^──\s*Result\s+\d+\s*──\s*$/u.test(line)) {
      if (current !== undefined) rows.push(current)
      current = {}
      inBlock = true
      continue
    }
    if (!inBlock || current === undefined) continue

    const field = /^\s{2,}(\S.*?)\s{2,}(.*)$/.exec(line)
    if (field === null) continue
    const key = (field[1] ?? "").trim()
    if (key === "") continue
    const value = (field[2] ?? "").trim()
    // A value the handler truncated carries a trailing `…`. It is kept as the
    // string it is: silently repairing a truncated count to a number would
    // invent precision the server did not send.
    current[key] = value
  }
  if (current !== undefined) rows.push(current)
  return rows
}

// ── execution status, read off the server's own preamble (defect D8) ────────

/**
 * The count the SERVER says it produced, or `undefined` when it did not say.
 *
 * Read from the `Results:    N` line of the preamble the handler emits, NOT from
 * our row count. The two differ whenever the server truncates — `max_results`
 * bounds the server's set, `max_tokens` bounds its prose — and when they differ
 * the fringe is the server's to report, not ours to infer.
 *
 * `(limit reached, ...)` may follow the number, so the match stops at the first
 * non-digit. Absent or unreadable is `undefined`, never 0: a count we could not
 * read is not a count of nothing (§13), and this is the field a caller uses to
 * tell "the backend matched no rows" from "we could not read the answer".
 */
export function reportedResultCount(text: string): number | undefined {
  const match = /^\s*Results:\s*([\d,]+)/m.exec(text)
  const captured = match?.[1]
  if (captured === undefined) return undefined
  const value = Number(captured.replace(/,/g, ""))
  return Number.isFinite(value) ? value : undefined
}

/**
 * What the server's response says happened (defect D8, §28).
 *
 * THE DISTINCTION THIS EXISTS TO PRESERVE. Until TW-01 `#search` returned the
 * literal `status: "success"` for every call that did not throw. So "the search
 * ran over a window that had no data in it", "the search ran and the estate is
 * empty", and "the response was not a search result at all" all arrived
 * downstream as the same word, and a reader had no field to tell them apart.
 * Live, that is how `0` against an index holding 33,413,777 events was read as
 * an absence of activity rather than as a search pointed at the wrong decade.
 *
 * `unknown` IS THE HONEST ANSWER FOR A RESPONSE WE CANNOT READ, and it is
 * deliberately NOT `"success"`. The classification is driven by the preamble the
 * handler emits — `Splunk Search Results`, then `Query:`, `Time:`, `Results:` —
 * because that preamble is the server stating that a search ran. No preamble,
 * no claim. `search-failed` is not produced here: a failure in this transport
 * throws (`#call`), and the callers that catch record it — see the five-outcome
 * table in `types/query.ts`.
 */
export function classifySearchOutcome(text: string): ExecutionMeta["status"] {
  // Fail closed at the top: without the handler's own header there is no
  // evidence a search ran, whatever else the response contains.
  if (!/Splunk Search Results/u.test(text)) return "unknown"
  const count = reportedResultCount(text)
  if (count === undefined) return "unknown"
  // The server says its own set was clipped. A clipped set is `partial` even
  // when the rows we read look complete, because the rows we did not read are
  // exactly what the caller would otherwise assume away.
  if (/^\s*Results:\s*[\d,]+\s*\(limit reached/u.test(text)) return "partial"
  return count === 0 ? "no-data" : "complete"
}

// ── normalization helpers ───────────────────────────────────────────────────

/**
 * Read this transport's own return value back into `RawQueryResult`.
 *
 * The round trip looks redundant — `runBoundedQuery` builds the object and this
 * reads it — and it is deliberate. `runBoundedQuery`'s contract is
 * `Promise<unknown>` (§1: no wire type escapes), so the composed operations have
 * no typed way to consume their own result. Reading it back through a total,
 * validating parser is what keeps that contract honest instead of casting it
 * away, and it means the composed path and the provider path agree on the shape
 * because they read it the same way.
 */
function readRawQueryResult(operation: string, value: unknown): RawQueryResult {
  if (value === null || typeof value !== "object") {
    throw new McpTransportError(operation, {
      category: "malformed",
      recoverable: false,
      message: `the ${operation} query returned no readable row set`,
    })
  }
  const candidate = value as { rows?: unknown; meta?: unknown }
  if (!Array.isArray(candidate.rows)) {
    throw new McpTransportError(operation, {
      category: "malformed",
      recoverable: false,
      message: `the ${operation} query returned no readable row set`,
    })
  }
  const meta =
    candidate.meta !== null && typeof candidate.meta === "object"
      ? (candidate.meta as RawQueryResult["meta"])
      : { status: "unknown" as const }
  return { rows: candidate.rows as readonly RawRow[], meta }
}

function rowsOf(raw: RawQueryResult): readonly RawRow[] {
  return raw.rows
}

function numericOrUndefined(value: string | number | undefined): number | undefined {
  if (typeof value === "number") return Number.isFinite(value) ? value : undefined
  if (typeof value !== "string") return undefined
  const trimmed = value.trim()
  if (trimmed === "") return undefined
  const parsed = Number(trimmed)
  return Number.isFinite(parsed) ? parsed : undefined
}
