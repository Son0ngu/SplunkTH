/**
 * The live evidence-plane adapter — brief TH6A §16, §22, §23.
 *
 * These tests run against a FAKE MCP TRANSPORT, so no network and no Splunk
 * are required (§22). They prove the path
 *
 *     MCP response → SplunkMCPProvider → normalized SplunkProvider result
 *
 * for each bounded operation, and — more importantly — that the operations the
 * adapter must NOT have are not merely undocumented but UNEXPRESSIBLE.
 *
 * WHY THE FAKE TRANSPORT IS THE RIGHT TEST DOUBLE
 *
 * The thing worth testing is not "does the adapter call MCP correctly" — that
 * is verified once, live, and cannot be verified here. It is that the adapter
 * holds the contract: that it normalizes rather than passes through, that it
 * clamps to the HARNESS budget rather than the backend's, and that no response
 * shape can travel upward. A fake transport that returns deliberately
 * over-large, under-specified and malformed responses is exactly the instrument
 * for that, and it is one a live server could never be asked to produce on
 * demand.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { SplunkMCPProvider } from "../../src/threat-hunting/splunk/splunk-mcp-provider.ts"
import { guardedSearch } from "../../src/threat-hunting/splunk/splunk-provider.ts"
import {
  estateWindowField,
  searchWindow,
} from "../../src/threat-hunting/planning/search-window.ts"
import {
  HuntCancelledError,
  McpTransportError,
  classifyMcpError,
  scrubMessage,
} from "../../src/threat-hunting/splunk/mcp/errors.ts"
import {
  UnguardedQueryError,
  boundedQuery,
  boundsFromBudget,
} from "../../src/threat-hunting/splunk/mcp/transport.ts"
import type {
  BoundedQuery,
  RawFieldProfile,
  RawIndex,
  RawSourcetype,
  SplunkMCPTransport,
} from "../../src/threat-hunting/splunk/mcp/transport.ts"
import type { QueryBudget, SearchWindow } from "../../src/threat-hunting/types/query.ts"
import { allow, deny, rewrite } from "../helpers/guard-decisions.ts"

// ── the fake transport (§22: no network required) ───────────────────────────

/**
 * A transport that answers from a fixed script and records what it was asked.
 *
 * `runBoundedQuery` deliberately returns `unknown`, which is what forces every
 * test's response through the adapter's parser — the same path a real MCP
 * response takes, with no wire type available to shortcut it.
 */
class FakeMcpTransport implements SplunkMCPTransport {
  readonly serverId = "fake-mcp"
  readonly queries: BoundedQuery[] = []
  readonly calls: string[] = []

  indexes: readonly RawIndex[] = [
    { name: "endpoint", eventCount: 120_000, earliest: "2026-08-01T00:00:00.000Z" },
    { name: "auth", eventCount: 44_000 },
    // NOT in the allowlist. Present so an unfiltered adapter would leak it.
    { name: "secret-index", eventCount: 9_000 },
  ]
  sourcetypes: readonly RawSourcetype[] = [
    { name: "acme:process", index: "endpoint", eventCount: 12_000, lastSeen: "2026-09-20T00:00:00.000Z" },
    { name: "acme:file", index: "endpoint", eventCount: 3_000 },
  ]
  fields: readonly RawFieldProfile[] = [
    { name: "process_name", presentCount: 98, population: 100, sampleValues: ["powershell.exe", "cmd.exe"] },
    { name: "parent_process_name", presentCount: 12, population: 100 },
    // No counts at all — the §10 "cannot measure" case.
    { name: "signature_status" },
  ]
  response: unknown = {
    rows: [{ host_name: "host-014", count: "3" }],
    columns: ["host_name", "count"],
    // TW-01 (defect D8): the transport's status vocabulary is
    // `complete | no-data | partial | search-failed | unknown`. `"success"` no
    // longer exists and would normalize to `unknown`, so a successful search is
    // stated as `complete` — which is what a caller must now read it as.
    meta: { totalEvents: 3, elapsedMs: 120, status: "complete" },
  }
  failWith: unknown
  pingFails: unknown

  async listIndexes(): Promise<readonly RawIndex[]> {
    this.calls.push("listIndexes")
    if (this.failWith !== undefined) throw this.failWith
    return this.indexes
  }

  async listSourcetypes(index: string, _window: SearchWindow): Promise<readonly RawSourcetype[]> {
    this.calls.push(`listSourcetypes:${index}`)
    if (this.failWith !== undefined) throw this.failWith
    return this.sourcetypes.map((entry) => ({ ...entry, index }))
  }

  async profileFields(
    index: string,
    sourcetype: string,
    _window: SearchWindow,
    _fields: readonly string[],
  ): Promise<readonly RawFieldProfile[]> {
    this.calls.push(`profileFields:${index}:${sourcetype}`)
    if (this.failWith !== undefined) throw this.failWith
    return this.fields
  }

  async runBoundedQuery(query: BoundedQuery, _signal?: AbortSignal): Promise<unknown> {
    this.queries.push(query)
    if (this.failWith !== undefined) throw this.failWith
    return this.response
  }

  async ping(): Promise<void> {
    this.calls.push("ping")
    if (this.pingFails !== undefined) throw this.pingFails
  }
}

const BUDGET: QueryBudget = {
  maxLookbackSeconds: 7 * 24 * 60 * 60,
  maxResultRows: 100,
  maxRawEvents: 20,
  maxConcurrentSearches: 1,
  allowAllIndexes: false,
  allowRawEvidence: true,
  maxEvidenceSamples: 10,
}

/**
 * The interval the hand-built searches in this file run over.
 *
 * TW-01 made `GuardedSearch.window` REQUIRED: the repo's proof that a query was
 * authorised now also says WHEN it looks, so a caller can no longer hand the
 * provider SPL naming one period while holding a budget naming another. A fixed
 * pair keeps the fixtures deterministic — `Date.now()` here would race the
 * assertions on the window the provider copies onto its result metadata.
 */
const WINDOW: SearchWindow = searchWindow("2026-08-31T00:00:00.000Z", "2026-09-01T00:00:00.000Z")

function provider(
  transport: FakeMcpTransport,
  overrides: Partial<ConstructorParameters<typeof SplunkMCPProvider>[0]> = {},
): SplunkMCPProvider {
  return new SplunkMCPProvider({
    transport,
    discoveryIndexes: ["endpoint", "auth"],
    now: () => new Date("2026-09-23T00:00:00.000Z"),
    ...overrides,
  })
}

function guarded(spl: string, budget: QueryBudget = BUDGET) {
  return guardedSearch(spl, budget, allow(), WINDOW)
}

// ── the estate window survives the adapter ──────────────────────────────────

describe("the adapter publishes the configured estate window", () => {
  it("estateWindowField() reads it off the provider", () => {
    // The CLI composes the environment profile with `estateWindowField(splunk)`,
    // and that composition is what anchors every search window to the estate's
    // own domain instead of wall-clock now. A provider that keeps the window in
    // a private field satisfies every other test here — it is only this getter,
    // reached through the same helper the CLI uses, that makes the anchor exist
    // at the layer that consumes it.
    const configured = {
      earliest: "2016-08-01T00:00:00.000Z",
      latest: "2016-08-29T05:58:59.000Z",
    }
    const instance = provider(new FakeMcpTransport(), { estateWindow: configured })

    assert.deepEqual(estateWindowField(instance), { estateWindow: configured })
  })

  it("reports nothing when no window is configured", () => {
    // Undefined must stay undefined rather than becoming an empty object: the
    // CLI spreads it into a profile, and `{estateWindow: undefined}` would tell
    // the window resolver the estate has a domain it cannot name.
    assert.deepEqual(estateWindowField(provider(new FakeMcpTransport())), {})
  })
})

// ── §7: index discovery ─────────────────────────────────────────────────────

describe("§7 — discoverIndexes normalizes MCP metadata into domain types", () => {
  it("returns indexes with a discovery window and no wire fields", async () => {
    const transport = new FakeMcpTransport()
    const indexes = await provider(transport).discoverIndexes()

    assert.deepEqual(indexes.map((index) => index.name), ["endpoint", "auth"])
    for (const index of indexes) {
      // §7: every index carries the window its count was taken over, so a
      // reader can tell "0 events" from "no count reported".
      assert.equal(index.overSeconds, 24 * 60 * 60)
      assert.equal(typeof index.eventCount, "number")
    }
  })

  it("applies the discovery allowlist rather than trusting the backend", async () => {
    // §8: the transport returns `secret-index` because the fake is scripted to
    // return the whole estate. The adapter must not pass it through — an
    // unfiltered adapter turns discovery into an estate-wide metadata scrape.
    const transport = new FakeMcpTransport()
    const indexes = await provider(transport).discoverIndexes()
    assert.ok(
      !indexes.some((index) => index.name === "secret-index"),
      "an index outside the allowlist reached discovery",
    )
  })

  it("reports an unreported event count as 0, never as an invented number", async () => {
    const transport = new FakeMcpTransport()
    transport.indexes = [{ name: "endpoint" }]
    const indexes = await provider(transport).discoverIndexes()
    const [endpoint] = indexes
    assert.ok(endpoint !== undefined)
    assert.equal(endpoint.eventCount, 0)
    // The window is still reported, which is what distinguishes "no events"
    // from "the backend told us nothing".
    assert.equal(endpoint.overSeconds, 86_400)
  })

  it("refuses to construct without a discovery allowlist", () => {
    const transport = new FakeMcpTransport()
    assert.throws(
      () => provider(transport, { discoveryIndexes: [] }),
      /non-empty discoveryIndexes allowlist/,
    )
  })
})

// ── §8: sourcetype discovery ────────────────────────────────────────────────

describe("§8 — discoverSourcetypes requires an explicit index scope", () => {
  it("scopes discovery to a named index", async () => {
    const transport = new FakeMcpTransport()
    const sourcetypes = await provider(transport).discoverSourcetypes("endpoint")

    assert.deepEqual(sourcetypes.map((entry) => entry.name), ["acme:process", "acme:file"])
    assert.ok(transport.calls.includes("listSourcetypes:endpoint"))
    for (const entry of sourcetypes) assert.equal(entry.index, "endpoint")
  })

  it("refuses an all-index scope rather than widening it", async () => {
    // §8: "No index=* unless QueryBudget explicitly permits it." Discovery
    // REFUSES rather than silently substituting an allowlist member, because
    // substituting would hide the caller's bug behind a plausible result.
    const transport = new FakeMcpTransport()
    await assert.rejects(
      () => provider(transport).discoverSourcetypes("*"),
      (error: unknown) =>
        error instanceof McpTransportError && error.category === "rejected",
    )
    assert.ok(
      !transport.calls.some((call) => call.endsWith(":*")),
      "an all-index scope reached the transport",
    )
  })

  it("fans out over the allowlist when no index is named", async () => {
    const transport = new FakeMcpTransport()
    const sourcetypes = await provider(transport).discoverSourcetypes()
    assert.ok(transport.calls.includes("listSourcetypes:endpoint"))
    assert.ok(transport.calls.includes("listSourcetypes:auth"))
    assert.ok(sourcetypes.length >= 2)
  })

  it("does not invent a lastSeen the backend did not report", async () => {
    // A sourcetype seen in a 24h window is known to have appeared at least at
    // the window's start. Claiming `now` would assert more than the search
    // established, so the window start is the honest value.
    //
    // TW-01: that window is now anchored by the configured `estateWindow`, not
    // by the injected `now` (which only stamps `verifiedAt` now). With no domain
    // configured the anchor is the WALL CLOCK, so this assertion would depend on
    // the day it ran. Configuring the domain fixes the window — and therefore
    // which instant the fallback names — to the estate's own present.
    const transport = new FakeMcpTransport()
    const sourcetypes = await provider(transport, {
      estateWindow: { earliest: "2026-01-01T00:00:00.000Z", latest: "2026-09-23T00:00:00.000Z" },
    }).discoverSourcetypes("endpoint")
    const acmeFile = sourcetypes.find((entry) => entry.name === "acme:file")
    assert.ok(acmeFile !== undefined)
    // `[latest - 24h, latest)`, so the start of the searched window is this.
    assert.equal(acmeFile.lastSeen, "2026-09-22T00:00:00.000Z")
  })
})

// ── §9, §10: field profiling ────────────────────────────────────────────────

describe("§10 — field coverage is reported with its denominator", () => {
  it("computes coverage from counts rather than trusting a bare fraction", async () => {
    const transport = new FakeMcpTransport()
    const detail = await provider(transport).profileFieldCoverage("acme:process", "endpoint")

    const processName = detail.find((entry) => entry.field === "process_name")
    assert.ok(processName !== undefined)
    assert.equal(processName.coverage, 0.98)
    assert.equal(processName.presentCount, 98)
    assert.equal(processName.population, 100)
    assert.equal(processName.coverageMeasured, true)
    // §10: the WINDOW travels with the measurement, not just the fraction.
    assert.equal(processName.overSeconds, 24 * 60 * 60)
  })

  it("measures the sparse field that an existence check would pass", async () => {
    // The §10 mismatch in its live form: `parent_process_name` EXISTS, so any
    // existence check succeeds, and only coverage reveals it is present on 12%
    // of events. This is the field that makes a query silently drop 88% of the
    // events it should have examined.
    const transport = new FakeMcpTransport()
    const detail = await provider(transport).profileFieldCoverage("acme:process", "endpoint")
    const parent = detail.find((entry) => entry.field === "parent_process_name")
    assert.ok(parent !== undefined)
    assert.equal(parent.coverage, 0.12)
    assert.equal(parent.coverageMeasured, true)
  })

  it("marks coverage unmeasured rather than fabricating a fraction", async () => {
    // §10: no counts and no stated fraction means coverage is NOT a measurement.
    // Reporting 0 without the flag would read as "this field is absent", which
    // is a different — and false — claim.
    const transport = new FakeMcpTransport()
    const detail = await provider(transport).profileFieldCoverage("acme:process", "endpoint")
    const signature = detail.find((entry) => entry.field === "signature_status")
    assert.ok(signature !== undefined)
    assert.equal(signature.coverage, 0)
    assert.equal(signature.coverageMeasured, false)
    assert.equal(signature.presentCount, undefined)
    assert.equal(signature.population, undefined)
  })

  it("bounds sample values and stamps live provenance", async () => {
    const transport = new FakeMcpTransport()
    const profiles = await provider(transport, { maxSampleValues: 1 }).profileFields(
      "acme:process",
      "endpoint",
    )
    const processName = profiles.find((entry) => entry.name === "process_name")
    assert.ok(processName !== undefined)
    assert.equal(processName.sampleValues.length, 1)
    assert.equal(processName.sourcetype, "acme:process")
    assert.equal(processName.verifiedAt, "2026-09-23T00:00:00.000Z")
  })

  it("caps the number of fields profiled", async () => {
    const transport = new FakeMcpTransport()
    const profiles = await provider(transport, { maxProfiledFields: 2 }).profileFields(
      "acme:process",
      "endpoint",
    )
    assert.equal(profiles.length, 2)
  })
})

// ── §4, §5, §11: aggregate search ───────────────────────────────────────────

describe("§11 — aggregate search normalizes and clamps to the harness budget", () => {
  it("returns a domain result carrying execution metadata", async () => {
    const transport = new FakeMcpTransport()
    const result = await provider(transport).runAggregateSearch(
      guarded('search index=endpoint sourcetype=acme:process | stats count by host_name'),
    )

    assert.deepEqual(result.columns, ["host_name", "count"])
    assert.equal(result.rows.length, 1)
    // §13: metadata the backend reported is preserved.
    assert.equal(result.meta.elapsedMs, 120)
    assert.equal(result.meta.executedSpl.includes("index=endpoint"), true)
  })

  it("re-slices to the budget even when the transport ignores its bounds", async () => {
    // §5: "If the server accepts a larger query: the harness still rejects it."
    // The fake returns 500 rows against a 3-row budget — a backend that ignored
    // `bounds.maxRows`. The adapter must clamp on the way OUT, because a
    // backend is not a security boundary.
    const transport = new FakeMcpTransport()
    transport.response = {
      rows: Array.from({ length: 500 }, (_, index) => ({ host_name: `host-${index}`, count: "1" })),
      columns: ["host_name", "count"],
      meta: { totalEvents: 500 },
    }
    const tight: QueryBudget = { ...BUDGET, maxResultRows: 3 }
    const result = await provider(transport).runAggregateSearch(
      guarded("search index=endpoint | stats count by host_name", tight),
    )
    assert.equal(result.rows.length, 3)
    assert.equal(result.meta.returnedRows, 3)
  })

  it("carries the backend's pre-cap row count beside what it actually returned", async () => {
    // TASK 1.5: `returnedRows` is post-cap, so on its own it cannot say the
    // adapter clamped. The backend's own `totalRows` is carried through as
    // `preCapRows` so the reducer can report the drop.
    const transport = new FakeMcpTransport()
    transport.response = {
      rows: Array.from({ length: 500 }, (_, index) => ({ host_name: `host-${index}`, count: "1" })),
      columns: ["host_name", "count"],
      meta: { totalEvents: 500, totalRows: 500, status: "complete" },
    }
    const tight: QueryBudget = { ...BUDGET, maxResultRows: 3 }
    const result = await provider(transport).runAggregateSearch(
      guarded("search index=endpoint | stats count by host_name", tight),
    )
    assert.equal(result.meta.returnedRows, 3)
    assert.equal(result.meta.preCapRows, 500)
  })

  it("leaves preCapRows absent when the backend reported no row count", async () => {
    // Absence is not zero. The default fixture's meta carries `totalEvents`
    // only; inventing `preCapRows: 1` from the returned rows would make every
    // search look capped.
    const transport = new FakeMcpTransport()
    const result = await provider(transport).runAggregateSearch(
      guarded("search index=endpoint | stats count by host_name"),
    )
    assert.equal(result.meta.preCapRows, undefined)
  })

  it("passes the budget's bounds to the transport, not the server's capability", async () => {
    const transport = new FakeMcpTransport()
    await provider(transport).runAggregateSearch(
      guarded("search index=endpoint | stats count by host_name"),
    )
    const [query] = transport.queries
    assert.ok(query !== undefined)
    // TW-01: `bounds` now carries the resolved window too, so this deepEqual
    // also asserts the interval travelled with the bounds rather than only the
    // row/byte caps.
    assert.deepEqual(query.bounds, boundsFromBudget(BUDGET, WINDOW))
    // §5: the transport is TOLD the harness's ceiling.
    assert.equal(query.bounds.maxLookbackSeconds, BUDGET.maxLookbackSeconds)
    assert.equal(query.bounds.allowAllIndexes, false)
  })

  it("leaves scannedBytes absent when the backend did not report it", async () => {
    // §13: "Do NOT invent byte-scan estimates when unavailable." The fixture's
    // meta has no `scannedBytes`, so it must be absent — not 0, and not derived
    // from the row count.
    const transport = new FakeMcpTransport()
    const result = await provider(transport).runAggregateSearch(
      guarded("search index=endpoint | stats count by host_name"),
    )
    assert.equal(result.meta.scannedBytes, undefined)
  })

  it("preserves the guard status it was handed", async () => {
    const transport = new FakeMcpTransport()
    await provider(transport).runAggregateSearch(
      guardedSearch("search index=endpoint | stats count", BUDGET, rewrite(), WINDOW),
    )
    const [query] = transport.queries
    assert.ok(query !== undefined)
    assert.equal(query.guardStatus, "REWRITE_REQUIRED")
  })
})

// ── §12: evidence search ────────────────────────────────────────────────────

describe("§12 — evidence search stays budget-constrained", () => {
  it("clamps raw events to the tighter of the two caps", async () => {
    const transport = new FakeMcpTransport()
    transport.response = {
      rows: Array.from({ length: 200 }, (_, index) => ({ host_name: `host-${index}`, _time: "t" })),
      meta: { totalEvents: 200 },
    }
    // maxRawEvents 20, maxEvidenceSamples 10 → 10 binds.
    const result = await provider(transport).runEvidenceSearch(
      guarded('search index=endpoint host_name="host-014"'),
    )
    assert.equal(result.events.length, 10)
    assert.equal(result.meta.returnedRows, 10)
    // The total is the BACKEND's count, not the returned count — so a caller
    // can still see how much was not retrieved.
    assert.equal(result.meta.totalEvents, 200)
  })

  it("refuses raw evidence when the budget forbids it", async () => {
    // §12: the adapter re-checks `allowRawEvidence` itself rather than relying
    // on the guard having run. Two independent refusals at a boundary.
    const transport = new FakeMcpTransport()
    const noRaw: QueryBudget = { ...BUDGET, allowRawEvidence: false }
    await assert.rejects(
      () => provider(transport).runEvidenceSearch(guarded("search index=endpoint", noRaw)),
      (error: unknown) =>
        error instanceof McpTransportError &&
        error.category === "rejected" &&
        /does not allow raw evidence/.test(error.message),
    )
    assert.equal(transport.queries.length, 0, "a forbidden evidence search reached the transport")
  })

  it("normalizes event values to strings", async () => {
    const transport = new FakeMcpTransport()
    transport.response = {
      rows: [{ host_name: "host-014", count: 3 }],
      meta: { totalEvents: 1 },
    }
    const result = await provider(transport).runEvidenceSearch(
      guarded("search index=endpoint"),
    )
    const [event] = result.events
    assert.ok(event !== undefined)
    assert.equal(typeof event["count"], "string")
    assert.equal(event["count"], "3")
  })
})

// ── §16: the failure model ──────────────────────────────────────────────────

describe("§16 — MCP failures normalize into domain errors", () => {
  it("classifies an auth failure and marks it unrecoverable", async () => {
    const transport = new FakeMcpTransport()
    transport.failWith = new Error("401 Unauthorized")
    await assert.rejects(
      () => provider(transport).discoverIndexes(),
      (error: unknown) =>
        error instanceof McpTransportError &&
        error.category === "auth" &&
        // A wrong credential will still be wrong on retry, so retrying is cost.
        error.recoverable === false,
    )
  })

  it("classifies a connection failure as recoverable", async () => {
    const transport = new FakeMcpTransport()
    transport.failWith = new Error("connect ECONNREFUSED 127.0.0.1:8089")
    await assert.rejects(
      () => provider(transport).discoverIndexes(),
      (error: unknown) =>
        error instanceof McpTransportError &&
        error.category === "connection" &&
        error.recoverable === true,
    )
  })

  it("distinguishes a malformed response from a failed execution", async () => {
    // The query may have run perfectly; we simply cannot read the answer.
    // Conflating the two makes the loop escalate a stage for the wrong reason.
    const transport = new FakeMcpTransport()
    transport.response = { notRows: true }
    await assert.rejects(
      () => provider(transport).runAggregateSearch(guarded("search index=endpoint | stats count")),
      (error: unknown) =>
        error instanceof McpTransportError && error.category === "malformed",
    )
  })

  it("files an unclassifiable error as `unknown`, never as `execution`", async () => {
    const info = classifyMcpError("discoverIndexes", new Error("something wholly unexpected"))
    assert.equal(info.category, "unknown")
  })

  it("exposes the failure category without parsing prose", async () => {
    const transport = new FakeMcpTransport()
    transport.failWith = new Error("401 Unauthorized")
    const adapter = provider(transport)
    await assert.rejects(() => adapter.discoverIndexes())
    // §16: the loop can branch on this rather than pattern-matching a message.
    assert.equal(adapter.lastErrorCategory, "auth")
  })

  it("classifies a caller cancellation as cancelled, not as a timeout", () => {
    const abort = new Error("The operation was aborted")
    abort.name = "AbortError"
    const cancelled = classifyMcpError("runBoundedQuery", abort, { callerAborted: true })
    assert.equal(cancelled.category, "cancelled")
    // §17: the same AbortError without a caller abort is the transport's timeout.
    const timedOut = classifyMcpError("runBoundedQuery", abort)
    assert.equal(timedOut.category, "timeout")
    assert.equal(timedOut.recoverable, true)
  })

  it("carries the operation name for diagnostics", async () => {
    const transport = new FakeMcpTransport()
    transport.failWith = new Error("ECONNREFUSED")
    await assert.rejects(
      () => provider(transport).profileFields("acme:process", "endpoint"),
      (error: unknown) => error instanceof McpTransportError && error.operation === "profileFields",
    )
  })
})

// ── §19: nothing credential-shaped is retained ──────────────────────────────

describe("§19 — no credential survives into an error or a warning", () => {
  it("scrubs an echoed Authorization header", () => {
    const scrubbed = scrubMessage("failed: Authorization: Bearer abc123def456ghi789jkl012")
    assert.ok(!scrubbed.includes("abc123def456ghi789jkl012"))
    assert.ok(scrubbed.includes("[redacted]"))
  })

  it("scrubs a bare Splunk session key with no label around it", () => {
    // A Splunk session key is a long opaque string, and a client library that
    // prints one gives no `token=` to match on. This is the over-eager rule,
    // and it earns its place: the ledger is written to disk.
    const key = "eyJraWQiOiJzcGx1bmsifQ.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    const scrubbed = scrubMessage(`request failed using ${key}`)
    assert.ok(!scrubbed.includes(key), `session key survived scrubbing: ${scrubbed}`)
  })

  it("never puts a credential in a normalized error message", async () => {
    const transport = new FakeMcpTransport()
    transport.failWith = new Error("401 Unauthorized: token=ABC123SECRETVALUE")
    const adapter = provider(transport)
    await assert.rejects(
      () => adapter.discoverIndexes(),
      (error: unknown) => {
        assert.ok(error instanceof McpTransportError)
        assert.ok(
          !error.message.includes("ABC123SECRETVALUE"),
          `credential leaked into the error message: ${error.message}`,
        )
        return true
      },
    )
  })

  it("scrubs backend warnings before they are retained", async () => {
    const transport = new FakeMcpTransport()
    transport.response = {
      rows: [{ count: "1" }],
      meta: { warnings: ["search used token=SUPERSECRET123456"] },
    }
    const result = await provider(transport).runAggregateSearch(
      guarded("search index=endpoint | stats count"),
    )
    assert.ok(!JSON.stringify(result.meta).includes("SUPERSECRET123456"))
  })
})

// ── §23: the bypass regression (CRITICAL) ───────────────────────────────────

describe("§23 — unguarded execution is not expressible", () => {
  it("has no runRaw / search / executeAnyQuery method", () => {
    // The §23 regression. This is a STRUCTURAL check rather than a behavioural
    // one: the claim is not that `runRaw` throws, but that it does not exist.
    // A method that threw would still be a method a caller could reach, and
    // §2 forbids the capability being reachable at all.
    const adapter = provider(new FakeMcpTransport())
    const surface = new Set([
      ...Object.getOwnPropertyNames(adapter),
      ...Object.getOwnPropertyNames(Object.getPrototypeOf(adapter) as object),
    ])
    for (const forbidden of [
      "runRaw",
      "runSpl",
      "runSPL",
      "search",
      "executeAnyQuery",
      "execute",
      "runAnySpl",
      "query",
      "callTool",
      "runUnboundedQuery",
    ]) {
      assert.ok(!surface.has(forbidden), `SplunkMCPProvider exposes ${forbidden}()`)
    }
  })

  it("exposes exactly the bounded contract, and nothing more", () => {
    const adapter = provider(new FakeMcpTransport())
    const surface = new Set([
      ...Object.getOwnPropertyNames(adapter),
      ...Object.getOwnPropertyNames(Object.getPrototypeOf(adapter) as object),
    ])
    const allowed = new Set([
      "constructor",
      "sourceId",
      "lastErrorCategory",
      // Read-only publication of the configured estate domain. The CLI spreads
      // it into the environment profile, so every window is anchored to the
      // estate; it exposes a value the caller already configured, never a query.
      "estateWindow",
      "executionMetaFor",
      "discoverIndexes",
      "discoverSourcetypes",
      "profileFields",
      "profileFieldCoverage",
      "estimateSearch",
      "runAggregateSearch",
      "runEvidenceSearch",
      "lookupDetection",
    ])
    for (const name of surface) {
      assert.ok(allowed.has(name), `SplunkMCPProvider gained an unreviewed member: ${name}`)
    }
  })

  it("refuses to mint a query from a DENIED guard decision", () => {
    // §4: the type distinction. `boundedQuery` is the ONLY constructor of the
    // parameter `runBoundedQuery` accepts, so a caller holding a DENY cannot
    // produce one. This is what makes "every live query passed the guard" a
    // property of the type rather than of the calling convention.
    assert.throws(
      () =>
        boundedQuery(
          "search index=endpoint",
          boundsFromBudget(BUDGET, WINDOW),
          deny({ code: "index-wildcard", message: "forged", severity: "deny" }),
          "intent-1",
        ),
      UnguardedQueryError,
    )
  })

  it("refuses to mint a query with empty SPL", () => {
    assert.throws(
      () => boundedQuery("   ", boundsFromBudget(BUDGET, WINDOW), allow(), "intent-1"),
      UnguardedQueryError,
    )
  })

  it("cannot be handed an unguarded search through the GuardedSearch path", async () => {
    // A `GuardedSearch` carrying DENY is not constructible through the
    // orchestrator (`execute` throws first), and the adapter re-validates on the
    // way in — so even a hand-built literal is caught before the transport.
    const transport = new FakeMcpTransport()
    await assert.rejects(
      () =>
        provider(transport).runAggregateSearch({
          spl: "search index=endpoint | stats count",
          budget: BUDGET,
          // TW-01 made the window REQUIRED on the type, so the forgery has to
          // name one too — but a real window buys the forger nothing either:
          // `boundedQuery` reads the DECISION, and this one refuses.
          window: WINDOW,
          // A caller who bypassed `execute` and forged this value. Since TW-01
          // the forgery has to be a whole DECISION rather than one status
          // string, and the two fields below deliberately disagree — the
          // decision refuses while the status claims ALLOW. `boundedQuery`
          // reads the decision, so getting the status right buys the forger
          // nothing.
          decision: deny({
            code: "index-wildcard",
            message: "forged",
            severity: "deny",
          }),
          guardStatus: "ALLOW",
        }),
      UnguardedQueryError,
    )
    assert.equal(transport.queries.length, 0, "an unguarded query reached the transport")
  })

  it("no MCP wire type escapes the adapter module", async () => {
    // §1: `runBoundedQuery` returns `unknown`, so there is no exported response
    // type a caller could name. This asserts the practical consequence: a
    // result's own shape is the DOMAIN type, with no transport vocabulary in it.
    const transport = new FakeMcpTransport()
    transport.response = {
      rows: [{ host_name: "host-014", count: "3" }],
      columns: ["host_name", "count"],
      meta: { totalEvents: 3, sid: "scheduler__admin__search__RMD5", job: { id: "secret-job" } },
    }
    const result = await provider(transport).runAggregateSearch(
      guarded("search index=endpoint | stats count by host_name"),
    )
    const serialized = JSON.stringify(result)
    // §11: "Do not leak MCP job objects into EvidenceAnalyzer."
    assert.ok(!serialized.includes("secret-job"), "an MCP job object reached the domain result")
    assert.ok(!serialized.includes("sid"), "an MCP search id reached the domain result")
    assert.deepEqual(Object.keys(result).sort(), ["columns", "meta", "rows"])
  })
})

// ── §17: cancellation ───────────────────────────────────────────────────────

describe("§17 — cancellation is a distinct state, not a failure", () => {
  it("classifies a cancellation as cancelled and unrecoverable", () => {
    const error = new HuntCancelledError("runBoundedQuery")
    assert.equal(error.category, "cancelled")
    assert.equal(error.recoverable, false)
  })

  it("does not report a cancelled call as an execution failure", () => {
    const info = classifyMcpError("runBoundedQuery", new HuntCancelledError("runBoundedQuery"))
    assert.equal(info.category, "cancelled")
    assert.notEqual(info.category, "execution")
  })
})
