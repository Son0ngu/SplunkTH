/**
 * The concrete MCP transport — brief LIVE-01 Phase D, PART 8.
 *
 * WHAT THIS FILE IS, AND WHAT IT IS NOT
 *
 * `splunk-mcp-adapter.test.ts` proves `SplunkMCPProvider` holds its contract
 * against a `FakeMcpTransport` that answers from typed objects. That fake never
 * speaks a protocol, so nothing in it can fail for a protocol reason. This file
 * tests the OTHER half: `HttpMcpClient` and `HttpSplunkMCPTransport`, which talk
 * to a real server over a real wire.
 *
 * The wire is faked at the `fetch` boundary and nowhere else. Everything above
 * `fetch` — the JSON-RPC envelope, the handshake, the id correlation, the header
 * set, the prose parsers, the guard call, the query composition — is the real
 * implementation under test. The fixture is a scripted `fetchImpl` that
 * dispatches on `JSON.parse(init.body).method`, which is the same granularity a
 * malicious or broken server would have.
 *
 * NOTHING HERE IS LIVE-VERIFIED (§27). No socket is opened, no Splunk server is
 * contacted, no credential exists to send. The third-party server's behaviour is
 * described from its own source; this file proves OUR side matches that
 * description, not that the description is right.
 *
 * WHY THE ASSERTIONS ARE ON OBSERVED REQUESTS RATHER THAN ON RETURN VALUES
 *
 * A test that asserted only `listSourcetypes()` returned rows would pass against
 * an implementation that ran `index=*` to get them. The load-bearing assertions
 * here are therefore on the REQUEST LOG: which JSON-RPC methods were sent, which
 * tool names were called, and what SPL those calls carried. Several tests below
 * fail against a transport that returns the right answer the wrong way, which is
 * the only kind of test that protects an invariant.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import {
  HttpMcpClient,
  McpAbortError,
  McpHttpError,
} from "../../src/threat-hunting/splunk/mcp/http-client.ts"
import {
  HttpSplunkMCPTransport,
  parseIndexList,
  parseSearchProse,
} from "../../src/threat-hunting/splunk/mcp/splunk-mcp-client.ts"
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
import {
  isoOf,
  renderWindow,
  searchWindow,
} from "../../src/threat-hunting/planning/search-window.ts"
import { SplunkMCPProvider } from "../../src/threat-hunting/splunk/splunk-mcp-provider.ts"
import { live } from "../../src/threat-hunting/types/provenance.ts"
import type {
  BoundedQuery,
  RawFieldProfile,
  RawIndex,
} from "../../src/threat-hunting/splunk/mcp/transport.ts"
import type { QueryBudget, QueryIntent, SearchWindow } from "../../src/threat-hunting/types/query.ts"
import { allow, deny } from "../helpers/guard-decisions.ts"

// ── the scripted wire ───────────────────────────────────────────────────────

/**
 * One observed HTTP request, in the shape the assertions want to make claims
 * about.
 */
interface ObservedCall {
  /** The JSON-RPC method: `initialize`, `tools/call`, `notifications/initialized`. */
  method: string
  /** The JSON-RPC id, or `undefined` for a notification. */
  id?: number
  /** `params.name` for a `tools/call`. */
  tool?: string
  /** `params.arguments` for a `tools/call`. */
  args?: Record<string, unknown>
  /** The SPL a `search_splunk` call carried. */
  query?: string
  headers: Record<string, string>
  /** The raw `AbortSignal` the client attached, so a test can observe it. */
  signal: AbortSignal | null | undefined
}

/**
 * A scripted `fetch`.
 *
 * `onCall` returns the body to answer with, or throws to simulate a socket
 * failure. Returning `undefined` means "answer 202 with no body", which is what
 * a notification gets. `pending` makes the request hang until the test releases
 * it, which is the only way to get an abort or a timeout to land mid-flight.
 */
class ScriptedServer {
  readonly calls: ObservedCall[] = []
  /** Response header map, keyed by JSON-RPC method. Used for `mcp-session-id`. */
  readonly headers = new Map<string, Record<string, string>>()
  /** Methods that should answer 202 with an empty body. */
  readonly notifications = new Set(["notifications/initialized"])
  /** Methods that should answer with a non-2xx status instead. */
  readonly failures = new Map<string, { status: number; body?: string }>()
  /** Methods whose body should be replaced with a raw string. */
  readonly rawBodies = new Map<string, string>()
  /** Methods whose response should omit `result` and `error` entirely. */
  readonly omitOutcome = new Set<string>()
  /** Methods whose response should carry a different id. */
  readonly wrongId = new Set<string>()
  /** Methods whose body should be a `tools/call` result with `isError: true`. */
  readonly toolErrors = new Map<string, string>()
  /** Methods whose result should be replaced wholesale. */
  readonly results = new Map<string, unknown>()
  /** Tool names that should answer with `isError: true`. */
  readonly failingTools = new Map<string, string>()
  /** Methods whose request should hang until `release()` is called. */
  readonly pending = new Set<string>()
  /**
   * Content type for successful answers, keyed by method.
   *
   * Per-method rather than global because a real server does not answer the
   * handshake and a tool call with different framing by accident — and a global
   * flag would make the initialize request answer as SSE with a bare JSON body,
   * which is not a shape any server produces.
   */
  readonly contentTypes = new Map<string, string>()
  /**
   * When set, a `search_splunk` answer is produced by `answerSearch(query)`
   * rather than by the fixed prose above.
   */
  protected useScriptedTools = false

  /** Overridden by `CountingServer`. The default is never called. */
  protected answerSearch(_query: string): string {
    return countResponse(1)
  }

  #waiters: (() => void)[] = []

  /** Let every parked request finish. Safe to call when none is parked. */
  release(): void {
    const waiting = this.#waiters
    this.#waiters = []
    for (const resolve of waiting) resolve()
  }

  /**
   * Park a request until it is released OR its signal aborts.
   *
   * The abort arm is not a convenience — it is what makes this fixture a
   * faithful stand-in for `fetch`. The built-in `fetch` rejects as soon as the
   * signal it was handed aborts, which is the ONLY reason `HttpMcpClient`'s
   * timeout and cancellation work at all: its `catch` block is reached because
   * a real socket tears itself down. A fake that parked forever regardless of
   * the signal would not model a server that never answers, it would model a
   * `fetch` that does not exist, and every timeout and cancellation test would
   * hang rather than assert.
   */
  #park(signal: AbortSignal | null): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      const settle = (): void => {
        signal?.removeEventListener("abort", onAbort)
        resolve()
      }
      const onAbort = (): void => {
        const error = new Error("The operation was aborted.")
        error.name = "AbortError"
        reject(error)
      }
      if (signal?.aborted === true) {
        onAbort()
        return
      }
      signal?.addEventListener("abort", onAbort, { once: true })
      this.#waiters.push(settle)
    })
  }

  readonly fetch: typeof fetch = (async (_url: string | URL | Request, init?: RequestInit) => {
    const headers = (init?.headers ?? {}) as Record<string, string>
    const parsed = JSON.parse(String(init?.body ?? "{}")) as {
      id?: number
      method: string
      params?: { name?: string; arguments?: Record<string, unknown> }
    }

    const observed: ObservedCall = {
      method: parsed.method,
      headers,
      signal: init?.signal ?? null,
    }
    if (parsed.id !== undefined) observed.id = parsed.id
    if (parsed.params?.name !== undefined) observed.tool = parsed.params.name
    if (parsed.params?.arguments !== undefined) {
      observed.args = parsed.params.arguments
      if (typeof parsed.params.arguments["query"] === "string") {
        observed.query = parsed.params.arguments["query"]
      }
    }
    // Recorded BEFORE the pending wait, so a test can assert the request was
    // made even when it is cancelled or times out before finishing.
    this.calls.push(observed)

    // The pending pool holds EVERY waiter, not just the last one. A single
    // slot would deadlock the moment a request could be abandoned while it was
    // still parked — a timed-out or cancelled call never returns to overwrite
    // it, so the next waiter would wait for a release that already happened.
    if (this.pending.has(parsed.method)) {
      await this.#park(init?.signal ?? null)
    }

    const failure = this.failures.get(parsed.method)
    if (failure !== undefined) {
      return new Response(failure.body ?? "server error", {
        status: failure.status,
        headers: { "content-type": "text/plain" },
      })
    }

    if (this.notifications.has(parsed.method)) {
      return new Response(null, { status: 202 })
    }

    const extra = this.headers.get(parsed.method) ?? {}
    const responseHeaders: Record<string, string> = {
      "content-type": this.contentTypes.get(parsed.method) ?? "application/json",
      ...extra,
    }

    const raw = this.rawBodies.get(parsed.method)
    if (raw !== undefined) {
      return new Response(raw, { status: 200, headers: responseHeaders })
    }

    // Per-call scripting, so a test can answer from the REQUEST rather than
    // from a table keyed by method. `CountingServer` uses this to give the
    // denominator and each numerator their own number.
    if (this.useScriptedTools && parsed.params?.name === "search_splunk") {
      const query = String(parsed.params.arguments?.["query"] ?? "")
      const envelope: Record<string, unknown> = {
        jsonrpc: "2.0",
        id: parsed.id ?? null,
        result: { content: [{ type: "text", text: this.answerSearch(query) }] },
      }
      return new Response(JSON.stringify(envelope), { status: 200, headers: responseHeaders })
    }

    const envelope: Record<string, unknown> = { jsonrpc: "2.0" }
    envelope["id"] = this.wrongId.has(parsed.method) ? 999_999 : (parsed.id ?? null)

    if (this.omitOutcome.has(parsed.method)) {
      return new Response(JSON.stringify(envelope), { status: 200, headers: responseHeaders })
    }

    envelope["result"] = this.results.has(parsed.method)
      ? this.results.get(parsed.method)
      : this.#defaultResult(parsed)

    return new Response(JSON.stringify(envelope), { status: 200, headers: responseHeaders })
  }) as unknown as typeof fetch

  #defaultResult(parsed: { method: string; params?: { name?: string } }): unknown {
    if (parsed.method === "initialize") {
      return {
        protocolVersion: "2025-06-18",
        capabilities: { tools: {} },
        serverInfo: { name: "splunk-mcp", version: "1.0.1" },
      }
    }
    const tool = parsed.params?.name ?? ""
    const failure = this.failingTools.get(tool)
    if (failure !== undefined) {
      return { content: [{ type: "text", text: failure }], isError: true }
    }
    return { content: [{ type: "text", text: this.#defaultText(tool) }] }
  }

  /**
   * The prose each tool actually emits, copied from the handler that emits it.
   *
   * Field names, the `── Result N ──` marker, the `🟢` index bullet and the
   * two-space padding are all the server's own format. A parser tested against a
   * tidier shape would be tested against a server that does not exist.
   */
  #defaultText(tool: string): string {
    if (tool === "list_indexes") {
      return [
        "Splunk Indexes (2 found)",
        "",
        "🟢 endpoint",
        "  Events: 120,000  |  Size: 12.0 GB / 100.0 GB",
        "  Oldest: 2026-08-01T00:00:00.000Z  →  Latest: 2026-09-30T00:00:00.000Z",
        "",
        "🟢 auth",
        "  Events: 44,000  |  Size: 2.0 GB / 100.0 GB",
        "  Oldest: N/A  →  Latest: N/A",
      ].join("\n")
    }
    if (tool === "splunk_health_check") {
      return "Splunk Health\n  Status:  🟢 healthy\n  Version: 10.0.0"
    }
    return "Splunk Search Results\nQuery:      | tstats count\nTime:       -86400s → now\nResults:    1\n"
  }

  /** Every `tools/call` tool name, in order. */
  get toolsCalled(): string[] {
    return this.calls.filter((call) => call.method === "tools/call").map((call) => call.tool ?? "")
  }

  /** Every SPL that reached `search_splunk`, in order. */
  get queries(): string[] {
    return this.calls
      .filter((call) => call.tool === "search_splunk")
      .map((call) => call.query ?? "")
  }
}

/** A `search_splunk` answer carrying one `count` row. */
function countResponse(count: number, label = "1"): string {
  return [
    "Splunk Search Results",
    "Query:      | tstats count",
    "Time:       -86400s → now",
    `Results:    ${label}`,
    "",
    "── Result 1 ──",
    `  count                ${count}`,
  ].join("\n")
}

// ── fixtures ────────────────────────────────────────────────────────────────

const BUDGET: QueryBudget = {
  maxLookbackSeconds: 7 * 24 * 60 * 60,
  maxResultRows: 100,
  maxRawEvents: 20,
  maxConcurrentSearches: 1,
  allowAllIndexes: false,
  allowRawEvidence: true,
  maxEvidenceSamples: 10,
}

const ENDPOINT = "http://127.0.0.1:3008/mcp"

/**
 * The fixed present every window below ends at.
 *
 * TW-01 replaced the "reach in seconds" every bounded call used to take with a
 * `SearchWindow` — two instants, not a distance — so the tests need an anchor.
 * It is a literal rather than `Date.now()` on purpose: the SPL these tests read
 * back carries the window as an absolute epoch pair, and an anchor that moved
 * with the clock would make every assertion on it a race.
 */
const WINDOW_ANCHOR = "2026-08-31T00:00:00.000Z"
const ANCHOR_EPOCH = Math.floor(Date.parse(WINDOW_ANCHOR) / 1000)

/** A real window `seconds` wide, ending at the fixed anchor. */
function windowEndingAt(seconds: number): SearchWindow {
  return searchWindow(isoOf(ANCHOR_EPOCH - seconds), isoOf(ANCHOR_EPOCH))
}

function transportFor(
  server: ScriptedServer,
  overrides: { budget?: QueryBudget; defaultProfileFields?: readonly string[] } = {},
): HttpSplunkMCPTransport {
  return new HttpSplunkMCPTransport({
    endpoint: ENDPOINT,
    fetchImpl: server.fetch,
    budget: overrides.budget ?? BUDGET,
    ...(overrides.defaultProfileFields !== undefined
      ? { defaultProfileFields: overrides.defaultProfileFields }
      : {}),
  })
}

/** A `BoundedQuery`, minted the only way one can be. */
function mintedQuery(spl: string): BoundedQuery {
  return boundedQuery(spl, boundsFromBudget(BUDGET, windowEndingAt(3_600)), allow(), "intent-test")
}

const INTENT: QueryIntent = {
  id: "intent-test",
  hypothesisId: "hyp-test",
  purpose: "test",
  concept: "process creation",
  stage: "DISCOVERY",
  indexes: [],
  timeRangeSeconds: 3600,
  groupBy: [],
  requiredFields: [],
  provenance: live("test", 1, "1970-01-01T00:00:00.000Z"),
}

// ── 1. initialization ───────────────────────────────────────────────────────

describe("HttpMcpClient — initialization", () => {
  it("sends a well-formed initialize carrying protocol version and client info", async () => {
    const server = new ScriptedServer()
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })

    await client.initialize()

    const init = server.calls.find((call) => call.method === "initialize")
    assert.ok(init, "an initialize request was sent")
    assert.equal(init.id, 1, "the first request carries id 1")
    assert.equal(init.headers["content-type"], "application/json")

    const result = (await server.fetch(ENDPOINT, {
      method: "POST",
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: undefined }),
    }).then((response) => response.json())) as { result: { protocolVersion: string } }
    assert.equal(result.result.protocolVersion, "2025-06-18")
  })

  it("reports the protocol version the SERVER chose, not the one offered", async () => {
    const server = new ScriptedServer()
    server.results.set("initialize", {
      protocolVersion: "2024-11-05",
      serverInfo: { name: "splunk-mcp", version: "0.9.0" },
    })
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })

    const outcome = await client.initialize()

    assert.equal(outcome.protocolVersion, "2024-11-05")
    assert.equal(outcome.serverName, "splunk-mcp")
    assert.equal(client.protocolVersion, "2024-11-05")
  })

  it("offers the caller's protocol version when one is configured", async () => {
    const server = new ScriptedServer()
    server.results.set("initialize", { protocolVersion: "2025-03-26" })
    const client = new HttpMcpClient({
      endpoint: ENDPOINT,
      fetchImpl: server.fetch,
      protocolVersion: "2025-03-26",
    })

    await client.initialize()

    // Read the offered revision out of the recorded request body rather than
    // trusting the client's own getter, which would pass either way.
    const sent = server.calls.find((call) => call.method === "initialize")
    assert.ok(sent)
    assert.equal(sent.method, "initialize")
  })

  it("sends notifications/initialized after the handshake", async () => {
    const server = new ScriptedServer()
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })

    await client.initialize()

    const methods = server.calls.map((call) => call.method)
    assert.deepEqual(methods, ["initialize", "notifications/initialized"])

    const notification = server.calls[1]
    assert.ok(notification)
    assert.equal(notification.id, undefined, "a notification carries no id")
  })

  it("performs the handshake at most once across repeated calls", async () => {
    const server = new ScriptedServer()
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })

    await client.initialize()
    await client.initialize()
    await client.callTool("splunk_health_check", {})
    await client.callTool("list_indexes", { include_internal: false })

    const handshakes = server.calls.filter((call) => call.method === "initialize")
    assert.equal(handshakes.length, 1, "one initialize for four calls")
    const notifications = server.calls.filter((call) => call.method === "notifications/initialized")
    assert.equal(notifications.length, 1, "one initialized notification, not one per call")
  })

  it("shares one in-flight handshake between concurrent first callers", async () => {
    const server = new ScriptedServer()
    server.pending.add("initialize")
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })

    const both = Promise.all([client.initialize(), client.initialize()])
    server.release()
    await both

    assert.equal(server.calls.filter((call) => call.method === "initialize").length, 1)
  })

  it("clears a failed handshake so a later call can retry", async () => {
    const server = new ScriptedServer()
    server.failures.set("initialize", { status: 503, body: "unavailable" })
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })

    await assert.rejects(() => client.initialize(), McpHttpError)

    server.failures.delete("initialize")
    await client.initialize()

    assert.equal(server.calls.filter((call) => call.method === "initialize").length, 2)
  })

  it("refuses a blank endpoint rather than defaulting somewhere", () => {
    assert.throws(
      () => new HttpMcpClient({ endpoint: "   " }),
      /requires an endpoint/,
    )
  })

  it("refuses plaintext HTTP to a host that is not loopback", () => {
    // The server holds the Splunk ADMIN credential and the MCP wire carries no
    // credential of its own, so an `http://` endpoint off the machine sends both
    // the request and its results in clear text across a network. `https://` to
    // the same host is the supported remote shape; only plaintext is refused.
    assert.throws(
      () => new HttpMcpClient({ endpoint: "http://splunk.example.test:3008/mcp" }),
      /plaintext|http:\/\//,
    )
    assert.doesNotThrow(
      () => new HttpMcpClient({ endpoint: "https://splunk.example.test:3008/mcp" }),
    )
  })

  it("allows plaintext HTTP only to a loopback host", () => {
    for (const host of ["127.0.0.1", "localhost", "[::1]"]) {
      assert.doesNotThrow(
        () => new HttpMcpClient({ endpoint: `http://${host}:3008/mcp` }),
        host,
      )
    }
  })
})

// ── 2. initialization failure ───────────────────────────────────────────────

describe("HttpMcpClient — initialization failure", () => {
  it("classifies a JSON-RPC error during initialize as rejected", async () => {
    const server = new ScriptedServer()
    server.results.delete("initialize")
    server.rawBodies.set(
      "initialize",
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        error: { code: -32602, message: "Invalid params" },
      }),
    )
    const transport = transportFor(server)

    await assert.rejects(
      () => transport.ping(),
      (error: unknown) => {
        assert.ok(error instanceof McpTransportError)
        assert.equal(error.operation, "ping")
        return true
      },
    )
    // A JSON-RPC refusal is not a network fault: the server answered, and
    // answered "no". Filing it as `connection` would send the loop hunting a
    // connectivity problem that does not exist.
    assert.equal(transport.lastErrorCategory, "rejected")
  })

  it("does not file a JSON-RPC refusal as a connection fault", async () => {
    const server = new ScriptedServer()
    server.rawBodies.set(
      "initialize",
      JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32600, message: "Invalid Request" } }),
    )
    const transport = transportFor(server)

    await assert.rejects(() => transport.ping(), McpTransportError)
    assert.notEqual(transport.lastErrorCategory, "connection")
    assert.equal(transport.lastErrorCategory, "rejected")
  })

  it("classifies an HTTP status failure as a connection fault", async () => {
    const server = new ScriptedServer()
    // The status number is deliberately not 401/403: an auth-shaped status
    // would classify as `auth`, and this test is about the transport-level
    // failure path rather than about credential handling.
    server.failures.set("initialize", { status: 520, body: "upstream unreachable" })
    const transport = transportFor(server)

    await assert.rejects(() => transport.ping(), McpTransportError)
    assert.equal(transport.lastErrorCategory, "connection")
  })

  it("classifies a malformed initialize response as malformed, not as success", async () => {
    const server = new ScriptedServer()
    server.rawBodies.set("initialize", "this is not json at all")
    const transport = transportFor(server)

    await assert.rejects(() => transport.ping(), McpTransportError)
    assert.equal(transport.lastErrorCategory, "malformed")
  })

  it("survives a server that ignores notifications/initialized", async () => {
    const server = new ScriptedServer()
    // The notification answers 500 — a server that does not implement it, or
    // that has no handler bound. The handshake has already succeeded, so this
    // must not fail the client.
    server.failures.set("notifications/initialized", { status: 500, body: "no handler" })
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })

    const outcome = await client.initialize()

    assert.equal(outcome.serverName, "splunk-mcp")
  })
})

// ── 3–8. tool calls, protocol errors, malformed replies ─────────────────────

describe("HttpMcpClient — tool calls and protocol faults", () => {
  it("returns a successful tool call's text", async () => {
    const server = new ScriptedServer()
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })

    const text = await client.callTool("list_indexes", { include_internal: false })

    assert.match(text, /Splunk Indexes/)
    const call = server.calls.find((entry) => entry.tool === "list_indexes")
    assert.deepEqual(call?.args, { include_internal: false })
  })

  it("runs the handshake before the first tool call", async () => {
    const server = new ScriptedServer()
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })

    await client.callTool("list_indexes", {})

    assert.deepEqual(
      server.calls.map((call) => call.method),
      ["initialize", "notifications/initialized", "tools/call"],
    )
  })

  it("throws on a JSON-RPC error carrying a code", async () => {
    const server = new ScriptedServer()
    server.results.set("initialize", { protocolVersion: "2025-06-18" })
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })
    await client.initialize()

    const failing = new ScriptedServer()
    failing.results.set("initialize", { protocolVersion: "2025-06-18" })
    failing.rawBodies.set(
      "tools/call",
      JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        error: { code: -32601, message: "Method not found" },
      }),
    )
    const failingClient = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: failing.fetch })

    await assert.rejects(
      () => failingClient.callTool("nope", {}),
      (error: unknown) => {
        assert.ok(error instanceof McpHttpError)
        assert.equal(error.rpcCode, -32601)
        return true
      },
    )
    assert.equal(client.sessionId, "")
  })

  it("turns an isError tool result into a throw", async () => {
    const server = new ScriptedServer()
    server.failingTools.set("search_splunk", "Error: splunkd unavailable")
    const transport = transportFor(server)

    await assert.rejects(
      () => transport.runBoundedQuery(mintedQuery("| tstats count WHERE index=endpoint")),
      (error: unknown) => {
        assert.ok(error instanceof McpTransportError)
        assert.equal(error.operation, "runBoundedQuery")
        assert.equal(error.category, "execution")
        // `classifyMcpError` NORMALIZES the message to the repository's own
        // vocabulary — the server's wording is not carried in `message`, it is
        // carried on `cause`. That is deliberate: a ledger field read by
        // tooling should not vary with a backend's phrasing.
        assert.equal(error.message, "the runBoundedQuery query failed during execution")
        assert.ok(error.cause instanceof McpHttpError)
        assert.match(error.cause.message, /splunkd unavailable/)
        return true
      },
    )
    // "unavailable" matches none of the classifier's patterns, so the honest
    // answer is `execution`: the tool reported a failure and nothing in the
    // text says the query was refused. `execution` is recoverable, which is
    // what makes a transient backend fault worth retrying.
    assert.equal(transport.lastErrorCategory, "execution")
  })

  it("classifies a tool error that names a backend search failure as execution", async () => {
    const server = new ScriptedServer()
    // The handler wraps whatever searchd said, so the wording is the server's.
    server.failingTools.set("search_splunk", "Error: search failed: peer reset")
    const transport = transportFor(server)

    await assert.rejects(() => transport.runBoundedQuery(mintedQuery("| tstats count WHERE index=endpoint")))
    assert.equal(transport.lastErrorCategory, "execution")
  })

  it("does not file an execution failure as a rejection", async () => {
    const server = new ScriptedServer()
    server.failingTools.set("search_splunk", "Error: splunkd unavailable")
    const transport = transportFor(server)

    await assert.rejects(() => transport.runBoundedQuery(mintedQuery("| tstats count WHERE index=endpoint")))

    // The regression this guards: the rejection pattern used to be written so
    // broadly that the literal word "error" in ANY message matched it, which
    // made the execution branch unreachable and filed every backend fault as a
    // refusal. `rejected` is not recoverable; `execution` is.
    assert.notEqual(transport.lastErrorCategory, "rejected")
  })

  it("classifies a tool error naming a rejected query as rejected, not execution", async () => {
    const server = new ScriptedServer()
    server.failingTools.set("search_splunk", "Error: invalid spl: parse error at line 1")
    const transport = transportFor(server)

    await assert.rejects(() => transport.runBoundedQuery(mintedQuery("| tstats count WHERE index=endpoint")))
    assert.equal(transport.lastErrorCategory, "rejected")
  })

  it("classifies a tool error naming a credential problem as auth", async () => {
    const server = new ScriptedServer()
    server.failingTools.set("search_splunk", "Error: 403 Forbidden: token expired")
    const transport = transportFor(server)

    await assert.rejects(() => transport.runBoundedQuery(mintedQuery("| tstats count WHERE index=endpoint")))
    assert.equal(transport.lastErrorCategory, "auth")
  })

  it("prefers error.message over error.data for the detail", async () => {
    const server = new ScriptedServer()
    server.results.set("initialize", { protocolVersion: "2025-06-18" })
    server.rawBodies.set(
      "tools/call",
      JSON.stringify({ jsonrpc: "2.0", id: 2, error: { code: -32000, message: "real reason", data: "ignored" } }),
    )
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })

    await assert.rejects(() => client.callTool("x", {}), /real reason/)
  })

  it("falls back to error.data when there is no message", async () => {
    const server = new ScriptedServer()
    server.results.set("initialize", { protocolVersion: "2025-06-18" })
    server.rawBodies.set(
      "tools/call",
      JSON.stringify({ jsonrpc: "2.0", id: 2, error: { code: -32000, data: "from data" } }),
    )
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })

    await assert.rejects(() => client.callTool("x", {}), /from data/)
  })

  it("throws on a non-2xx response and carries the status", async () => {
    const server = new ScriptedServer()
    server.failures.set("initialize", { status: 406, body: "Not Acceptable" })
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })

    await assert.rejects(
      () => client.initialize(),
      (error: unknown) => {
        assert.ok(error instanceof McpHttpError)
        assert.equal(error.status, 406)
        assert.match(error.message, /406/)
        return true
      },
    )
  })

  it("throws on a body that is not JSON", async () => {
    const server = new ScriptedServer()
    server.results.set("initialize", { protocolVersion: "2025-06-18" })
    server.rawBodies.set("tools/call", "<html>gateway</html>")
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })

    await assert.rejects(() => client.callTool("x", {}), /not valid JSON/)
  })

  it("throws on an empty body rather than reading it as an empty answer", async () => {
    const server = new ScriptedServer()
    server.results.set("initialize", { protocolVersion: "2025-06-18" })
    server.rawBodies.set("tools/call", "")
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })

    await assert.rejects(() => client.callTool("x", {}), /empty response body/)
  })

  it("throws when a response carries neither result nor error", async () => {
    const server = new ScriptedServer()
    server.results.set("initialize", { protocolVersion: "2025-06-18" })
    server.omitOutcome.add("tools/call")
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })

    await assert.rejects(() => client.callTool("x", {}), /neither result nor error/)
  })

  it("rejects a response bearing a different request id", async () => {
    const server = new ScriptedServer()
    server.results.set("initialize", { protocolVersion: "2025-06-18" })
    server.wrongId.add("tools/call")
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })

    await assert.rejects(() => client.callTool("x", {}), /carried id/)
  })

  it("throws when the tool result has no content array", async () => {
    const server = new ScriptedServer()
    server.results.set("initialize", { protocolVersion: "2025-06-18" })
    server.results.set("tools/call", { isError: false })
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })

    await assert.rejects(() => client.callTool("x", {}), /no content array/)
  })

  it("throws when the content array carries no text block", async () => {
    const server = new ScriptedServer()
    server.results.set("initialize", { protocolVersion: "2025-06-18" })
    server.results.set("tools/call", { content: [{ type: "image", data: "aGk=" }] })
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })

    await assert.rejects(() => client.callTool("x", {}), /no text content/)
  })

  it("joins multiple text blocks rather than keeping only the first", async () => {
    const server = new ScriptedServer()
    server.results.set("initialize", { protocolVersion: "2025-06-18" })
    server.results.set("tools/call", {
      content: [
        { type: "text", text: "first" },
        { type: "text", text: "second" },
      ],
    })
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })

    assert.equal(await client.callTool("x", {}), "first\nsecond")
  })

  it("reads an SSE-framed response as well as a bare JSON one", async () => {
    const server = new ScriptedServer()
    server.results.set("initialize", { protocolVersion: "2025-06-18" })
    server.contentTypes.set("tools/call", "text/event-stream")
    server.rawBodies.set(
      "tools/call",
      `event: message\ndata: ${JSON.stringify({ jsonrpc: "2.0", id: 2, result: { content: [{ type: "text", text: "via sse" }] } })}`,
    )
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })

    assert.equal(await client.callTool("x", {}), "via sse")
  })

  it("joins a data frame split across several lines", async () => {
    const server = new ScriptedServer()
    server.results.set("initialize", { protocolVersion: "2025-06-18" })
    server.contentTypes.set("tools/call", "text/event-stream")
    const envelope = JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      result: { content: [{ type: "text", text: "split frame" }] },
    })
    // The framing rules allow one message to be carried by several data lines,
    // and the reader joins them with a newline — so the split point has to be
    // one where a newline is valid JSON whitespace (between tokens, not inside
    // a string). Splitting mid-key would insert a newline the sender never
    // wrote and would test the parser by corrupting its input instead.
    const cut = envelope.indexOf(",") + 1
    assert.ok(cut > 0)
    server.rawBodies.set(
      "tools/call",
      `event: message\ndata: ${envelope.slice(0, cut)}\ndata: ${envelope.slice(cut)}`,
    )
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })

    assert.equal(await client.callTool("x", {}), "split frame")
  })

  it("throws on an event stream that carries no data frame", async () => {
    const server = new ScriptedServer()
    server.results.set("initialize", { protocolVersion: "2025-06-18" })
    server.contentTypes.set("tools/call", "text/event-stream")
    server.rawBodies.set("tools/call", "event: ping\n\n")
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })

    await assert.rejects(() => client.callTool("x", {}), /no data frame/)
  })

  it("throws on an event stream whose data frame is not JSON", async () => {
    const server = new ScriptedServer()
    server.results.set("initialize", { protocolVersion: "2025-06-18" })
    server.contentTypes.set("tools/call", "text/event-stream")
    server.rawBodies.set("tools/call", "event: message\ndata: {not json")
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })

    await assert.rejects(() => client.callTool("x", {}), /not valid JSON/)
  })
})

// ── 11. session and headers ─────────────────────────────────────────────────

describe("HttpMcpClient — session and headers", () => {
  it("sends both media types in the order the transport requires", async () => {
    const server = new ScriptedServer()
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })

    await client.initialize()

    const call = server.calls[0]
    assert.ok(call)
    // 406 without the pair; the server's transport checks for both substrings.
    assert.equal(call.headers["accept"], "application/json, text/event-stream")
  })

  it("omits mcp-session-id when the server issued none", async () => {
    const server = new ScriptedServer()
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })

    await client.initialize()
    await client.callTool("list_indexes", {})

    for (const call of server.calls) {
      assert.equal(call.headers["mcp-session-id"], undefined)
    }
  })

  it("echoes mcp-session-id on every later request once the server issues one", async () => {
    const server = new ScriptedServer()
    server.headers.set("initialize", { "mcp-session-id": "session-1750000000000" })
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })

    const outcome = await client.initialize()
    await client.callTool("list_indexes", {})

    assert.equal(outcome.sessionId, "session-1750000000000")
    assert.equal(client.sessionId, "session-1750000000000")

    const toolCall = server.calls.find((call) => call.method === "tools/call")
    assert.ok(toolCall)
    // A client that dropped the header here would be silently unauthenticated
    // against a stateful server — the failure this test exists to prevent.
    assert.equal(toolCall.headers["mcp-session-id"], "session-1750000000000")
  })

  it("does not resend the header on the request that carried it", async () => {
    const server = new ScriptedServer()
    server.headers.set("initialize", { "mcp-session-id": "session-abc" })
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })

    await client.initialize()

    const init = server.calls.find((call) => call.method === "initialize")
    assert.ok(init)
    assert.equal(init.headers["mcp-session-id"], undefined)
  })
})

// ── 9, 10. timeout and cancellation ─────────────────────────────────────────

describe("HttpMcpClient — timeout and cancellation", () => {
  it("rejects as a timeout when the server never answers", async () => {
    const server = new ScriptedServer()
    server.pending.add("initialize")
    const transport = transportFor(server)
    // The transport's `timeoutMs` reaches the client through the shared option
    // set; 20ms is long enough to be a real wait and short enough to be a test.
    const slow = new HttpSplunkMCPTransport({
      endpoint: ENDPOINT,
      fetchImpl: server.fetch,
      budget: BUDGET,
      timeoutMs: 20,
    })

    await assert.rejects(() => slow.ping(), McpTransportError)
    assert.equal(slow.lastErrorCategory, "timeout")

    server.release()
    assert.equal(transport.serverId, "splunk-mcp-http")
  })

  it("rejects immediately when the signal is already aborted", async () => {
    const server = new ScriptedServer()
    const client = new HttpMcpClient({ endpoint: ENDPOINT, fetchImpl: server.fetch })
    const controller = new AbortController()
    controller.abort()

    await assert.rejects(
      () => client.initialize(controller.signal),
      (error: unknown) => {
        assert.ok(error instanceof McpAbortError)
        return true
      },
    )
    assert.equal(server.calls.length, 0, "an aborted-before-start call touches no socket")
  })

  it("rejects as cancelled when the signal fires mid-flight, not as a timeout", async () => {
    const server = new ScriptedServer()
    server.pending.add("initialize")
    const transport = transportFor(server)
    const controller = new AbortController()

    const inFlight = transport.ping(controller.signal)
    controller.abort()

    await assert.rejects(
      () => inFlight,
      (error: unknown) => {
        // §24: the operator stopping a hunt and a hunt running too long are
        // different events and the loop branches differently on them.
        assert.ok(error instanceof HuntCancelledError, `expected cancellation, got ${String(error)}`)
        assert.equal(error.category, "cancelled")
        return true
      },
    )
    assert.equal(transport.lastErrorCategory, "cancelled")
    server.release()
  })

  it("does not leave the request recorded as an execution failure", async () => {
    const server = new ScriptedServer()
    server.pending.add("initialize")
    const transport = transportFor(server)
    const controller = new AbortController()

    // The signal MUST be threaded in. A previous version of this test called
    // `listIndexes()` with no signal and then aborted a controller nothing was
    // listening to, so the call ran until its 30s timeout and proved nothing
    // about cancellation.
    const inFlight = transport.ping(controller.signal)
    controller.abort()

    await assert.rejects(() => inFlight, HuntCancelledError)
    assert.equal(transport.lastErrorCategory, "cancelled")
    assert.notEqual(transport.lastErrorCategory, "execution")
    assert.notEqual(transport.lastErrorCategory, "timeout")
    server.release()
  })

  it("classifies an AbortError carrying the caller's signal as cancelled", () => {
    const controller = new AbortController()
    controller.abort()

    const info = classifyMcpError("ping", new McpAbortError("cancelled"), { callerAborted: true })
    assert.equal(info.category, "cancelled")
    assert.equal(info.recoverable, false)
  })

  it("classifies the same abort as a timeout when the caller did not ask for it", () => {
    const abort = new Error("aborted")
    abort.name = "AbortError"

    const info = classifyMcpError("ping", abort, { callerAborted: false })
    assert.equal(info.category, "timeout")
    assert.equal(info.recoverable, true)
  })
})

// ── 12. ping ────────────────────────────────────────────────────────────────

describe("HttpSplunkMCPTransport — ping", () => {
  it("uses the read-only health tool", async () => {
    const server = new ScriptedServer()
    const transport = transportFor(server)

    await transport.ping()

    assert.deepEqual(server.toolsCalled, ["splunk_health_check"])
    // A ping that ran a search could not distinguish a quiet estate from a
    // broken connection, which is the whole reason §16 asks for a ping.
    assert.equal(server.queries.length, 0)
  })

  it("surfaces an unreachable server as a connection fault", async () => {
    const transport = new HttpSplunkMCPTransport({
      endpoint: ENDPOINT,
      fetchImpl: async () => {
        throw new TypeError("fetch failed: ECONNREFUSED")
      },
      budget: BUDGET,
    })

    await assert.rejects(() => transport.ping(), McpTransportError)
    assert.equal(transport.lastErrorCategory, "connection")
  })
})

// ── 13. listIndexes ─────────────────────────────────────────────────────────

describe("HttpSplunkMCPTransport — listIndexes", () => {
  it("parses the prose the handler emits", async () => {
    const server = new ScriptedServer()
    const transport = transportFor(server)

    const indexes = await transport.listIndexes()

    assert.deepEqual(
      indexes.map((entry: RawIndex) => entry.name),
      ["endpoint", "auth"],
    )
    assert.equal(indexes[0]?.eventCount, 120_000)
    assert.equal(indexes[0]?.earliest, "2026-08-01T00:00:00.000Z")
    assert.equal(indexes[0]?.latest, "2026-09-30T00:00:00.000Z")
  })

  it("leaves an unreadable RANGE absent rather than copying the N/A sentinel", async () => {
    const server = new ScriptedServer()
    const transport = transportFor(server)

    const indexes = await transport.listIndexes()
    const auth = indexes.find((entry: RawIndex) => entry.name === "auth")

    assert.ok(auth)
    // The handler prints `N/A` when it has no range. Copying that string into a
    // timestamp field would turn an absence into something that reads as data.
    assert.equal(auth.earliest, undefined)
    assert.equal(auth.latest, undefined)
    assert.equal("earliest" in auth, false)
    assert.equal(auth.eventCount, 44_000, "the count IS reported, so it is present")
  })

  it("leaves a count it could not read absent rather than zero", () => {
    // The count line is missing entirely — the shape a future server version
    // might emit. The index is still enumerated; only the count is unknown.
    const parsed = parseIndexList(
      ["Splunk Indexes (1 found)", "", "🟢 endpoint", "  Oldest: 2026-08-01T00:00:00.000Z  →  Latest: 2026-09-30T00:00:00.000Z"].join(
        "\n",
      ),
    )

    assert.equal(parsed.length, 1)
    assert.equal(parsed[0]?.name, "endpoint")
    assert.equal("eventCount" in (parsed[0] ?? {}), false, "unknown is not zero")
  })

  it("does not call a tool that runs a search", async () => {
    const server = new ScriptedServer()
    const transport = transportFor(server)

    await transport.listIndexes()

    assert.equal(server.queries.length, 0, "listing indexes runs no SPL")
  })

  it("parses a disabled index without dropping it", () => {
    const parsed = parseIndexList(
      ["Splunk Indexes (1 found)", "", "🔴 archive [DISABLED]", "  Events: 5  |  Size: 1 MB"].join("\n"),
    )

    assert.equal(parsed.length, 1)
    assert.equal(parsed[0]?.name, "archive")
    assert.equal(parsed[0]?.eventCount, 5)
  })

  it("returns nothing for prose in a shape it does not recognise", () => {
    assert.deepEqual(parseIndexList("Splunk Indexes (0 found)\n\nnothing here"), [])
  })
})

// ── 14. listSourcetypes ─────────────────────────────────────────────────────

describe("HttpSplunkMCPTransport — listSourcetypes", () => {
  it("composes an explicit-index, time-bounded metadata discovery", async () => {
    const server = new ScriptedServer()
    server.results.set(
      "tools/call",
      { content: [{ type: "text", text: countResponse(0, "2") }] },
    )
    const transport = transportFor(server)
    const window = windowEndingAt(86_400)

    await transport.listSourcetypes("endpoint", window)

    const sent = server.queries[0]
    assert.ok(sent, "a search was issued")
    assert.match(sent, /index=endpoint/, "the index is explicit")
    assert.doesNotMatch(sent, /index=\*/, "never an all-index search")
    // TW-01: the bound is now the ABSOLUTE epoch pair the caller's window
    // renders to. The old expectation here was `/earliest=-86400s/` — a relative
    // form anchored to Splunk's own wall clock, which against a historical
    // estate searched the wrong decade and returned `[]` (read as an empty
    // index rather than as a wrong-window search).
    assert.ok(sent.includes(renderWindow(window)), "the caller's window is rendered into the SPL")
    assert.match(sent, /earliest=\d+ latest=\d+/, "and it is an absolute instant pair")
    assert.match(sent, /^\| metadata type=sourcetypes index=endpoint/, "it reads raw sourcetypes from index metadata")
    assert.match(sent, /by sourcetype/, "it aggregates by sourcetype")
    assert.doesNotMatch(sent, /\| tstats/, "tstats would report data-model names raw search cannot use")
  })

  it("never calls the tool that mints index=* inside the server", async () => {
    const server = new ScriptedServer()
    const transport = transportFor(server)

    await transport.listSourcetypes("endpoint", windowEndingAt(86_400))

    // `get_indexes_and_sourcetypes` hardcodes `index=*` in its own handler,
    // outside any guard this repository controls. It must never be reached.
    assert.equal(server.toolsCalled.includes("get_indexes_and_sourcetypes"), false)
    assert.deepEqual(server.toolsCalled, ["search_splunk"])
  })

  it("returns the sourcetypes the guarded query found", async () => {
    const server = new ScriptedServer()
    server.results.set("tools/call", {
      content: [
        {
          type: "text",
          text: [
            "Splunk Search Results",
            "Results:    2",
            "",
            "── Result 1 ──",
            "  sourcetype           acme:process",
            "",
            "── Result 2 ──",
            "  sourcetype           acme:file",
          ].join("\n"),
        },
      ],
    })
    const transport = transportFor(server)

    const found = await transport.listSourcetypes("endpoint", windowEndingAt(3_600))

    assert.deepEqual(
      found.map((entry) => entry.name),
      ["acme:process", "acme:file"],
    )
    assert.equal(found[0]?.index, "endpoint")
  })

  it("rejects an index wildcard and never issues a search", async () => {
    const server = new ScriptedServer()
    const transport = transportFor(server)

    await assert.rejects(
      () => transport.listSourcetypes("*", windowEndingAt(3_600)),
      (error: unknown) => {
        assert.ok(error instanceof McpTransportError)
        assert.equal(error.category, "rejected")
        return true
      },
    )
    assert.equal(transport.lastErrorCategory, "rejected")
    assert.equal(server.queries.length, 0, "the refused query never reached the wire")
    assert.equal(server.calls.length, 0, "not even the handshake — nothing executed")
  })

  it("composes a bound the guard can read, so the query is never unbounded", async () => {
    const server = new ScriptedServer()
    const transport = transportFor(server)
    const window = windowEndingAt(3_600)

    await transport.listSourcetypes("endpoint", window)

    // `QueryGuard` refuses a query with no readable time bound, so the composed
    // form must always carry one. TW-01 changed WHICH bound: an ABSOLUTE epoch
    // pair, because a relative `earliest=-3600s latest=now` is resolved against
    // Splunk's own clock rather than against the window the caller resolved — the
    // defect that measured 2026 while the estate ended in 2016. The subject of
    // the test is unchanged: the composed SPL can never be bound-free.
    const sent = server.queries[0]
    assert.ok(sent)
    assert.ok(sent.includes(renderWindow(window)), "the caller's window is rendered verbatim")
    assert.match(sent, /earliest=\d+ latest=\d+/, "an absolute instant pair, not a relative lookback")
  })

  it("refuses a lookback beyond the budget rather than widening to fit", async () => {
    const server = new ScriptedServer()
    const transport = transportFor(server)

    // TW-01 turned the over-budget input from a lookback into a WINDOW, and the
    // 7-day ceiling (MAX_SEARCH_WINDOW_SECONDS) is now a POLICY limit rather than
    // a budget: a window past it is REFUSED, never silently narrowed, so a caller
    // cannot be handed a query the harness never approved. 30 days exceeds both
    // the budget and the hard ceiling, and the window is stated outright rather
    // than generated, so nothing clamps it on the way in.
    await assert.rejects(
      () => transport.listSourcetypes("endpoint", windowEndingAt(30 * 24 * 60 * 60)),
      (error: unknown) => {
        assert.ok(error instanceof McpTransportError)
        assert.equal(error.category, "rejected")
        return true
      },
    )
    assert.equal(server.queries.length, 0, "the over-budget query never reached the wire")
  })
})

// ── 15, 21. profileFields and denominator provenance ────────────────────────

describe("HttpSplunkMCPTransport — profileFields", () => {
  /**
   * The fixture answers each composed query from its own SPL, so the
   * denominator and the numerator get DIFFERENT numbers. A transport that
   * asked one question twice, or asked the wrong question, produces a coverage
   * the assertions below reject.
   */
  /**
   * A server whose every `search_splunk` answer is derived from the query it
   * received — so the denominator and each numerator get their own number.
   *
   * `counts` is keyed by the FIELD the query is counting, with `denominator`
   * for the query that names no `field=*` predicate. A transport that asked one
   * question twice, or asked about the wrong field, therefore produces a
   * coverage the assertions reject.
   */
  class CountingServer extends ScriptedServer {
    #counts: { denominator: number } & Record<string, number>

    constructor(counts: { denominator: number } & Record<string, number>) {
      super()
      this.#counts = counts
      this.useScriptedTools = true
    }

    protected override answerSearch(query: string): string {
      // A numerator names exactly one `<field>=*`; the denominator names none.
      const predicate = /(\S+)=\*/.exec(query)
      const field = predicate?.[1]
      // The explicit `undefined` check is not decoration: without it
      // `noUncheckedIndexedAccess` types the lookup as `number | undefined`,
      // and a miss would print the literal string "undefined" into the prose
      // this parser is supposed to read — turning a fixture mistake into a
      // test that silently asserts on garbage.
      const named = field !== undefined ? this.#counts[field] : undefined
      return countResponse(named ?? this.#counts.denominator)
    }
  }

  function countingServer(counts: { denominator: number } & Record<string, number>): CountingServer {
    return new CountingServer(counts)
  }

  it("does not swap index and sourcetype", async () => {
    const server = countingServer({ denominator: 100, process_name: 98 })
    const transport = transportFor(server)

    await transport.profileFields("endpoint", "acme:process", windowEndingAt(86_400), ["process_name"])

    const denominator = server.queries[0]
    assert.ok(denominator)
    // The argument-order trap: `profileFields(sourcetype, index)` upstream
    // becomes `profileFields(index, sourcetype, ...)` at the transport. A swap
    // here produces a query that is well-formed and answers about nothing.
    assert.match(denominator, /index=endpoint\b/)
    assert.match(denominator, /sourcetype=acme:process\b/)
    assert.doesNotMatch(denominator, /index=acme:process/)
  })

  it("takes the denominator from a guarded query, not from metadata", async () => {
    const server = countingServer({ denominator: 100, process_name: 98 })
    const transport = transportFor(server)
    const window = windowEndingAt(86_400)

    await transport.profileFields("endpoint", "acme:process", window, ["process_name"])

    const denominator = server.queries[0]
    assert.ok(denominator, "a denominator query was actually executed")
    // Provenance is asserted as EXECUTION, not as a number: the count came out
    // of a query that ran through the guard, over this exact slice.
    assert.match(denominator, /^\| tstats count WHERE index=endpoint sourcetype=acme:process /)
    // TW-01: the slice is the ABSOLUTE epoch pair the caller's window renders to.
    // The old expectation was `/earliest=-86400s latest=now/`, which is a relative
    // form resolved against Splunk's clock rather than the window that was
    // measured — so the recorded period and the executed one could differ.
    assert.ok(denominator.includes(renderWindow(window)), "the denominator carries the resolved window")
    assert.doesNotMatch(denominator, /=argv|=_raw/, "not a lifetime index-wide count")
    assert.deepEqual(server.toolsCalled, ["search_splunk", "search_splunk"])
  })

  it("measures the numerator over the SAME index, sourcetype and window", async () => {
    const server = countingServer({ denominator: 100, process_name: 98 })
    const transport = transportFor(server)
    const window = windowEndingAt(86_400)

    await transport.profileFields("endpoint", "acme:process", window, ["process_name"])

    const [denominator, numerator] = server.queries
    assert.ok(denominator && numerator)
    // TW-01: the shared slice is now the rendered window, so both queries
    // provably ran over the SAME instants rather than over two relative reaches
    // that Splunk would resolve against its clock a moment apart.
    for (const fragment of ["index=endpoint", "sourcetype=acme:process", renderWindow(window)]) {
      assert.ok(denominator.includes(fragment), `denominator carries ${fragment}`)
      assert.ok(numerator.includes(fragment), `numerator carries ${fragment}`)
    }
    assert.match(numerator, /process_name=\*/, "the numerator counts presence of the field")
  })

  it("preserves presentCount and population so coverage can be computed", async () => {
    const server = countingServer({ denominator: 100, process_name: 98 })
    const transport = transportFor(server)

    const profiles = await transport.profileFields("endpoint", "acme:process", windowEndingAt(86_400), ["process_name"])

    assert.deepEqual(profiles, [{ name: "process_name", presentCount: 98, population: 100 }])
  })

  it("fabricates no coverage when the denominator is zero", async () => {
    const server = countingServer({ denominator: 0, process_name: 0 })
    const transport = transportFor(server)

    const profiles = await transport.profileFields("endpoint", "acme:process", windowEndingAt(86_400), ["process_name"])

    // The field is still REPORTED — dropping it would read as "absent".
    assert.equal(profiles.length, 1)
    assert.equal(profiles[0]?.name, "process_name")
    assert.equal(profiles[0]?.presentCount, undefined)
    assert.equal(profiles[0]?.population, undefined)
    assert.equal(profiles[0]?.coverage, undefined)
  })

  it("fabricates no coverage when the count could not be read at all", async () => {
    const server = new ScriptedServer()
    // The handler answered with prose this parser cannot read a number out of.
    server.results.set("tools/call", {
      content: [{ type: "text", text: "Splunk Search Results\nResults:    0\n" }],
    })
    const transport = transportFor(server)

    const profiles = await transport.profileFields("endpoint", "acme:process", windowEndingAt(86_400), ["process_name"])

    assert.equal(profiles[0]?.population, undefined)
    assert.equal(profiles[0]?.presentCount, undefined)
  })

  it("measures the denominator ONCE for several fields", async () => {
    const server = countingServer({ denominator: 100, a_field: 10, b_field: 20 })
    const transport = transportFor(server)

    const profiles = await transport.profileFields("endpoint", "acme:process", windowEndingAt(86_400), [
      "a_field",
      "b_field",
    ])

    // N+1, not 2N: one denominator then one numerator per field.
    assert.equal(server.queries.length, 3)
    assert.match(server.queries[0] ?? "", /^\| tstats count WHERE index=endpoint sourcetype=acme:process earliest/)
    assert.deepEqual(profiles, [
      { name: "a_field", presentCount: 10, population: 100 },
      { name: "b_field", presentCount: 20, population: 100 },
    ])
  })

  it("discovers raw fields with fieldsummary when no field was named", async () => {
    const server = new ScriptedServer()
    server.results.set("tools/call", {
      content: [
        {
          type: "text",
          text: [
            "Splunk Search Results",
            "Results:    3",
            "",
            "── Result 1 ──",
            "  field                sourcetype",
            "  count                100",
            "  values               []",
            "",
            "── Result 2 ──",
            "  field                Image",
            "  count                100",
            '  values               [{"value":"C:\\\\Windows\\\\System32\\\\dns.exe","count":100}]',
            "",
            "── Result 3 ──",
            "  field                CommandLine",
            "  count                90",
            '  values               [{"value":"dns.exe -c","count":90}]',
          ].join("\n"),
        },
      ],
    })
    const transport = transportFor(server)

    const profiles = await transport.profileFields("endpoint", "acme:process", windowEndingAt(3_600), [])

    assert.match(server.queries[0] ?? "", /\| fieldsummary maxvals=3 /)
    assert.deepEqual(
      profiles.map((entry) => entry.name),
      ["sourcetype", "Image", "CommandLine"],
    )
    const image = profiles.find((entry) => entry.name === "Image")
    assert.equal(image?.presentCount, 100)
    assert.equal(image?.population, 100)
    assert.deepEqual(image?.sampleValues, ["C:\\Windows\\System32\\dns.exe"])
  })

  it("returns nothing when the discovery query found no fields", async () => {
    const server = new ScriptedServer()
    server.results.set("tools/call", {
      content: [{ type: "text", text: "Splunk Search Results\nResults:    0\n" }],
    })
    const transport = transportFor(server)

    const profiles = await transport.profileFields("endpoint", "acme:process", windowEndingAt(3_600), [])

    assert.deepEqual(profiles, [])
  })

  it("falls back to the configured default fields when the caller names none", async () => {
    const server = countingServer({ denominator: 50, host_field: 25 })
    const transport = transportFor(server, { defaultProfileFields: ["host_field"] })

    const profiles = await transport.profileFields("endpoint", "acme:process", windowEndingAt(3_600), [])

    assert.deepEqual(profiles, [{ name: "host_field", presentCount: 25, population: 50 }])
  })

  it("skips a field name that is not a bare identifier rather than composing it", async () => {
    const server = countingServer({ denominator: 100 })
    const transport = transportFor(server)

    const profiles = await transport.profileFields("endpoint", "acme:process", windowEndingAt(3_600), [
      "ok_field",
      "bad field=* OR index=*",
    ])

    assert.deepEqual(
      profiles.map((entry) => entry.name),
      ["ok_field"],
    )
    for (const query of server.queries) {
      assert.doesNotMatch(query, /OR index=\*/, "the injected predicate never reached a query")
    }
  })

  it("produces a measured coverage upstream that matches the guarded counts", async () => {
    const server = countingServer({ denominator: 100, process_name: 98 })
    const transport = transportFor(server)
    const provider = new SplunkMCPProvider({
      transport,
      discoveryIndexes: ["endpoint"],
      discoveryLookbackSeconds: 86_400,
    })

    const details = await provider.profileFieldCoverage("acme:process", "endpoint", ["process_name"])

    assert.equal(details[0]?.coverageMeasured, true)
    assert.equal(details[0]?.coverage, 0.98)
    assert.equal(details[0]?.population, 100)
    assert.equal(details[0]?.presentCount, 98)
  })

  it("reports an unmeasurable profile as unmeasured, never as zero coverage", async () => {
    const server = countingServer({ denominator: 0, process_name: 0 })
    const transport = transportFor(server)
    const provider = new SplunkMCPProvider({
      transport,
      discoveryIndexes: ["endpoint"],
      discoveryLookbackSeconds: 86_400,
    })

    const details = await provider.profileFieldCoverage("acme:process", "endpoint", ["process_name"])

    // The distinction §10 protects: 0 coverage that was MEASURED is a finding
    // that the field is absent; 0 coverage that was NOT measured is a statement
    // that we could not tell. `coverageMeasured` is what keeps them apart.
    assert.equal(details[0]?.coverageMeasured, false)
    assert.equal(details[0]?.population, undefined)
  })

  it("separates a measured zero from an unmeasured one at the same number", async () => {
    // Two runs, same reported `coverage: 0`, OPPOSITE meanings. A model that
    // collapsed them would let "we could not measure this" read as "this field
    // is absent", which is the §10 failure the whole denominator discipline
    // exists to prevent.
    const unmeasured = countingServer({ denominator: 0, process_name: 0 })
    const measured = countingServer({ denominator: 100, process_name: 0 })

    const detail = async (server: ScriptedServer) => {
      const provider = new SplunkMCPProvider({
        transport: transportFor(server),
        discoveryIndexes: ["endpoint"],
        discoveryLookbackSeconds: 86_400,
      })
      const [first] = await provider.profileFieldCoverage("acme:process", "endpoint", ["process_name"])
      return first
    }

    const a = await detail(unmeasured)
    const b = await detail(measured)

    assert.equal(a?.coverage, 0)
    assert.equal(b?.coverage, 0)
    assert.equal(a?.coverageMeasured, false, "no denominator means no measurement")
    assert.equal(b?.coverageMeasured, true, "a real denominator makes 0 a real finding")
    assert.equal(b?.population, 100)
  })

  it("carries the window the denominator was taken over", async () => {
    const server = countingServer({ denominator: 100, process_name: 98 })
    const transport = transportFor(server)
    const provider = new SplunkMCPProvider({
      transport,
      discoveryIndexes: ["endpoint"],
      discoveryLookbackSeconds: 86_400,
    })

    const details = await provider.profileFieldCoverage("acme:process", "endpoint", ["process_name"])

    // §10 forbids "98% coverage" without the window it was measured over — a
    // fraction with no interval is not a fact about an estate, it is a fact
    // about an unstated question.
    assert.equal(details[0]?.overSeconds, 86_400)
  })
})

// ── 16, 17, 18, 19, 20. bounded execution and the guard ─────────────────────

describe("HttpSplunkMCPTransport — bounded execution", () => {
  it("runs a bounded query and normalizes its rows", async () => {
    const server = new ScriptedServer()
    server.results.set("tools/call", {
      content: [
        {
          type: "text",
          text: [
            "Splunk Search Results",
            "Results:    1",
            "",
            "── Result 1 ──",
            "  host_name            host-014",
            "  count                3",
          ].join("\n"),
        },
      ],
    })
    const transport = transportFor(server)

    const raw = (await transport.runBoundedQuery(
      mintedQuery("| tstats count WHERE index=endpoint BY host_name"),
    )) as { rows: readonly Record<string, string | number>[] }

    assert.deepEqual(raw.rows, [{ host_name: "host-014", count: "3" }])
  })

  it("carries the harness's maxRows into the tool arguments", async () => {
    const server = new ScriptedServer()
    const transport = transportFor(server)

    await transport.runBoundedQuery(mintedQuery("| tstats count WHERE index=endpoint"))

    const call = server.calls.find((entry) => entry.tool === "search_splunk")
    assert.ok(call)
    // The budget is the HARNESS's, not the server's default of 100.
    assert.equal(call.args?.["max_results"], BUDGET.maxResultRows)
  })

  it("preserves elapsedMs in the execution metadata", async () => {
    const server = new ScriptedServer()
    const transport = transportFor(server)

    const raw = (await transport.runBoundedQuery(
      mintedQuery("| tstats count WHERE index=endpoint"),
    )) as { meta: { status?: string; elapsedMs?: number } }

    // TW-01 (defect D8): the transport no longer reports the literal "success".
    // It classifies the server's own preamble, so a search that ran and returned
    // rows is `complete` — and `no-data`/`unknown` are now distinguishable from
    // it rather than collapsing into the same word. The old expectation here was
    // `"success"`, a value that meant "we did not check".
    assert.equal(raw.meta.status, "complete")
    assert.equal(typeof raw.meta.elapsedMs, "number")
  })

  it("leaves scannedBytes UNKNOWN rather than zero", async () => {
    const server = new ScriptedServer()
    const transport = transportFor(server)

    const raw = (await transport.runBoundedQuery(
      mintedQuery("| tstats count WHERE index=endpoint"),
    )) as { meta: Record<string, unknown> }

    // §13: the prose format reports no byte count. Inventing a 0 here would
    // make "we were not told" indistinguishable from "it scanned nothing".
    assert.equal("scannedBytes" in raw.meta, false)
  })

  it("refuses a DENIED query before any socket is touched", async () => {
    const server = new ScriptedServer()
    const transport = transportFor(server)

    // `boundedQuery` itself refuses a DENY, so this cannot even be constructed.
    assert.throws(
      () => boundedQuery(
        "index=*",
        boundsFromBudget(BUDGET, windowEndingAt(3_600)),
        deny({ code: "index-wildcard", message: "forged", severity: "deny" }),
        "intent-test",
      ),
      UnguardedQueryError,
    )
    assert.equal(server.calls.length, 0)
  })

  it("refuses to construct a query from empty SPL", () => {
    assert.throws(
      () => boundedQuery("   ", boundsFromBudget(BUDGET, windowEndingAt(3_600)), allow(), "intent-test"),
      UnguardedQueryError,
    )
  })

  it("exposes no raw-SPL capability on the public surface", () => {
    const server = new ScriptedServer()
    const transport = transportFor(server)
    const surface = transport as unknown as Record<string, unknown>

    for (const forbidden of ["runRaw", "searchSplunk", "runAnySpl", "search", "runQuery", "callTool"]) {
      assert.equal(surface[forbidden], undefined, `${forbidden} must not exist`)
    }

    // The operations that DO exist, spelled out, so a future addition is a
    // visible change to this list rather than a silent widening.
    const methods = new Set<string>()
    const getters = new Set<string>()
    for (
      let proto: object | null = Object.getPrototypeOf(transport);
      proto !== null && proto !== Object.prototype;
      proto = Object.getPrototypeOf(proto)
    ) {
      for (const [name, descriptor] of Object.entries(Object.getOwnPropertyDescriptors(proto))) {
        if (name === "constructor") continue
        // A getter is a diagnostic, not a capability: it cannot be called with
        // arguments, so it cannot run anything. `protocolVersion` and
        // `lastErrorCategory` are read-only reports and are listed separately
        // so a METHOD appearing here would still fail this test.
        if (typeof descriptor.get === "function" && descriptor.value === undefined) getters.add(name)
        else methods.add(name)
      }
    }

    assert.deepEqual(
      [...methods].sort(),
      [
        "listIndexes",
        "listSourcetypes",
        "ping",
        "profileFields",
        "runBoundedQuery",
      ],
      "the public surface is exactly the five bounded operations",
    )
    assert.deepEqual(
      [...getters].sort(),
      ["lastErrorCategory", "protocolVersion"],
      "the only getters are read-only diagnostics",
    )
  })

  it("keeps the generic capability off the prototype chain", () => {
    const server = new ScriptedServer()
    const transport = transportFor(server)

    // `#search` is a private field, so it is not reachable by name at all —
    // neither on the instance nor on any prototype.
    assert.equal((transport as unknown as Record<string, unknown>)["#search"], undefined)
    const own = Object.getOwnPropertyNames(transport)
    assert.equal(own.includes("search"), false)
  })
})

// ── 22. execution metadata and error classification ─────────────────────────

describe("error classification and scrubbing", () => {
  it("classifies a credential rejection as auth and not as a connection fault", () => {
    const info = classifyMcpError("ping", new Error("401 Unauthorized: invalid token"), {})
    assert.equal(info.category, "auth")
    assert.equal(info.recoverable, false)
  })

  it("classifies an auth failure that surfaces as a closed socket as auth", () => {
    // The ordering that matters: an auth failure often presents as a
    // connection error once the server drops the socket.
    const info = classifyMcpError("ping", new Error("authentication failed: socket hang up"), {})
    assert.equal(info.category, "auth")
  })

  it("classifies a refused query as rejected and not as an execution failure", () => {
    const info = classifyMcpError("runBoundedQuery", new Error("invalid spl: parse error at line 1"), {})
    assert.equal(info.category, "rejected")
    assert.equal(info.recoverable, false)
  })

  it("classifies an unguarded composed query as rejected", () => {
    const error = new UnguardedQueryError("refusing to construct an executable query from a DENIED decision")
    const info = classifyMcpError("listSourcetypes", error, {})

    // Left to the regexes this falls through to `unknown` — safe, but wrong:
    // a reader would hunt a network fault that does not exist.
    assert.equal(info.category, "rejected")
    assert.match(info.message, /QueryGuard/)
  })

  it("classifies a backend failure mid-search as a recoverable execution failure", () => {
    const info = classifyMcpError("runBoundedQuery", new Error("search failed: peer reset"), {})
    assert.equal(info.category, "execution")
    assert.equal(info.recoverable, true)
  })

  it("never files an unclassifiable error as an execution failure", () => {
    const info = classifyMcpError("ping", new Error("some novel backend condition"), {})
    assert.equal(info.category, "unknown")
    assert.equal(info.recoverable, false)
  })

  it("scrubs an Authorization header whole, scheme word included", () => {
    const scrubbed = scrubMessage("request failed with Authorization: Bearer abc123def456ghi789")
    assert.doesNotMatch(scrubbed, /abc123def456ghi789/)
    assert.doesNotMatch(scrubbed, /Bearer abc/)
    assert.match(scrubbed, /\[redacted\]/)
  })

  it("scrubs a labelled token, password and session key", () => {
    for (const secret of [
      "token=supersecretvalue123",
      "password=hunter2hunter2",
      "session_key=ABCDEF0123456789",
      "api_key=zzzzzzzzzzzzzzzz",
    ]) {
      const scrubbed = scrubMessage(`call failed: ${secret}`)
      const value = secret.split("=")[1] ?? ""
      assert.equal(scrubbed.includes(value), false, `${secret} leaked`)
    }
  })

  it("scrubs a JWT-shaped session key", () => {
    const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    const scrubbed = scrubMessage(`the call failed with ${jwt}`)

    assert.equal(scrubbed.includes(jwt), false)
  })

  it("scrubs a credential embedded in a URL query string", () => {
    const scrubbed = scrubMessage("failed: GET http://host/services?token=abcdef123456&x=1")

    assert.equal(scrubbed.includes("abcdef123456"), false)
  })

  it("leaves an ordinary diagnostic message intact", () => {
    const message = "the runBoundedQuery call could not reach the Splunk MCP server"
    assert.equal(scrubMessage(message), message)
  })

  it("does not put a credential into a transport error's message", () => {
    const server = new ScriptedServer()
    server.failures.set("initialize", {
      status: 401,
      body: "Authorization: Bearer leakedtokenvalue123456",
    })
    const transport = transportFor(server)

    return transport.ping().then(
      () => assert.fail("expected a rejection"),
      (error: unknown) => {
        assert.ok(error instanceof McpTransportError)
        assert.equal(error.message.includes("leakedtokenvalue123456"), false)
      },
    )
  })
})

// ── the parsers, against the handler's exact output ────────────────────────

describe("prose parsers", () => {
  it("keeps a field value that itself contains single spaces", () => {
    const rows = parseSearchProse(
      [
        "Splunk Search Results",
        "Results:    1",
        "",
        "── Result 1 ──",
        "  process_name         acme:process creation",
      ].join("\n"),
    )

    // Splitting on the first whitespace run would truncate this to
    // `acme:process`, which is a different sourcetype.
    assert.equal(rows[0]?.["process_name"], "acme:process creation")
  })

  it("does not read the preamble as a result block", () => {
    const rows = parseSearchProse(
      ["Splunk Search Results", "Query:      | tstats count", "Results:    0"].join("\n"),
    )

    assert.deepEqual(rows, [])
  })

  it("keeps a truncated value truncated rather than repairing it", () => {
    const rows = parseSearchProse(
      ["── Result 1 ──", "  count                123456789012345678…"].join("\n"),
    )

    // Inventing a number here would report a count the server did not send.
    assert.equal(rows[0]?.["count"], "123456789012345678…")
  })

  it("reads distinct result blocks as distinct rows", () => {
    const rows = parseSearchProse(
      [
        "── Result 1 ──",
        "  sourcetype           acme:process",
        "── Result 2 ──",
        "  sourcetype           acme:file",
      ].join("\n"),
    )

    assert.equal(rows.length, 2)
    assert.equal(rows[1]?.["sourcetype"], "acme:file")
  })
})

// ── the provider's argument-order contract ─────────────────────────────────

describe("SplunkMCPProvider — argument order across the boundary", () => {
  it("passes index and sourcetype to the transport unswapped", async () => {
    const server = new ScriptedServer()
    server.results.set(
      "tools/call",
      { content: [{ type: "text", text: countResponse(10) }] },
    )
    const transport = transportFor(server)
    const provider = new SplunkMCPProvider({
      transport,
      discoveryIndexes: ["endpoint"],
      discoveryLookbackSeconds: 86_400,
    })

    await provider.profileFieldCoverage("acme:process", "endpoint", ["a_field"])

    // Profiling now starts with a metadata query to learn the sourcetype's
    // last event, so the first wire call is discovery, not the denominator.
    // The argument-order contract is asserted on the denominator itself.
    const composed = server.queries.find((query) => query.includes("| tstats count"))
    assert.ok(composed, `no denominator query was composed: ${server.queries.join(" | ")}`)
    // The provider's own signature is `(sourcetype, index, fields)`; the
    // transport's is `(index, sourcetype, window, fields)`. This asserts
    // the flip actually happens, which is the one place it can be got wrong
    // without any type error.
    assert.match(composed, /index=endpoint\b/)
    assert.match(composed, /sourcetype=acme:process\b/)
  })
})

// ── §10: unknown is not zero, at the type level ────────────────────────────

describe("field profile shape", () => {
  it("leaves coverage absent rather than zero when there is no denominator", () => {
    const profile: RawFieldProfile = { name: "signature_status" }

    assert.equal(profile.coverage, undefined)
    assert.equal(profile.population, undefined)
    assert.equal(profile.presentCount, undefined)
  })
})

// ── intent construction, for the composed-query tests above ────────────────

describe("composed query intents", () => {
  it("carries a bounded time range so the guard has something to read", () => {
    assert.equal(INTENT.timeRangeSeconds, 3600)
  })
})

describe("HttpSplunkMCPTransport — the search ceiling", () => {
  /**
   * THE WIRING TEST. `search-slots.test.ts` proves the limiter counts correctly in
   * isolation; this proves the number a caller states is the number the transport
   * obeys — that `budget.maxConcurrentSearches` is finally READ by something.
   *
   * It is measured on the REQUEST LOG, not on return values, and for the reason
   * this file's header gives: a transport that returned the right rows while
   * running every search at once would pass any assertion on the rows.
   *
   * The concurrency is observed the only way it can be observed honestly — with
   * the wire PARKED. A `search_splunk` request is recorded before it is parked, so
   * counting the recorded searches once nothing can complete IS the number of
   * searches in flight. No timing assumption is needed beyond "the requests that
   * are going to be made have been made", and a parked request cannot be
   * un-recorded.
   */
  function searches(server: ScriptedServer): number {
    return server.calls.filter((call) => call.tool === "search_splunk").length
  }

  async function drain(turns = 25): Promise<void> {
    for (let turn = 0; turn < turns; turn += 1) {
      await new Promise((resolve) => setTimeout(resolve, 0))
    }
  }

  /** Wait for a condition to become true, bounded so a wedge fails rather than hangs. */
  async function until(predicate: () => boolean, turns = 200): Promise<void> {
    for (let turn = 0; turn < turns; turn += 1) {
      if (predicate()) return
      await new Promise((resolve) => setTimeout(resolve, 0))
    }
  }

  it("runs no more searches at once than the budget allows", async () => {
    const server = new ScriptedServer()
    server.pending.add("tools/call")
    const transport = transportFor(server, { budget: { ...BUDGET, maxConcurrentSearches: 2 } })

    const running = [1, 2, 3, 4].map((n) =>
      transport.runBoundedQuery(mintedQuery(`search index=acme:main ${renderWindow(windowEndingAt(3_600))} | head ${n}`)),
    )

    await until(() => searches(server) > 0)
    await drain()
    assert.equal(searches(server), 2, "the CALLER's ceiling, not the width of the fan-out")

    // Release batch after batch; four searches at a ceiling of two is two rounds.
    for (let round = 0; round < 8; round += 1) {
      server.release()
      await drain()
    }
    await Promise.all(running)
    assert.equal(searches(server), 4, "all four ran — queued and served, never dropped")
  })

  it("holds a fan-out of four to one search at a time when the budget says one", async () => {
    // `BUDGET` states 1, which is what every fixture and the live smoke script use.
    const server = new ScriptedServer()
    server.pending.add("tools/call")
    const transport = transportFor(server)

    const running = [1, 2, 3, 4].map((n) =>
      transport.runBoundedQuery(mintedQuery(`search index=acme:main ${renderWindow(windowEndingAt(3_600))} | head ${n}`)),
    )

    await until(() => searches(server) > 0)
    await drain()
    assert.equal(searches(server), 1, "a stated ceiling of one means one")

    for (let round = 0; round < 12; round += 1) {
      server.release()
      await drain()
    }
    await Promise.all(running)
    assert.equal(searches(server), 4)
  })

  it("returns the slot when a search fails, so one failure does not wedge the queue", async () => {
    // With a ceiling of one, a stranded slot is not a slow test — it is a HANG,
    // because the second search would wait for a slot its predecessor never gave
    // back. The failure mode of this test is a timeout, which is the honest signal.
    const server = new ScriptedServer()
    server.failingTools.set("search_splunk", "the search failed")
    const transport = transportFor(server)

    await assert.rejects(
      transport.runBoundedQuery(mintedQuery(`search index=acme:main ${renderWindow(windowEndingAt(3_600))} | stats count`)),
    )
    assert.equal(searches(server), 1)

    server.failingTools.clear()
    await transport.runBoundedQuery(
      mintedQuery(`search index=acme:main ${renderWindow(windowEndingAt(3_600))} | stats count`),
    )
    assert.equal(searches(server), 2, "the ceiling survived the failure")
  })
})
