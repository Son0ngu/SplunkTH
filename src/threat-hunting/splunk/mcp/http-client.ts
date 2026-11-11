/**
 * The MCP-over-HTTP client — TH6A's transport contract, made concrete.
 *
 * WHAT THIS FILE IS, AND WHAT IT IS NOT
 *
 * `mcp/transport.ts` declares `SplunkMCPTransport` and deliberately does not
 * implement it. This file implements the WIRE half: JSON-RPC 2.0 over MCP's
 * Streamable HTTP, exactly as the selected server (`@tocharianou/splunk-mcp`,
 * MCP_TRANSPORT=http) exposes it. `splunk-mcp-client.ts` is the other half — the
 * BOUNDED half, which turns that wire into `listIndexes`/`listSourcetypes`/
 * `profileFields`.
 *
 * The split exists because the two halves have different review obligations.
 * This half is about bytes on a socket and must be read against the server's
 * actual source. That half is about what may be ASKED and must be read against
 * `QueryGuard`.
 *
 * WHY THERE IS NO MCP SDK DEPENDENCY (§20 / the zero-dependency invariant)
 *
 * The brief says to prefer Node built-ins and existing facilities, and to add a
 * dependency only if inspection proves it necessary. Inspection says it is not:
 * the observed server uses `StreamableHTTPServerTransport` behind a single
 * `app.all('/mcp', ...)` handler, which leaves four JSON-RPC method names and a
 * `fetch` call. Vendoring a transport library to send four messages would add a
 * supply-chain edge to save nothing.
 *
 * ON SESSION STATE — TWO STATEMENTS THAT LOOK CONTRADICTORY, ABOUT TWO
 * DIFFERENT ARTEFACTS. The source quoted below is the package **as published**.
 * The server this client actually talks to is that package **with a local patch
 * applied**, and the patch is precisely here — which is why the same file can
 * quote a `sessionIdGenerator` and still assume statelessness.
 *
 *   - `@tocharianou/splunk-mcp` 1.0.1 **as published** constructs the transport
 *     WITH a `sessionIdGenerator`. That selects the SDK's STATEFUL mode, so a
 *     non-initialization request arriving without `Mcp-Session-Id` is rejected.
 *     A second defect sits in the same eight lines: `handleRequest(req, res)`
 *     omits the third `parsedBody` argument while `express.json()` upstream has
 *     already drained the stream, so **every** POST answers `-32700 Parse error:
 *     stream is not readable`. The package cannot serve an HTTP client as
 *     shipped, which is why no client could be written against it unpatched.
 *   - The **deployment** patches those two lines to the SDK's documented
 *     stateless form (`sessionIdGenerator: undefined`) and passes `req.body`,
 *     asserting the anchors it edits — so the server we OBSERVE is genuinely
 *     stateless, which is what this client is written against. It patches a
 *     **third** thing that is not this client's concern but is worth knowing
 *     here: `app.listen(port, …)` names no host, so as published Node bound
 *     **every** interface while the process held the Splunk ADMIN credential.
 *     The deployment pins the listener to `127.0.0.1`. The patch lives in the
 *     installer, not in this repo; a reinstall that does not carry it silently
 *     restores a stateful, LAN-exposed server, and the failure presents as a
 *     Parse error rather than as a missing patch.
 *
 * Hence a session id is not expected here, and the opportunistic capture below
 * is kept anyway because it costs nothing and is correct either way: if a
 * reinstall reverts the server to the published form, an id appears and we echo
 * it. What would be wrong is DEPENDING on one of the two readings — so state
 * which artefact a claim is about, and this stops being a contradiction.
 *
 * THE PROTOCOL, AS OBSERVED — NOT AS USUALLY DESCRIBED
 *
 * Read from the package's own `dist/index.js`:
 *
 *     const httpTransport = new StreamableHTTPServerTransport({
 *         sessionIdGenerator: () => `session-${Date.now()}`,
 *     });
 *     app.all('/mcp', async (req, res) => { await httpTransport.handleRequest(req, res); });
 *     await server.connect(httpTransport);
 *
 * Read from `@modelcontextprotocol/sdk`'s `streamableHttp.js`, which follows the
 * spec the server was built against:
 *
 *   - Accept must contain BOTH `application/json` and `text/event-stream`, in
 *     that order, or the request is answered 406. This is not optional
 *     politeness; it is a precondition.
 *   - When the request's Accept contains `application/json`, responses are plain
 *     JSON. When it does not, they are SSE frames. We send JSON-and-SSE, so we
 *     must handle both shapes anyway — a proxy or a version bump could flip it.
 *   - `Mcp-Session-Id` is attached to the response ONLY when the server was
 *     constructed with a session id generator AND the server has been
 *     `connect`ed. The package as published passes one; the patched server we
 *     run does not (see the note above), so **no session id is expected** here.
 *     The spec's client behaviour is to echo one back if it appears, so we
 *     capture it opportunistically, send it when present, and never require it.
 *     That is the whole of our session handling, and it is correct under both
 *     forms of the server — which is the point of writing it that way.
 *
 * WHAT IS DELIBERATELY NOT IMPLEMENTED
 *
 * The brief asks for several behaviours "if the actual implementation requires
 * them", and for nothing merely because MCP makes it common. Each of these was
 * checked against the server's source and found either unnecessary or
 * unsupported:
 *
 *   - GET /mcp for server-initiated streams: this server registers the endpoint
 *     with `app.all`, so a GET does not 405, but nothing in it ever calls
 *     `send()` outside a request — the client never needs the stream, so
 *     opening one would add a socket and a lifecycle that no observed behaviour
 *     justifies.
 *   - DELETE /mcp session termination: not implemented, because we track no
 *     session lifecycle. An id is captured opportunistically and echoed when the
 *     server sends one; nothing here owns a session to end, so a DELETE would be
 *     a request we could not justify.
 *   - `notifications/cancelled`: not sent. The server has no cancellation
 *     handler; it cannot interrupt `handleSearchSplunk`'s poll loop, and a
 *     notification it ignores would be a lie about what we did. Cancellation is
 *     an AbortSignal on our socket — see `#fetchJsonRpc` — and its real
 *     effect is that we stop waiting and drop the connection.
 *   - Resumability / `Last-Event-ID`: nothing is replayed. We open no
 *     server-initiated stream, so there is no event log to resume — and a
 *     resumption we asked for would be a request the client has no use for even
 *     if the session turns out to be stateful (see the note above).
 *   - Server-initiated `sampling` / `roots` / `elicitation`: this server declares
 *     no such capability and issues no requests, so there is nothing to answer.
 *
 * NO MCP TYPE ESCAPES THIS FILE. Nothing here is exported except the class and
 * its options, and the class's one public method returns `unknown` — the same
 * containment `runBoundedQuery` uses.
 *
 * §19 — NO CREDENTIAL IS HELD, SENT, OR LOGGED
 *
 * This client speaks to the MCP SERVER. It has no Splunk token, no Splunk
 * username, and no way to acquire one: its options carry a URL and nothing else.
 * The server owns the Splunk credential (runtime-decision §4), which is what
 * makes a compromise of this process a compromise of a client and not of an
 * estate.
 */

/** Thrown for anything that went wrong on the wire. Rethrown, never exported upward. */
export class McpHttpError extends Error {
  override readonly name: string = "McpHttpError"
  /** HTTP status, when the failure had one. `undefined` for transport-level faults. */
  readonly status?: number
  /** JSON-RPC error code, when the failure was a JSON-RPC error. */
  readonly rpcCode?: number
  constructor(message: string, options: { status?: number; rpcCode?: number; cause?: unknown } = {}) {
    super(message, { cause: options.cause })
    if (options.status !== undefined) this.status = options.status
    if (options.rpcCode !== undefined) this.rpcCode = options.rpcCode
  }
}

/** Thrown when the caller's AbortSignal fired. Distinct so it is never filed as a timeout. */
export class McpAbortError extends Error {
  override readonly name: string = "AbortError"
}

export interface HttpMcpClientOptions {
  /**
   * The MCP server endpoint — scheme, host, port and path, e.g.
   * `http://127.0.0.1:3008/mcp`.
   *
   * A URL, not a host and a port and a flag. The server's own configuration
   * (`MCP_HTTP_PORT ?? 3008`, `app.all('/mcp', ...)`) is the server's business;
   * what this client needs to be told is where the finished endpoint is. There
   * is deliberately no default: a default endpoint is a configuration that
   * silently points somewhere.
   *
   * `http://` is accepted only for a loopback host (`127.0.0.1`, `localhost`,
   * `[::1]`); anything remote must be `https://`, because the MCP wire carries
   * no credential of its own and the server behind it does.
   */
  endpoint: string
  /**
   * Milliseconds before an in-flight request is abandoned. Default 10 minutes —
   * deliberately above the server's own hardcoded 60-second search ceiling, so
   * that a search which cannot finish fails with the SERVER's diagnosis rather
   * than with a client timeout that fired first. See `DEFAULT_TIMEOUT_MS`.
   */
  timeoutMs?: number
  /** Injected for tests. Defaults to global `fetch`. */
  fetchImpl?: typeof fetch
  /**
   * Sent as `initialize.params.clientInfo`.
   *
   * Provenance only — the server does not branch on it. Defaults to this
   * repository's identity so a server-side log can say who called.
   */
  clientName?: string
  clientVersion?: string
  /**
   * The protocol revision this client speaks.
   *
   * Defaults to the revision the observed SDK (`@modelcontextprotocol/sdk`
   * 1.23.0) negotiates. Overridable because the revision is the one field that
   * may legitimately differ across deployments, and a hard-coded constant in a
   * client is a claim about a server we have not met.
   */
  protocolVersion?: string
}

/** What the client knows after a successful `initialize`. */
export interface InitializeOutcome {
  /** The revision the SERVER chose, which may differ from the one we offered. */
  protocolVersion?: string
  serverName?: string
  serverVersion?: string
  /** The session id, when the server issued one. Echoed on later requests. */
  sessionId?: string
}

/**
 * Ten minutes, and the reason is that this clock must NOT be the one that fires.
 *
 * The MCP server abandons a search job on its own after 60 SECONDS — `search.js`
 * polls 60 times at one second — and that ceiling is HARDCODED: no environment
 * variable, no argument, no configuration on this side moves it. A client patience
 * BELOW it therefore does not shorten anything the server was going to do; it only
 * replaces the server's explanation with a client-side one. Measured: the first
 * live run of `scripts/live-splunk-smoke.ts` reported "the MCP call timed out after
 * 30000ms without a response" while Splunk was still working, where the honest
 * report was the server's own "Search job timed out after 60 seconds".
 *
 * So the default sits comfortably ABOVE the server's wall, and what a client sees
 * when a search cannot finish is the server's diagnosis rather than our impatience.
 * Ten minutes is the stated operational ceiling for one call.
 *
 * IT DOES NOT MAKE ANY SEARCH RUN LONGER, and that is worth stating plainly so the
 * number is not mistaken for a capability. It is an upper bound on how long THIS
 * side waits; the server still gives up at 60 seconds, and a job the server has
 * abandoned cannot be completed by any value set here. A search that needs more
 * than 60 seconds on this lab needs the server's poll ceiling raised, which means
 * patching a third-party package — not a change to this file.
 *
 * The cost of setting it high is real and bounded: a genuinely unresponsive
 * endpoint (not a slow search — a hung socket) now takes ten minutes to fail
 * instead of thirty seconds, and under the transport's search-slot ceiling a hung
 * call holds its slot for that whole time. Both are acceptable against the
 * alternative, which is a diagnostic that names the wrong culprit.
 */
const DEFAULT_TIMEOUT_MS = 600_000
const DEFAULT_PROTOCOL_VERSION = "2025-06-18"
const DEFAULT_CLIENT_NAME = "splunkth"
const DEFAULT_CLIENT_VERSION = "0.1.0"

/**
 * Hosts where plaintext HTTP does not cross a network.
 *
 * The MCP server holds the Splunk credential, and this client sends no
 * credential of its own: an `http://` endpoint is only acceptable when the
 * socket cannot leave the machine. Everything else must be `https://`.
 *
 * `new URL()` keeps IPv6 hostnames bracketed, hence `[::1]`.
 */
const LOOPBACK_HOSTS: ReadonlySet<string> = new Set(["127.0.0.1", "localhost", "[::1]"])

/**
 * Refuse a plaintext endpoint that is not loopback.
 *
 * A misconfigured `http://0.0.0.0:3008/mcp` would otherwise put the whole
 * request/response stream — including hunt evidence — on the wire in clear
 * text, and nothing downstream can detect that it happened. An endpoint that
 * does not parse is left alone: `fetch` will report it, and inventing a second
 * error path here would change behaviour the tests already pin.
 */
function assertEndpointTransportSafe(endpoint: string): void {
  let url: URL
  try {
    url = new URL(endpoint)
  } catch {
    return
  }
  if (url.protocol !== "http:") return
  if (LOOPBACK_HOSTS.has(url.hostname)) return
  throw new Error(
    `HttpMcpClient refuses plaintext http:// to "${url.hostname}"; the MCP server ` +
      `holds the Splunk credential, so use https:// or bind it to loopback`,
  )
}

/** An SSE `data:` frame, or a bare JSON body. Both are legal replies. */
function parseBody(contentType: string, body: string): unknown {
  const type = contentType.toLowerCase()
  if (!type.includes("text/event-stream")) {
    try {
      return JSON.parse(body)
    } catch {
      // A body that is neither JSON nor SSE cannot be read. The caller turns
      // this into `malformed`; it is never treated as an empty success.
      throw new McpHttpError("the MCP response body was not valid JSON")
    }
  }
  // SSE: concatenate every `data:` payload. A single JSON-RPC message may be
  // split across several data lines by the framing rules, so joining is the
  // correct read, not merely a tolerant one.
  const payloads: string[] = []
  for (const line of body.split(/\r?\n/)) {
    if (!line.startsWith("data:")) continue
    payloads.push(line.slice(5).replace(/^ /, ""))
  }
  if (payloads.length === 0) {
    throw new McpHttpError("the MCP response was an event stream with no data frame")
  }
  try {
    return JSON.parse(payloads.join("\n"))
  } catch {
    throw new McpHttpError("the MCP event stream carried a data frame that was not valid JSON")
  }
}

/**
 * Read `result.content[].text` out of a `tools/call` result.
 *
 * The observed server returns exactly one text block per tool:
 *
 *     return { content: [{ type: 'text', text: result }] };
 *     return { content: [{ type: 'text', text: `Error: ${...}` }], isError: true };
 *
 * So this reads that shape and nothing else. A result with no text block is not
 * "empty" — it is a shape we do not understand, and folding the two together
 * would make an unrecognised reply read as a successful empty answer. That is
 * the same distinction `parseRawQueryResult` draws upstream.
 *
 * Multiple text blocks are joined with a newline rather than being ignored: the
 * spec allows a tool to answer in pieces, and concatenation is the only reading
 * that loses nothing.
 */
function readToolText(result: unknown): string {
  if (result === null || typeof result !== "object") {
    throw new McpHttpError("the MCP tool result was not an object")
  }
  const content = (result as { content?: unknown }).content
  if (!Array.isArray(content)) {
    throw new McpHttpError("the MCP tool result carried no content array")
  }
  const texts: string[] = []
  for (const block of content) {
    if (block === null || typeof block !== "object") continue
    const typed = block as { type?: unknown; text?: unknown }
    if (typed.type === "text" && typeof typed.text === "string") texts.push(typed.text)
  }
  if (texts.length === 0) {
    throw new McpHttpError("the MCP tool result carried no text content")
  }
  return texts.join("\n")
}

export class HttpMcpClient {
  #endpoint: string
  #timeoutMs: number
  #fetch: typeof fetch
  #clientName: string
  #clientVersion: string
  #protocolVersion: string

  /** The session id the server issued, if any. Empty until `initialize` succeeds. */
  #sessionId = ""
  #initialized = false
  #initializePromise: Promise<InitializeOutcome> | undefined
  #nextId = 1

  constructor(options: HttpMcpClientOptions) {
    if (options.endpoint.trim() === "") {
      throw new Error("HttpMcpClient requires an endpoint; there is no default MCP server")
    }
    assertEndpointTransportSafe(options.endpoint)
    this.#endpoint = options.endpoint
    this.#timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS
    // Bound to `globalThis` because an unbound `fetch` throws "Illegal
    // invocation" when called off its receiver — a failure that would only
    // appear on a real request, never under a test that injects its own.
    this.#fetch = options.fetchImpl ?? globalThis.fetch.bind(globalThis)
    this.#clientName = options.clientName ?? DEFAULT_CLIENT_NAME
    this.#clientVersion = options.clientVersion ?? DEFAULT_CLIENT_VERSION
    this.#protocolVersion = options.protocolVersion ?? DEFAULT_PROTOCOL_VERSION
  }

  /** The negotiated revision, once `initialize` has completed. */
  get protocolVersion(): string | undefined {
    return this.#initialized ? this.#serverProtocolVersion : undefined
  }
  #serverProtocolVersion: string | undefined

  /** The session id, when the server issued one. Never a credential. */
  get sessionId(): string {
    return this.#sessionId
  }

  /**
   * §1: perform the MCP handshake, at most once per client.
   *
   * Concurrent first callers share one handshake rather than racing two. The
   * promise is cleared on failure so a transient connection error does not
   * poison the client forever — a hunt that retries after the server comes back
   * must be able to.
   */
  async initialize(signal?: AbortSignal): Promise<InitializeOutcome> {
    if (this.#initialized) return this.#outcome()
    this.#initializePromise ??= this.#handshake(signal).catch((error: unknown) => {
      this.#initializePromise = undefined
      throw error
    })
    return this.#initializePromise
  }

  #outcome(): InitializeOutcome {
    const outcome: InitializeOutcome = {}
    if (this.#serverProtocolVersion !== undefined) outcome.protocolVersion = this.#serverProtocolVersion
    if (this.#serverName !== undefined) outcome.serverName = this.#serverName
    if (this.#serverVersion !== undefined) outcome.serverVersion = this.#serverVersion
    if (this.#sessionId !== "") outcome.sessionId = this.#sessionId
    return outcome
  }
  #serverName: string | undefined
  #serverVersion: string | undefined

  async #handshake(signal?: AbortSignal): Promise<InitializeOutcome> {
    const result = await this.#request(
      "initialize",
      {
        protocolVersion: this.#protocolVersion,
        capabilities: {},
        clientInfo: { name: this.#clientName, version: this.#clientVersion },
      },
      signal,
    )

    if (result !== null && typeof result === "object") {
      const typed = result as { protocolVersion?: unknown; serverInfo?: unknown }
      if (typeof typed.protocolVersion === "string") this.#serverProtocolVersion = typed.protocolVersion
      if (typed.serverInfo !== null && typeof typed.serverInfo === "object") {
        const info = typed.serverInfo as { name?: unknown; version?: unknown }
        if (typeof info.name === "string") this.#serverName = info.name
        if (typeof info.version === "string") this.#serverVersion = info.version
      }
    }

    // The spec's `notifications/initialized` is fire-and-forget: the server
    // returns 202 with an empty body. It is sent, and its failure is NOT fatal
    // — the handshake has already succeeded, and a server that ignores the
    // notification is still a working server. Making it fatal would turn a
    // cosmetic omission into an outage.
    await this.#notify("notifications/initialized", {}, signal).catch(() => undefined)

    this.#initialized = true
    return this.#outcome()
  }

  /**
   * §1: call one MCP tool and return its TEXT payload.
   *
   * Text, not a parsed object, and that is the honest signature: the observed
   * server formats every tool's answer as prose (`lines.join('\n')`). A client
   * that promised an object here would be promising something the server does
   * not send. Reading that prose is the bounded half's job, and it is where the
   * format is documented against the handler that emits it.
   */
  async callTool(name: string, args: Record<string, unknown>, signal?: AbortSignal): Promise<string> {
    await this.initialize(signal)
    const result = await this.#request("tools/call", { name, arguments: args }, signal)

    if (result !== null && typeof result === "object") {
      const typed = result as { isError?: unknown }
      // The observed server reports a tool failure as a successful JSON-RPC
      // response carrying `isError: true` and an `Error: ...` text block. Left
      // unread, that would be indistinguishable from a tool that legitimately
      // answered with the word "Error" — so it is turned into a throw HERE,
      // where the JSON-RPC layer can still see the flag.
      //
      // The server's own wording is passed through UNMODIFIED, and that is
      // deliberate. `classifyMcpError` reads prose, and its patterns are
      // ordered: a message naming "invalid spl" is a rejection, one naming
      // "403" is auth, one naming "failed" is an execution fault. A wrapper
      // prefix of our own would be matched FIRST and would flatten all three
      // into whichever category its wording happened to trigger — which is how
      // a transport stops reporting what the backend actually said.
      //
      // So an `isError` whose text matches nothing classifies as `unknown`,
      // and that is the correct outcome rather than a gap: we genuinely do not
      // know whether the query ran.
      if (typed.isError === true) {
        throw new McpHttpError(`the ${name} tool reported an error: ${readToolText(result)}`)
      }
    }

    return readToolText(result)
  }

  // ── the wire ──────────────────────────────────────────────────────────────

  /**
   * One JSON-RPC request, with the handshake done first.
   *
   * The `initialize` call itself comes through here, which is why the handshake
   * is a separate method: `#request` must not recurse into `callTool`.
   */
  async #request(method: string, params: unknown, signal?: AbortSignal): Promise<unknown> {
    const id = this.#nextId
    this.#nextId += 1
    const message = await this.#post({ jsonrpc: "2.0", id, method, params }, signal)

    if (message === null || typeof message !== "object") {
      throw new McpHttpError(`the ${method} response was not a JSON-RPC object`)
    }
    const envelope = message as { id?: unknown; result?: unknown; error?: unknown }

    // Correlation. A reply bearing a different id is not our answer, and
    // accepting it would mean attributing one query's rows to another's.
    if (envelope.id !== id) {
      throw new McpHttpError(
        `the ${method} response carried id ${JSON.stringify(envelope.id)}, expected ${id}`,
      )
    }

    if (envelope.error !== undefined && envelope.error !== null) {
      const error = envelope.error as { code?: unknown; message?: unknown; data?: unknown }
      const code = typeof error.code === "number" ? error.code : undefined
      const detail =
        typeof error.message === "string" && error.message !== ""
          ? error.message
          : typeof error.data === "string"
            ? error.data
            : "no message"
      // The wording matters, because `classifyMcpError` reads PROSE — MCP
      // defines no machine-readable error taxonomy, so classification has to be
      // inferred from text. A JSON-RPC error is a REFUSAL: the server was asked
      // and answered no. Phrasing it without that word ("Invalid params", say)
      // leaves every pattern unmatched and files it as `unknown`, which tells
      // the loop nothing and reads in a ledger as an unclassifiable fault.
      //
      // The word is therefore carried here deliberately, and the JSON-RPC code
      // is attached as `rpcCode` for a reader that wants the precise reason.
      // This is not a second taxonomy: it is the existing one, given a sentence
      // it can actually parse.
      throw new McpHttpError(`the ${method} call was rejected by the MCP server: ${detail}`, {
        ...(code !== undefined ? { rpcCode: code } : {}),
      })
    }

    if (!("result" in envelope)) {
      throw new McpHttpError(`the ${method} response carried neither result nor error`)
    }
    return envelope.result
  }

  /** A JSON-RPC notification. No id, and a 202 with no body is the expected reply. */
  async #notify(method: string, params: unknown, signal?: AbortSignal): Promise<void> {
    await this.#post({ jsonrpc: "2.0", method, params }, signal)
  }

  /**
   * POST one JSON-RPC message and return the decoded body.
   *
   * Cancellation lives here and nowhere else, because a socket in flight is the
   * only thing there is to cancel (§17). Two aborts can end this request — the
   * caller's signal and our own timeout — and they are deliberately kept
   * distinguishable:
   *
   *   - the caller's abort throws `AbortError`, which `classifyMcpError` files
   *     as `cancelled`;
   *   - the timeout throws a plain error mentioning the window, which the same
   *     classifier files as `timeout`.
   *
   * Collapsing them would make a hunt that the operator stopped indistinguishable
   * from one that ran too long, and the loop branches differently on the two.
   */
  async #post(message: unknown, signal?: AbortSignal): Promise<unknown> {
    const controller = new AbortController()
    const onAbort = (): void => controller.abort(signal?.reason)
    if (signal !== undefined) {
      if (signal.aborted) throw new McpAbortError("the MCP call was cancelled before it started")
      signal.addEventListener("abort", onAbort, { once: true })
    }
    const timer = setTimeout(() => controller.abort(new Error("timeout")), this.#timeoutMs)

    let response: Response
    try {
      response = await this.#fetch(this.#endpoint, {
        method: "POST",
        headers: this.#headers(),
        body: JSON.stringify(message),
        signal: controller.signal,
      })
    } catch (error) {
      // The caller's signal, not ours, is what decides which of these this is.
      // `controller.abort()` produces the same `AbortError` either way, so the
      // discriminator has to be the ORIGINAL signal's state.
      if (signal?.aborted === true) {
        throw new McpAbortError("the MCP call was cancelled")
      }
      if (controller.signal.aborted) {
        // The word "timeout" is in the message because `classifyMcpError` reads
        // prose and its timeout branch keys on the `AbortError` name, which a
        // `fetch` rejection does NOT reliably carry: the built-in `fetch`
        // rejects a signal-aborted request as `TypeError: fetch failed` when
        // the abort comes from the socket layer rather than from a pre-aborted
        // signal. Without a recognisable word here, a real timeout files as
        // `unknown`, and the loop loses the one bit it branches on — §16's
        // "timeout is recoverable, narrow and retry".
        throw new McpHttpError(
          `the MCP call timed out after ${this.#timeoutMs}ms without a response`,
          { cause: error },
        )
      }
      throw error
    } finally {
      clearTimeout(timer)
      signal?.removeEventListener("abort", onAbort)
    }

    // The observed server answers 406 when Accept is wrong, 4xx for a malformed
    // JSON-RPC frame, and 5xx for a handler that threw past its own catch. The
    // body is included because MCP carries its diagnostics there.
    if (!response.ok) {
      const body = await response.text().catch(() => "")
      throw new McpHttpError(
        `the MCP server answered HTTP ${response.status}${body.trim() === "" ? "" : `: ${body.slice(0, 200)}`}`,
        { status: response.status },
      )
    }

    // Session capture. The spec says the server MAY attach `Mcp-Session-Id` on
    // the initialize response, and a client that then omits it on later calls
    // would be silently unauthenticated. We echo it when offered and never
    // require it, which is exactly what this server's configuration supports.
    const sessionId = response.headers.get("mcp-session-id")
    if (sessionId !== null && sessionId !== "") this.#sessionId = sessionId

    // A 202 means "accepted, nothing to say" — the reply to a notification.
    if (response.status === 202) return undefined

    const body = await response.text()
    if (body.trim() === "") {
      throw new McpHttpError("the MCP server returned an empty response body")
    }
    return parseBody(response.headers.get("content-type") ?? "", body)
  }

  #headers(): Record<string, string> {
    const headers: Record<string, string> = {
      "content-type": "application/json",
      // Both media types, in this order. `StreamableHTTPServerTransport` rejects
      // the request with 406 without the pair, and the order is part of how it
      // decides whether to answer with JSON or an event stream.
      accept: "application/json, text/event-stream",
    }
    if (this.#sessionId !== "") headers["mcp-session-id"] = this.#sessionId
    return headers
  }
}
