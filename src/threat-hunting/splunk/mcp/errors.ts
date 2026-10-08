/**
 * The MCP failure model — brief §16, §17, §19 (TH6A).
 *
 * §16 asks for six failure classes to be normalized into domain errors:
 * authentication, connection, timeout, query rejected, query execution failure,
 * malformed response. This file is that vocabulary.
 *
 * WHY A CATEGORY AND NOT JUST A MESSAGE
 *
 * The hunt loop must treat these differently. An authentication failure will
 * fail again on every retry, so retrying is pure cost; a timeout might succeed
 * on a narrower query, so the correct response is to escalate the stage rather
 * than to abort. A caller that only has a message string has to pattern-match
 * prose to make that decision, which is how retry logic becomes folklore.
 *
 * `recoverable` encodes the one bit the loop actually branches on. It is a
 * judgement about the HUNT, not about the network: `auth` is not recoverable
 * (the credential will still be wrong), `timeout` is (narrow and retry),
 * `malformed` is not (the same query will produce the same garbage).
 *
 * §19: NOTHING HERE CARRIES A CREDENTIAL. `McpTransportError.message` is
 * constructed by the transport and is expected to be already scrubbed; the
 * adapter additionally runs every message it stores through `scrubMessage`
 * below, because "expected to be" is not a guarantee and the cost of being
 * wrong is a token in a ledger.
 */

/** §16: the six normalized classes, plus one for "we cannot tell". */
export type McpErrorCategory =
  | "auth"          // credential missing, wrong, or expired
  | "connection"    // server unreachable, DNS, refused, TLS
  | "timeout"       // the call did not complete in the allowed window
  | "rejected"      // the server refused the query (parse error, forbidden SPL)
  | "execution"     // the query ran and failed (backend error mid-search)
  | "malformed"     // a response arrived but did not have the expected shape
  | "cancelled"     // aborted via AbortSignal (§17)
  | "unknown"       // classified as none of the above — never silently "execution"

export interface McpErrorInfo {
  category: McpErrorCategory
  /** Whether the hunt loop may usefully try again. See the note above. */
  recoverable: boolean
  /** Already scrubbed. Safe to put in a ledger record (§19). */
  message: string
}

/** The error the adapter raises, so callers never see a transport-native error. */
export class McpTransportError extends Error {
  // Declared as `string` rather than narrowed to the literal class name.
  // `override readonly name = "McpTransportError"` would type the property as
  // that literal, and then no subclass could give itself a different name —
  // TypeScript requires the override to be assignable to the base. Since
  // `HuntCancelledError` below needs its own name for logs and for `instanceof`
  // readability, the base declares the wider type and each class supplies its
  // own value.
  override readonly name: string = "McpTransportError"
  readonly category: McpErrorCategory
  readonly recoverable: boolean
  /** The operation that failed, e.g. `"profileFields"`. For diagnostics (§19). */
  readonly operation: string

  constructor(operation: string, info: McpErrorInfo, options?: { cause?: unknown }) {
    super(info.message, options)
    this.category = info.category
    this.recoverable = info.recoverable
    this.operation = operation
  }
}

/** §17: a distinct type so cancellation is never mistaken for a failure. */
export class HuntCancelledError extends McpTransportError {
  // Widened to `string` deliberately. `McpTransportError.name` narrows to the
  // literal `"McpTransportError"` (via `override readonly name = ...`), so a
  // subclass cannot narrow it further to a DIFFERENT literal — TypeScript
  // requires the more specific type to be assignable to the base. Re-declaring
  // it as `string` is the honest fix: `instanceof` is how callers discriminate
  // these, and the runtime value stays the class name for logs.
  override readonly name: string = "HuntCancelledError"
  constructor(operation: string) {
    super(operation, {
      category: "cancelled",
      recoverable: false,
      message: `the ${operation} call was cancelled before it completed`,
    })
  }
}

/**
 * Classify an arbitrary thrown value.
 *
 * Deliberately pattern-matching on text, because that is all an MCP client
 * gives us — MCP does not define a machine-readable error taxonomy, so the
 * categories must be inferred. The inference order matters:
 *
 *   1. `AbortError` first, because the MCP SDK raises it for BOTH a timeout and
 *      a caller cancellation, and they need different handling (§17).
 *   2. Auth before connection, because an auth failure often SURFACES as a
 *      connection error once the server closes the socket.
 *   3. Malformed last but explicit, so an unparseable response is never filed
 *      as an execution failure — the query may have run perfectly.
 *
 * `timeoutMs` disambiguates the `AbortError` case: an abort the CALLER did not
 * request, arriving at the timeout boundary, is a timeout.
 */
export function classifyMcpError(
  operation: string,
  error: unknown,
  options: { callerAborted?: boolean } = {},
): McpErrorInfo {
  if (error instanceof HuntCancelledError) {
    return { category: "cancelled", recoverable: false, message: error.message }
  }
  if (error instanceof McpTransportError) {
    return { category: error.category, recoverable: error.recoverable, message: error.message }
  }
  // §16: an unguarded query is a REJECTION, and saying so is not a convenience.
  //
  // `UnguardedQueryError` is raised by `boundedQuery` when a query it was handed
  // was never authorised — a `DENY`, or empty SPL. That is the guard refusing,
  // which is the definition of `rejected`, and the loop already responds to
  // `rejected` by not retrying.
  //
  // Left to the pattern-matching below it would fall through to `unknown`,
  // because its message says "refusing to construct an executable query from a
  // DENIED guard decision" and none of the regexes match "refusing" or
  // "DENIED". `unknown` is *safe* — it is not retried either — but it is
  // WRONG: a reader of the ledger would see a guard refusal recorded as an
  // unclassifiable fault, and would go looking for a network problem that does
  // not exist.
  //
  // Detected by name rather than by `instanceof` because this module must not
  // import `transport.ts`: that would make the failure vocabulary depend on the
  // transport contract, and `transport.ts` already imports nothing from here,
  // which is a direction worth keeping.
  if (error instanceof Error && error.name === "UnguardedQueryError") {
    return {
      category: "rejected",
      recoverable: false,
      message: `the ${operation} query was refused by QueryGuard before execution`,
    }
  }

  const name = error instanceof Error ? error.name : ""
  const raw = error instanceof Error ? error.message : String(error)
  const text = scrubMessage(raw).toLowerCase()

  // §17: cancellation is not a failure and must not be recorded as one.
  //
  // THREE SPELLINGS, because a timeout reaches here in three shapes and only
  // the first was covered. `AbortError` is what the MCP SDK raises. A bare
  // "aborted" in the text is what an undici socket teardown often leaves. And
  // a client that enforced its OWN deadline — `HttpMcpClient` does, because the
  // MCP server has no request-timeout header — has no `AbortError` to show,
  // only a sentence saying so. Without the third spelling that case classified
  // as `unknown`, which is the one outcome §16 exists to prevent: `timeout` is
  // recoverable (narrow and retry) and `unknown` is not, so the loop would
  // abandon a hunt it could have salvaged.
  if (name === "AbortError" || text.includes("aborted") || /timed out|timeout/.test(text)) {
    return options.callerAborted === true
      ? { category: "cancelled", recoverable: false, message: `the ${operation} call was cancelled` }
      : {
          category: "timeout",
          recoverable: true,
          message: `the ${operation} call did not complete within the transport timeout`,
        }
  }

  if (/401|403|unauthor|forbidden|invalid token|token expired|authentication/.test(text)) {
    return {
      category: "auth",
      recoverable: false,
      message: `the ${operation} call was refused: the Splunk credential was rejected or missing`,
    }
  }

  if (/econnrefused|enotfound|eai_again|socket hang up|network|unreachable|tls|certificate|dns/.test(text)) {
    return {
      category: "connection",
      recoverable: true,
      message: `the ${operation} call could not reach the Splunk MCP server`,
    }
  }

  if (/malformed|unexpected token|json|schema|did not match|missing field/.test(text)) {
    return {
      category: "malformed",
      recoverable: false,
      message: `the ${operation} response was not in the expected shape`,
    }
  }

  // The `error` here is deliberately qualified by an ADJACENT `search`, and the
  // gap is bounded. Two earlier forms were wrong, and both misfiled executions
  // as rejections:
  //
  //   - a bare `|error|` alternative matched the literal word "error", which
  //     every backend failure message contains;
  //   - `search.*error` matched across the whole string, so
  //     "search_splunk tool reported an error" matched — i.e. again everything.
  //
  // `\s+` bounds it to the phrase "search error", which is what a refusal to
  // run a query looks like. A rejection is a refusal to RUN; an execution
  // failure is a query that ran and went wrong. §16 keeps them apart because
  // the loop treats them differently, and `execution` is the recoverable one.
  //
  // "search failed" is deliberately NOT in this set. A search that failed had
  // begun to run, which makes it an execution fault — and `failed` is exactly
  // the word the execution branch below keys on. Putting it here would have
  // made the two branches disagree about the same sentence.
  if (/search\s+(?:error|not found)|unknown search|parse|syntax|invalid spl|rejected/.test(text)) {
    return {
      category: "rejected",
      recoverable: false,
      message: `the ${operation} query was rejected by the backend`,
    }
  }

  if (/failed|error|exited/.test(text)) {
    return {
      category: "execution",
      recoverable: true,
      message: `the ${operation} query failed during execution`,
    }
  }

  // §16: an unclassifiable error is `unknown`, NEVER silently `execution`. Filing
  // it as execution would tell the loop a query ran and failed when we do not
  // actually know that, and the loop would escalate a stage for the wrong reason.
  return {
    category: "unknown",
    recoverable: false,
    message: `the ${operation} call failed for an unrecognised reason`,
  }
}

/**
 * §19: strip anything credential-shaped from a message before it is stored.
 *
 * Six patterns, because six shapes reach us in practice:
 *
 *   1. An `Authorization` header. The whole VALUE goes, including the scheme
 *      word — matching only `authorization:` leaves `Bearer <token>` sitting in
 *      the message, which is the failure this rule was written to prevent.
 *   2. A scheme-prefixed credential with no header around it.
 *   3. A labelled assignment, `token=`, `password=`, `session_key=`.
 *   4. A JWT-shaped run. Splunk session keys are frequently JWTs, whose `.`
 *      separators defeat a plain base64 character class — so the dot is IN the
 *      class rather than ending the match.
 *   5. A bare long opaque run with no label and no scheme.
 *   6. A URL-embedded credential, `?token=...` or `&password=...`.
 *
 * Rules 4 and 5 are the over-eager ones and they earn their place: a Splunk
 * session key is a long opaque string, and when a client library prints one
 * there is no label around it to match on. Over-redacting a diagnostic is a
 * small cost; leaking a session key into a ledger record is not, and the ledger
 * is written to disk.
 */
export function scrubMessage(message: string): string {
  return message
    // 1. Header form: consume everything after the colon, scheme included.
    .replace(/\bauthorization\s*[:=]\s*[^\s,;]+(?:\s+[^\s,;]+)*/gi, "Authorization: [redacted]")
    // 2. A scheme-prefixed credential, e.g. `Bearer eyJ...` outside a header.
    .replace(/\b(bearer|splunk|token)\s+[A-Za-z0-9._~+/-]{8,}=*/gi, "$1 [redacted]")
    // 3. Labelled assignment. Quoted values are consumed whole.
    .replace(
      /\b(token|password|passwd|secret|api[_-]?key|session[_-]?key|sessionkey)\s*[:=]\s*("[^"]*"|'[^']*'|\S+)/gi,
      "$1=[redacted]",
    )
    // 4. JWT / dot-separated opaque run. The dot is inside the class on purpose.
    .replace(/\b[A-Za-z0-9_-]{8,}\.[A-Za-z0-9._-]{16,}\b/g, "[redacted]")
    // 5. Bare base64/hex run with no label.
    .replace(/\b[A-Za-z0-9+/]{40,}={0,2}\b/g, "[redacted]")
    // 6. Credential in a URL query string.
    .replace(
      /([?&](?:token|password|secret|api[_-]?key|session[_-]?key)=)[^&\s]*/gi,
      "$1[redacted]",
    )
}
