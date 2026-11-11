/**
 * The knowledge-plane failure model — brief TH6B §17.
 *
 * §17 names eight conditions to normalize: connection failure, authentication
 * failure, notebook/source not found, timeout, malformed response, citation
 * missing, partial response, provider error.
 *
 * WHY A CATEGORY AND NOT JUST A MESSAGE
 *
 * The same reason TH6A has one: the hunt loop must treat these differently. An
 * authentication failure will fail again on every retry, so retrying is pure
 * cost. A timeout might succeed on a narrower question. A caller holding only a
 * message string has to pattern-match prose to decide, which is how retry logic
 * becomes folklore.
 *
 * THE INVARIANT THIS FILE SERVES
 *
 * §17: "Knowledge Plane failure MUST NOT become hypothesis refuted." The type
 * system enforces most of that downstream — a failed lookup returns EMPTY facts,
 * and an empty knowledge plane makes a hunt `inconclusive` at worst, never
 * `refuted`. What this file adds is the ability to say WHY, in one place, without
 * parsing prose.
 *
 * §19 SECURITY: nothing here carries a credential. Messages are scrubbed with the
 * same six-rule scrubber TH6A uses — imported rather than reimplemented, because
 * two scrubbers is one scrubber that will drift.
 */

import { scrubMessage } from "../../splunk/mcp/errors.ts"

/** §17: the normalized categories, plus one for "we cannot tell". */
export type KnowledgeErrorCategory =
  | "auth"          // credential missing, wrong, or expired
  | "connection"    // provider unreachable, DNS, refused, TLS
  | "timeout"       // the call did not complete in the allowed window
  | "not-found"     // the notebook or source does not exist
  | "malformed"     // a response arrived but did not have the expected shape
  | "partial"       // a response arrived but was incomplete
  | "provider"      // the provider reported an error of its own
  | "cancelled"     // aborted via AbortSignal
  | "unknown"       // classified as none of the above — never silently "provider"

export interface KnowledgeErrorInfo {
  category: KnowledgeErrorCategory
  /**
   * Whether the hunt loop may usefully try again.
   *
   * A judgement about the HUNT, not about the network: `auth` is not recoverable
   * (the credential will still be wrong), `timeout` and `connection` are (the
   * outage may pass), `malformed` is not (the same question yields the same
   * garbage).
   */
  recoverable: boolean
  /** Already scrubbed. Safe to record in a ledger (§19). */
  message: string
}

/** The error the adapter raises, so callers never see a transport-native error. */
export class KnowledgeTransportError extends Error {
  // Declared as `string` rather than narrowed to the literal class name, so a
  // subclass can give itself its own name — see the same note in TH6A's errors.ts.
  override readonly name: string = "KnowledgeTransportError"
  readonly category: KnowledgeErrorCategory
  readonly recoverable: boolean
  readonly operation: string

  constructor(operation: string, info: KnowledgeErrorInfo, options?: { cause?: unknown }) {
    super(info.message, options)
    this.category = info.category
    this.recoverable = info.recoverable
    this.operation = operation
  }
}

/**
 * Classify an arbitrary thrown value.
 *
 * Inference order matters, and each position is deliberate:
 *
 *   1. `AbortError` first, because it is raised for BOTH a timeout and a caller
 *      cancellation and those need different handling.
 *   2. `not-found` before `connection`, because a missing notebook frequently
 *      SURFACES as a generic upstream error once the provider gives up.
 *   3. `malformed`/`partial` last but explicit, so an unparseable response is
 *      never filed as a provider error — the question may have been answered
 *      perfectly into a shape we failed to read.
 */
export function classifyKnowledgeError(
  operation: string,
  error: unknown,
  options: { callerAborted?: boolean } = {},
): KnowledgeErrorInfo {
  if (error instanceof KnowledgeTransportError) {
    return { category: error.category, recoverable: error.recoverable, message: error.message }
  }

  const name = error instanceof Error ? error.name : ""
  const raw = error instanceof Error ? error.message : String(error)
  const text = scrubMessage(raw).toLowerCase()

  if (name === "AbortError" || text.includes("aborted")) {
    return options.callerAborted === true
      ? { category: "cancelled", recoverable: false, message: `the ${operation} call was cancelled` }
      : {
          category: "timeout",
          recoverable: true,
          message: `the ${operation} call did not complete within the transport timeout`,
        }
  }

  if (/401|403|unauthor|forbidden|invalid token|token expired|authentication|credential/.test(text)) {
    return {
      category: "auth",
      recoverable: false,
      message: `the ${operation} call was refused: the knowledge provider credential was rejected or missing`,
    }
  }

  if (/not found|no such|unknown notebook|missing source|does not exist|404/.test(text)) {
    return {
      category: "not-found",
      recoverable: false,
      message: `the ${operation} call named a notebook or source the provider does not have`,
    }
  }

  if (/econnrefused|enotfound|eai_again|socket hang up|network|unreachable|tls|certificate|dns/.test(text)) {
    return {
      category: "connection",
      recoverable: true,
      message: `the ${operation} call could not reach the knowledge provider`,
    }
  }

  if (/malformed|unexpected token|json|schema|did not match|missing field|parse/.test(text)) {
    return {
      category: "malformed",
      recoverable: false,
      message: `the ${operation} response was not in the expected shape`,
    }
  }

  if (/partial|incomplete|truncated/.test(text)) {
    return {
      category: "partial",
      recoverable: false,
      message: `the ${operation} response was incomplete`,
    }
  }

  if (/failed|error|exited|refused/.test(text)) {
    return {
      category: "provider",
      recoverable: true,
      message: `the ${operation} call failed at the knowledge provider`,
    }
  }

  // §17: an unclassifiable error is `unknown`, NEVER silently `provider`. Filing
  // it as a provider error would assert the provider did something wrong when we
  // do not know that, and the caller would treat a network blip as a bad notebook.
  return {
    category: "unknown",
    recoverable: false,
    message: `the ${operation} call failed for an unrecognised reason`,
  }
}

/** Which retrieval status a category maps to (§9). */
export function statusForCategory(
  category: KnowledgeErrorCategory,
): "not-found" | "provider-error" | "timeout" | "invalid" {
  if (category === "not-found") return "not-found"
  if (category === "timeout") return "timeout"
  if (category === "malformed" || category === "partial") return "invalid"
  return "provider-error"
}
