/**
 * TH7C §3/§11: the concrete DeepSeek planner transport.
 *
 * WHY THIS MODULE EXISTS SEPARATELY FROM `src/providers/deepseek.ts`
 *
 * The provider adapter is a general streaming chat client: it speaks SSE,
 * reassembles fragmented tool calls, and hands back a token stream. A planner
 * needs none of that. §3 requires that `HuntController` — and `ModelHuntPlanner`
 * itself — never learn which provider answered, and the way that is kept true is
 * that the provider's vocabulary lives HERE, in the one module whose whole job is
 * bridging to it, and nowhere else.
 *
 * So this file is allowed to say "deepseek" and "choice" and "finish_reason".
 * `model-hunt-planner.ts` is not, and a test asserts that by scanning its source
 * and the controller's. The boundary is not a convention; it is an import graph
 * with a test on it.
 *
 * WHY IT COLLECTS THE STREAM RATHER THAN PASSING IT THROUGH
 *
 * `planOnce` returns `Promise<unknown>`, not an iterable, and that is deliberate.
 * A planner call is a bounded request/response — one action, finite state, no
 * tool loop. Every incremental delta handed onward would be one more place a
 * PARTIAL action could escape decoding, and §5's rule is that exactly one
 * complete object is accepted. So this module drains the stream and returns the
 * assembled text, which `decode.ts` then owns entirely.
 *
 * Failures are classified into `PlannerTransportError` rather than surfacing
 * provider error kinds, because §11's rule is that "the provider could not be
 * reached" and "the provider answered with nonsense" must not look alike.
 */

import type { JsonValue } from "../../../types/json.ts"
import type { Provider, ProviderEvent, ProviderRequest, ResponseFormat } from "../../../types/provider.ts"
import { describeAction } from "./schema.ts"
import { redactSecrets } from "../../../util/redact.ts"
import { PlannerTransportError } from "./errors.ts"

/** How much of a provider's failure message reaches the trace. */
const MAX_FAILURE_DETAIL = 240
import type { PlannerRequest, PlannerTransport } from "./planner-transport.ts"

/** §11: how long a single planner call may take before it is a timeout. */
const DEFAULT_TIMEOUT_MS = 60_000
/** How many times a reply with no text is asked for again within one planner call. */
export const EMPTY_REPLY_RETRIES = 2
/**
 * How long to wait before asking again after a failure a retry may beat: a
 * dropped connection, a busy or erroring server, a rate limit. A gateway that
 * drops four requests in the same second has not been tried four times; these
 * waits spread the tries over what such a blip usually lasts, inside the
 * call's one deadline.
 */
export const TRANSIENT_RETRY_DELAYS_MS: readonly number[] = [2_000, 5_000, 12_000]

export interface DeepSeekPlannerTransportOptions {
  /** Injected so tests can drive this without a network. */
  fetchImpl?: typeof fetch
  model?: string
  timeoutMs?: number
  /** The waits before each retry of a transient failure; tests pass short ones. */
  retryDelaysMs?: readonly number[]
}

export class DeepSeekPlannerTransport implements PlannerTransport {
  readonly plannerId = "deepseek"

  readonly #provider: Provider
  readonly #model: string
  readonly #timeoutMs: number
  readonly #retryDelaysMs: readonly number[]

  constructor(provider: Provider, options: DeepSeekPlannerTransportOptions = {}) {
    this.#provider = provider
    this.#model = options.model ?? providerModel(provider) ?? "deepseek-chat"
    this.#timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS
    this.#retryDelaysMs = options.retryDelaysMs ?? TRANSIENT_RETRY_DELAYS_MS
  }

  /**
   * §5: ask for exactly one action and return the assembled text.
   *
   * The return type is `unknown` because the wire shape stops here. What this
   * method guarantees is only that SOMETHING was returned; whether it is one
   * JSON object naming a legal action is `decode.ts`'s question, and the
   * separation is what keeps a transport fault from looking like a bad
   * completion.
   */
  async planOnce(request: PlannerRequest, signal: AbortSignal): Promise<unknown> {
    const controller = new AbortController()
    const onAbort = (): void => controller.abort()
    signal.addEventListener("abort", onAbort, { once: true })
    const timer = setTimeout(() => controller.abort(), this.#timeoutMs)

    try {
      let emptyReplies = 0
      let transientFailures = 0
      for (;;) {
        try {
          const events = this.#provider.stream(this.#providerRequest(request), controller.signal)
          return await collect(events)
        } catch (error) {
          if (controller.signal.aborted || !(error instanceof PlannerTransportError)) throw error
          // A reasoning model sometimes answers with thinking and no text, and a
          // gateway sometimes with nothing: the same request usually answers when
          // asked again. Asked again here, inside the call's one deadline, it does
          // not count as a failed turn; still empty after that, it does.
          if (error.failure === "empty" && emptyReplies < EMPTY_REPLY_RETRIES) {
            emptyReplies += 1
            continue
          }
          // A dropped connection or a busy server is waited out, then asked again.
          const delay = error.failure === "provider-error" && error.recoverable ? this.#retryDelaysMs[transientFailures] : undefined
          if (delay === undefined) throw error
          transientFailures += 1
          await waitOrAbort(delay, controller.signal)
          if (controller.signal.aborted) throw error
        }
      }
    } catch (error) {
      // Our own deadline aborted the request, not the caller: that is a timeout
      // a retry may beat, never the hunt being cancelled.
      if (!signal.aborted && controller.signal.aborted) {
        throw new PlannerTransportError("timeout", {
          message: `the planner call did not complete in ${this.#timeoutMs}ms`,
          recoverable: true,
        })
      }
      throw classify(error, signal.aborted)
    } finally {
      clearTimeout(timer)
      signal.removeEventListener("abort", onAbort)
    }
  }

  /** §29: cheap reachability check. Never throws for a provider that is merely down. */
  async ping(signal?: AbortSignal): Promise<void> {
    void signal
    // The provider interface has no cheap health call, and inventing one here
    // would mean sending a real request to answer "are you there?". A planner
    // pre-flight is not worth a billable call, so this reports the transport as
    // configured and lets the first real call discover the truth.
  }

  #providerRequest(request: PlannerRequest): ProviderRequest {
    return {
      model: this.#model,
      messages: [
        {
          seq: 1,
          uuid: "th7-planner-state",
          role: "USER",
          content: [{ type: "text", text: renderStateOnly(request) }],
          timestamp: new Date().toISOString(),
          visibility: "MODEL",
          origin: "SYNTHETIC",
        },
      ],
      system: [{ seq: 0, text: request.contract, visibility: "MODEL" }],
      tools: [],
      // A reasoning-capable model spends output tokens before the JSON, and the
      // limit counts both. At 1024 a live run returned empty text three turns out
      // of eight; at 4096 a round of seven hunts lost 30 of 126 planner calls the
      // same way, each one as long as 4096 tokens take to write, and two hunts
      // ended on four in a row. The limit is a ceiling, not a cost: a reply that
      // needs less ends when it is done. 16384 is what one call's deadline has
      // room for; an action itself is a few hundred tokens.
      maxTokens: 16_384,
      // §5: the contract asks for exactly one JSON object, and a sampling
      // temperature above zero is a machine for producing near-misses on a
      // task whose whole output is a strict schema. Low, not zero: a provider
      // that ignores the parameter entirely still works.
      temperature: 0,
      ...(request.responseSchema === undefined
        ? {}
        : { responseFormat: responseFormatFor(request.responseSchema) }),
      metadata: {
        sessionId: "th7-planner",
        turnIndex: 0,
        requestIndex: 0,
        purpose: "conversation",
      },
    }
  }
}

/**
 * Drain the stream into one string.
 *
 * Only `text_delta` contributes. Thinking deltas are deliberately dropped: §8
 * forbids depending on reasoning traces, and a transport that appended them to
 * the payload would make them part of the action's parse surface — which is the
 * first step towards depending on them.
 */
/** `{ type: "object" }` exactly asks for any JSON object; anything else is a schema. */
function responseFormatFor(schema: JsonValue): ResponseFormat {
  return JSON.stringify(schema) === '{"type":"object"}'
    ? { kind: "json_object" }
    : { kind: "json_schema", name: "hunt_action", schema }
}

/** Resolves after `ms`, or as soon as the signal aborts: a wait never outlives the call it belongs to. */
function waitOrAbort(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal.aborted) {
      resolve()
      return
    }
    const done = (): void => {
      clearTimeout(timer)
      signal.removeEventListener("abort", done)
      resolve()
    }
    const timer = setTimeout(done, ms)
    signal.addEventListener("abort", done, { once: true })
  })
}

async function collect(events: AsyncIterable<ProviderEvent>): Promise<unknown> {
  let text = ""
  let failure: ProviderEvent | undefined
  // Counted and never kept: how much the model reasoned, and how its reply ended, say why a reply has no text.
  let reasoned = 0
  let stopped: string | undefined

  for await (const event of events) {
    if (event.kind === "text_delta") {
      text += event.text
      continue
    }
    if (event.kind === "provider_error") {
      failure = event
      break
    }
    if (event.kind === "thinking_delta") reasoned += event.text.length
    if (event.kind === "message_complete") stopped = event.message.stopReason
    // `tool_*`, `usage`: ignored. A planner action is text; anything else is not
    // part of the contract.
  }

  if (failure !== undefined && failure.kind === "provider_error") {
    // The provider's own words (a quota, a closed connection) are what an operator can act on; redacted and short.
    const detail = redactSecrets(failure.error.message).replace(/\s+/g, " ").trim().slice(0, MAX_FAILURE_DETAIL)
    throw new PlannerTransportError(failure.error.kind === "ABORTED" ? "aborted" : "provider-error", {
      message: `the planner provider failed: ${failure.error.kind}${detail === "" ? "" : ` (${detail})`}`,
      recoverable: isRecoverable(failure.error.kind),
    })
  }
  if (text.trim() === "") {
    // §11: an empty response is its own failure, not a malformed one. The
    // distinction matters because empty usually means a transport or contract
    // problem, while malformed means the model answered wrongly.
    // An operator reads this in the trace: a reply cut at the output limit while still reasoning
    // is a budget to raise; one that ended by itself with nothing is the provider's to explain.
    const why =
      stopped === "MAX_TOKENS"
        ? `: it reached the output limit after ${reasoned} character(s) of reasoning`
        : reasoned > 0
          ? `: it ended after ${reasoned} character(s) of reasoning`
          : ""
    throw new PlannerTransportError("empty", {
      message: `the planner provider returned no text${why}`,
      recoverable: true,
    })
  }
  return text
}

function isRecoverable(kind: string): boolean {
  return kind === "NETWORK" || kind === "TIMEOUT" || kind === "RATE_LIMITED" || kind === "OVERLOADED" || kind === "SERVER_ERROR"
}

/**
 * §11: sort a thrown value into the transport vocabulary.
 *
 * An abort is checked FIRST and against the CALLER's signal, not the internal
 * one. The internal controller also aborts on timeout, and attributing a user
 * cancellation to a timeout would record the operator's decision as the
 * provider being slow — the same misattribution the search path guards against.
 */
function classify(error: unknown, callerAborted: boolean): PlannerTransportError {
  if (error instanceof PlannerTransportError) return error
  if (callerAborted) {
    return new PlannerTransportError("aborted", { message: "the planner call was cancelled" })
  }
  if (error instanceof Error && (error.name === "AbortError" || error.name === "TimeoutError")) {
    return new PlannerTransportError("timeout", {
      message: "the planner call did not complete in the allowed window",
      recoverable: true,
    })
  }
  return new PlannerTransportError("provider-error", {
    message: error instanceof Error ? error.message : String(error),
    recoverable: true,
    cause: error,
  })
}

/**
 * Render only the state for the user message.
 *
 * The contract goes in `system` and the state in `user`, which is the split the
 * provider interface expects. `JSON.stringify` is the renderer because the
 * decoder accepts JSON and nothing else — a prose rendering would invite the
 * model to answer in prose, which §5 rejects.
 */
function renderStateOnly(request: PlannerRequest): string {
  return `Current hunt state:\n${JSON.stringify(request.state, null, 2)}\n\n${replyShape(request)}`
}

/**
 * The reply's shape, restated beside the state from the table the decoder
 * enforces. Some model servers drop or shorten the system message; a model that
 * never saw the contract invents an action format (`action`, `query`,
 * `parameters`), and every such reply is refused. Generated by code from the
 * turn's allowed actions and their schemas: no caller can put text here.
 */
function replyShape(request: PlannerRequest): string {
  return [
    'Return exactly one JSON action object and nothing else. Its "type" is one of the action types below,',
    "and it carries only the fields listed for that type, all at the top level: * marks a required field,",
    "and brackets give the only values a field may take. It never carries SPL or any query text.",
    ...request.state.allowedNextActions.map((type) => `- ${describeAction(type, request.state)}`),
  ].join("\n")
}

/** The adapter exposes its model as a readonly field; read it without a cast to a wire type. */
function providerModel(provider: Provider): string | undefined {
  const candidate = provider as { model?: unknown }
  return typeof candidate.model === "string" ? candidate.model : undefined
}
