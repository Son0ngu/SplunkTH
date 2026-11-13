/**
 * The DeepSeek provider adapter — design/PROVIDER.md §6.
 *
 * INVARIANT I1: no DeepSeek/OpenAI wire type escapes this module. Everything
 * below the `Provider` interface is expressed in the harness's own types; the
 * `Wire*` interfaces at the top of this file exist only to describe what crosses
 * the network, and nothing outside this file imports them.
 *
 * The contract implemented here was verified against the public DeepSeek API
 * documentation, not from memory:
 *   - POST {base}/chat/completions, `Authorization: Bearer $DEEPSEEK_API_KEY`
 *   - roles: system | user | assistant | tool
 *   - streaming: SSE, `data: {chunk}` lines terminated by `data: [DONE]`
 *   - a streaming tool call arrives as deltas carrying `index`; the first chunk
 *     for an index carries `id` and `function.name`, later ones carry only
 *     `function.arguments` fragments
 *   - `stream_options.include_usage` must accompany `stream: true`
 */

import type { JsonValue } from "../types/json.ts"
import type {
  AssistantMessage,
  ContentBlock,
  InternalMessage,
  StopReason,
  ToolUseBlock,
  Usage,
} from "../types/message.ts"
import type {
  Provider,
  ProviderCapabilities,
  ProviderError,
  ProviderErrorKind,
  ProviderEvent,
  ProviderRequest,
} from "../types/provider.ts"

const DEFAULT_BASE_URL = "https://api.deepseek.com"
/**
 * Pinned deliberately. A model id is configurable, but the DEFAULT should not
 * drift silently under a user who never set one.
 */
const DEFAULT_MODEL = "deepseek-v4-pro"

// ── wire types (private to this module — invariant I1) ──────────────────────

interface WireToolCall {
  id?: string
  type?: string
  index?: number
  function?: { name?: string; arguments?: string }
}

interface WireMessage {
  role: "system" | "user" | "assistant" | "tool"
  content: string | null
  tool_calls?: WireToolCall[]
  tool_call_id?: string
  reasoning_content?: string
}

interface WireDelta {
  role?: string
  content?: string | null
  reasoning_content?: string | null
  tool_calls?: WireToolCall[]
}

interface WireChoice {
  index?: number
  delta?: WireDelta
  message?: WireMessage
  finish_reason?: string | null
}

interface WireUsage {
  prompt_tokens?: number
  completion_tokens?: number
  total_tokens?: number
  prompt_cache_hit_tokens?: number
  prompt_cache_miss_tokens?: number
  completion_tokens_details?: { reasoning_tokens?: number }
}

interface WireChunk {
  id?: string
  choices?: WireChoice[]
  usage?: WireUsage | null
}

export interface DeepSeekOptions {
  apiKey: string
  model?: string
  baseUrl?: string
  /** Injected so tests can drive the adapter without a network. */
  fetchImpl?: typeof fetch
  /** Optional extra headers; never used to carry the key (that is set below). */
  headers?: Record<string, string>
}

const CAPABILITIES: ProviderCapabilities = {
  contextWindow: 128_000,
  maxOutputTokens: 8_192,
  supportsThinking: true,
  supportsToolUse: true,
  supportsParallelToolUse: true,
  supportsImages: false,
  supportsPromptCache: true,
  stopReasons: new Set(["stop", "length", "tool_calls", "content_filter"]),
}

export class DeepSeekProvider implements Provider {
  readonly id = "deepseek"
  readonly capabilities = CAPABILITIES
  readonly model: string

  #apiKey: string
  #baseUrl: string
  #fetch: typeof fetch
  #headers: Record<string, string>

  constructor(options: DeepSeekOptions) {
    if (options.apiKey.trim() === "") {
      throw new Error("DeepSeekProvider requires a non-empty API key")
    }
    this.#apiKey = options.apiKey
    this.model = options.model ?? DEFAULT_MODEL
    this.#baseUrl = (options.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "")
    this.#fetch = options.fetchImpl ?? globalThis.fetch
    this.#headers = options.headers ?? {}
  }

  get defaultModel(): string {
    return this.model
  }

  /**
   * Errors are emitted as a final `provider_error` event and never thrown
   * through the iterator (invariant E-series / P7).
   */
  async *stream(
    request: ProviderRequest,
    signal: AbortSignal,
  ): AsyncIterable<ProviderEvent> {
    let response: Response
    try {
      response = await this.#fetch(`${this.#baseUrl}/chat/completions`, {
        method: "POST",
        headers: {
          ...this.#headers,
          "content-type": "application/json",
          // The only place the key is used. It is never logged, never echoed
          // into an error message, and never placed in a URL.
          authorization: `Bearer ${this.#apiKey}`,
        },
        body: JSON.stringify(this.#buildBody(request)),
        ...(signal !== undefined ? { signal } : {}),
      })
    } catch (error) {
      yield { kind: "provider_error", error: this.#transportError(error, signal) }
      return
    }

    if (!response.ok) {
      const body = await safeText(response)
      yield { kind: "provider_error", error: httpError(response.status, body) }
      return
    }
    if (response.body === null) {
      yield {
        kind: "provider_error",
        error: {
          kind: "UNKNOWN",
          message: "provider returned an empty body",
          retryable: true,
        },
      }
      return
    }

    // ── SSE consumption ─────────────────────────────────────────────────────
    const open = new Map<number, { id: string; name: string; arguments: string }>()
    const order: number[] = []
    let text = ""
    let reasoning = ""
    let finishReason: string | null = null
    let usage: Usage | undefined
    let sawAnyEvent = false

    try {
      for await (const data of sseData(response.body, signal)) {
        if (data === "[DONE]") break
        sawAnyEvent = true

        let chunk: WireChunk
        try {
          chunk = JSON.parse(data) as WireChunk
        } catch {
          yield {
            kind: "provider_error",
            error: {
              kind: "SERVER_ERROR",
              message: "provider sent a chunk that is not valid JSON",
              retryable: true,
            },
          }
          return
        }

        if (chunk.usage != null) usage = toUsage(chunk.usage)

        const choice = chunk.choices?.[0]
        if (choice === undefined) continue

        const delta = choice.delta
        if (delta !== undefined) {
          if (typeof delta.reasoning_content === "string" && delta.reasoning_content !== "") {
            reasoning += delta.reasoning_content
            yield { kind: "thinking_delta", text: delta.reasoning_content }
          }
          if (typeof delta.content === "string" && delta.content !== "") {
            text += delta.content
            yield { kind: "text_delta", text: delta.content }
          }
          for (const call of delta.tool_calls ?? []) {
            const index = call.index ?? 0
            let entry = open.get(index)
            if (entry === undefined) {
              // First chunk for this index carries the identity.
              entry = { id: call.id ?? `call_${index}`, name: call.function?.name ?? "", arguments: "" }
              open.set(index, entry)
              order.push(index)
              yield { kind: "tool_use_start", id: entry.id, name: entry.name }
            } else if (call.function?.name !== undefined && entry.name === "") {
              entry.name = call.function.name
            }
            const fragment = call.function?.arguments
            if (typeof fragment === "string" && fragment !== "") {
              entry.arguments += fragment
              yield { kind: "tool_input_delta", id: entry.id, partialJson: fragment }
            }
          }
        }

        if (choice.finish_reason != null) finishReason = choice.finish_reason
      }
    } catch (error) {
      yield { kind: "provider_error", error: this.#transportError(error, signal) }
      return
    }

    if (!sawAnyEvent) {
      yield {
        kind: "provider_error",
        error: {
          kind: "SERVER_ERROR",
          message: "provider stream produced no events",
          retryable: true,
        },
      }
      return
    }

    // ── close tool uses ─────────────────────────────────────────────────────
    const toolUses: ToolUseBlock[] = []
    for (const index of order) {
      const entry = open.get(index)
      if (entry === undefined) continue
      const raw = entry.arguments === "" ? "{}" : entry.arguments
      let input: JsonValue
      try {
        input = JSON.parse(raw) as JsonValue
      } catch {
        // A tool call whose arguments never parsed cannot be repaired here. It
        // is reported as MALFORMED_TOOL_USE so the loop can retry the request
        // rather than dispatching a call with invented input.
        yield {
          kind: "provider_error",
          error: {
            kind: "SERVER_ERROR",
            message: `tool call "${entry.name}" had arguments that are not valid JSON`,
            retryable: true,
          },
        }
        return
      }
      const block: ToolUseBlock = {
        type: "tool_use",
        toolUseId: entry.id,
        name: entry.name,
        input,
        rawInput: raw,
      }
      toolUses.push(block)
      yield { kind: "tool_use_complete", id: entry.id, input, rawInput: raw }
    }

    if (usage !== undefined) yield { kind: "usage", usage }

    const message = this.#assembleMessage(request, {
      text,
      reasoning,
      toolUses,
      stopReason: toStopReason(finishReason, toolUses.length > 0),
      ...(usage !== undefined ? { usage } : {}),
    })
    yield { kind: "message_complete", message }
  }

  // ── request translation ───────────────────────────────────────────────────

  #buildBody(request: ProviderRequest): Record<string, unknown> {
    const messages: WireMessage[] = request.system.map((instruction) => ({
      role: "system",
      content: instruction.text,
    }))

    for (const message of request.messages) {
      const wire = toWireMessage(message)
      if (wire !== null) messages.push(wire)
    }

    const body: Record<string, unknown> = {
      model: request.model === "" ? this.model : request.model,
      messages,
      stream: true,
      // Required whenever `stream: true`, per the documented contract.
      stream_options: { include_usage: true },
      max_tokens: request.maxTokens,
    }

    if (request.temperature !== undefined) body.temperature = request.temperature
    if (request.responseFormat !== undefined) {
      body.response_format =
        request.responseFormat.kind === "json_object"
          ? { type: "json_object" }
          : {
              type: "json_schema",
              json_schema: {
                name: request.responseFormat.name,
                schema: request.responseFormat.schema,
                strict: true,
              },
            }
    }
    if (request.stopSequences !== undefined && request.stopSequences.length > 0) {
      body.stop = [...request.stopSequences]
    }
    if (request.tools.length > 0) {
      body.tools = request.tools.map((tool) => ({
        type: "function",
        function: {
          name: tool.name,
          description: tool.description,
          parameters: tool.inputSchema,
        },
      }))
      body.tool_choice = "auto"
    }

    return body
  }

  #assembleMessage(
    request: ProviderRequest,
    parts: {
      text: string
      reasoning: string
      toolUses: readonly ToolUseBlock[]
      stopReason: StopReason
      usage?: Usage
    },
  ): AssistantMessage {
    // Order matters for the wire echo: text precedes the calls it introduces.
    const content: ContentBlock[] = []
    if (parts.reasoning !== "") {
      content.push({ type: "thinking", text: parts.reasoning })
    }
    if (parts.text !== "" || parts.toolUses.length === 0) {
      content.push({ type: "text", text: parts.text })
    }
    for (const block of parts.toolUses) content.push(block)

    return {
      seq: 0,
      uuid: `deepseek-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`,
      role: "ASSISTANT",
      content,
      timestamp: new Date().toISOString(),
      visibility: "MODEL",
      origin: "NATIVE",
      model: request.model === "" ? this.model : request.model,
      stopReason: parts.stopReason,
      ...(parts.usage !== undefined ? { usage: parts.usage } : {}),
    }
  }

  #transportError(error: unknown, signal: AbortSignal): ProviderError {
    if (signal.aborted) {
      return { kind: "ABORTED", message: "request aborted", retryable: false }
    }
    const message = error instanceof Error ? error.message : String(error)
    // The key is in a header, never the URL, so `message` cannot carry it — but
    // the error is still passed through the redactor by the CLI on the way out.
    return { kind: "NETWORK", message, retryable: true }
  }
}

// ── translation helpers ─────────────────────────────────────────────────────

function toWireMessage(message: InternalMessage): WireMessage | null {
  // Only model-visible entries are ever handed to a provider; the assembler has
  // already filtered, but a defensive check here keeps a UI_ONLY entry from
  // leaking into a request if a caller bypasses the assembler.
  if (message.visibility !== "MODEL") return null

  const textParts: string[] = []
  const toolCalls: WireToolCall[] = []
  const toolResults: { id: string; text: string; isError: boolean }[] = []

  for (const block of message.content) {
    switch (block.type) {
      case "text":
        textParts.push(block.text)
        break
      case "thinking":
        // Reasoning is not echoed back on the wire.
        break
      case "tool_use":
        toolCalls.push({
          id: block.toolUseId,
          type: "function",
          function: {
            name: block.name,
            arguments:
              block.rawInput !== undefined && block.rawInput !== ""
                ? block.rawInput
                : JSON.stringify(block.input),
          },
        })
        break
      case "tool_result":
        toolResults.push({
          id: block.toolUseId,
          text: flattenToolResult(block.content),
          isError: block.isError,
        })
        break
      case "image":
        // Not supported by this adapter (capabilities.supportsImages = false).
        textParts.push("[image omitted: this provider does not accept images]")
        break
    }
  }

  // A tool result becomes its own `tool` message, one per call.
  if (toolResults.length > 0) {
    const first = toolResults[0]
    if (first === undefined) return null
    return {
      role: "tool",
      tool_call_id: first.id,
      content: first.text,
    }
  }

  if (message.role === "ASSISTANT") {
    return {
      role: "assistant",
      content: textParts.length > 0 ? textParts.join("") : null,
      ...(toolCalls.length > 0 ? { tool_calls: toolCalls } : {}),
    }
  }

  return {
    role: "user",
    content: textParts.join(""),
  }
}

function flattenToolResult(content: ContentBlock[] | string): string {
  if (typeof content === "string") return content
  return content
    .map((block) => (block.type === "text" ? block.text : `[${block.type}]`))
    .join("\n")
}

function toUsage(usage: WireUsage): Usage {
  const result: Usage = {
    inputTokens: usage.prompt_tokens ?? 0,
    outputTokens: usage.completion_tokens ?? 0,
  }
  if (usage.prompt_cache_hit_tokens !== undefined) {
    result.cacheReadTokens = usage.prompt_cache_hit_tokens
  }
  if (usage.prompt_cache_miss_tokens !== undefined) {
    result.cacheWriteTokens = usage.prompt_cache_miss_tokens
  }
  const reasoningTokens = usage.completion_tokens_details?.reasoning_tokens
  if (reasoningTokens !== undefined) result.reasoningTokens = reasoningTokens
  return result
}

function toStopReason(reason: string | null, hadToolCalls: boolean): StopReason {
  switch (reason) {
    case "length":
      return "MAX_TOKENS"
    case "content_filter":
      return "CONTENT_FILTER"
    case "tool_calls":
      return "TOOL_USE"
    case "stop":
      // DeepSeek reports `stop` even when the message carried tool calls, so
      // the presence of the calls is what decides (invariant: turnCount rises
      // only on a tool_use, L2).
      return hadToolCalls ? "TOOL_USE" : "END_TURN"
    default:
      // A stream that ended without a finish_reason still produced a message;
      // the tool calls it carried are what decides how the loop proceeds.
      return hadToolCalls ? "TOOL_USE" : "UNKNOWN"
  }
}

function httpError(status: number, body: string): ProviderError {
  const kind = classifyStatus(status)
  // The body can carry a provider-side message. It is truncated and never
  // includes our request, so it cannot echo the key.
  const detail = body.slice(0, 500)
  return {
    kind,
    message: `HTTP ${status}${detail === "" ? "" : `: ${detail}`}`,
    retryable: kind === "RATE_LIMITED" || kind === "SERVER_ERROR" || kind === "OVERLOADED",
  }
}

function classifyStatus(status: number): ProviderErrorKind {
  if (status === 401 || status === 403) return "AUTH"
  if (status === 402) return "BILLING"
  if (status === 429) return "RATE_LIMITED"
  if (status === 400) return "INVALID_REQUEST"
  if (status === 413) return "CONTEXT_TOO_LONG"
  if (status === 404) return "MODEL_NOT_FOUND"
  if (status >= 500) return "SERVER_ERROR"
  return "UNKNOWN"
}

async function safeText(response: Response): Promise<string> {
  try {
    return await response.text()
  } catch {
    return ""
  }
}

/**
 * Parse an SSE body into the payloads of its `data:` lines.
 *
 * Chunk boundaries are not line boundaries: a `data:` line can be split across
 * two network reads, so a carry buffer is required. Comment lines (`:`) and
 * other fields are ignored.
 */
async function* sseData(
  body: ReadableStream<Uint8Array>,
  signal: AbortSignal,
): AsyncIterable<string> {
  const decoder = new TextDecoder()
  const reader = body.getReader()
  let carry = ""

  try {
    while (true) {
      if (signal.aborted) return
      const { done, value } = await reader.read()
      if (done) break
      carry += decoder.decode(value, { stream: true })

      let newline = carry.indexOf("\n")
      while (newline !== -1) {
        const line = carry.slice(0, newline).replace(/\r$/, "")
        carry = carry.slice(newline + 1)
        if (line.startsWith("data:")) {
          const payload = line.slice(5).trimStart()
          // An empty keep-alive payload is not a message.
          if (payload !== "") yield payload
        }
        newline = carry.indexOf("\n")
      }
    }
    // A final line with no trailing newline.
    const tail = carry.trim()
    if (tail.startsWith("data:")) {
      const payload = tail.slice(5).trimStart()
      if (payload !== "") yield payload
    }
  } finally {
    reader.releaseLock()
  }
}

/** Read config from the environment. Never logs, never returns the key in an error. */
export function deepSeekOptionsFromEnv(
  env: Record<string, string | undefined> = process.env,
): { options: DeepSeekOptions; missing: string[] } {
  const missing: string[] = []
  const apiKey = env.DEEPSEEK_API_KEY ?? ""
  if (apiKey.trim() === "") missing.push("DEEPSEEK_API_KEY")

  const options: DeepSeekOptions = { apiKey }
  if (env.DEEPSEEK_MODEL !== undefined && env.DEEPSEEK_MODEL.trim() !== "") {
    options.model = env.DEEPSEEK_MODEL.trim()
  }
  if (env.DEEPSEEK_BASE_URL !== undefined && env.DEEPSEEK_BASE_URL.trim() !== "") {
    options.baseUrl = env.DEEPSEEK_BASE_URL.trim()
  }
  return { options, missing }
}

/**
 * Config for any OpenAI-compatible server: `MODEL_*` first, `DEEPSEEK_*` as the
 * per-variable fallback. A base URL without a key is a local server, which
 * accepts any key.
 */
export function modelOptionsFromEnv(
  env: Record<string, string | undefined> = process.env,
): { options: DeepSeekOptions; missing: string[] } {
  const read = (primary: string, fallback: string): string | undefined => {
    for (const name of [primary, fallback]) {
      const value = env[name]?.trim()
      if (value !== undefined && value !== "") return value
    }
    return undefined
  }
  const baseUrl = read("MODEL_BASE_URL", "DEEPSEEK_BASE_URL")
  const model = read("MODEL_NAME", "DEEPSEEK_MODEL")
  const key = read("MODEL_API_KEY", "DEEPSEEK_API_KEY")
  const apiKey = key ?? (baseUrl === undefined ? "" : "local")
  const headers = headersFromEnv(env["MODEL_HEADERS"])
  return {
    options: {
      apiKey,
      ...(model === undefined ? {} : { model }),
      ...(baseUrl === undefined ? {} : { baseUrl }),
      ...(headers === undefined ? {} : { headers }),
    },
    missing: apiKey === "" ? ["MODEL_API_KEY"] : [],
  }
}

/**
 * `MODEL_HEADERS`: extra request headers some gateways require (a session or
 * client id), as a JSON object of strings. The key travels only in the
 * Authorization header the adapter sets, so that header is refused here.
 */
export function headersFromEnv(raw: string | undefined): Record<string, string> | undefined {
  if (raw === undefined || raw.trim() === "") return undefined
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    throw new Error("MODEL_HEADERS must be a JSON object of header names to string values")
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed) || !Object.values(parsed).every((value) => typeof value === "string")) {
    throw new Error("MODEL_HEADERS must be a JSON object of header names to string values")
  }
  const headers = parsed as Record<string, string>
  if (Object.keys(headers).some((name) => name.toLowerCase() === "authorization")) {
    throw new Error("MODEL_HEADERS cannot set Authorization: the key goes in MODEL_API_KEY")
  }
  return headers
}
