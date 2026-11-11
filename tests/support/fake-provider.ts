/**
 * `FakeProvider` — design/PROVIDER.md §7.
 *
 * A FIRST-CLASS component, not a test accessory. The core suite must be able to
 * exercise the loop, the tool runtime and the permission path with no network at
 * all. Determinism (invariant P2) is what makes the loop testable.
 */

import type { JsonValue } from "../../src/types/json.ts"
import type { AssistantMessage, StopReason, ToolUseBlock, Usage } from "../../src/types/message.ts"
import type {
  Provider,
  ProviderCapabilities,
  ProviderError,
  ProviderEvent,
  ProviderRequest,
} from "../../src/types/provider.ts"
import { estimateRequestTokens } from "../../src/types/provider.ts"

export interface FakeToolCall {
  /** Deterministic id; a counter is used when omitted. */
  id?: string
  name: string
  input: JsonValue
  /** Emit the input as several `tool_input_delta` chunks, as a real stream does. */
  chunkSize?: number
}

export interface FakeTurnError {
  error: ProviderError
}

export type FakeTurn =
  | {
      kind: "text"
      text: string
      thinking?: string
      stopReason?: StopReason
      usage?: Partial<Usage>
    }
  | {
      kind: "tools"
      /** Text emitted before the tool calls. */
      text?: string
      thinking?: string
      toolCalls: FakeToolCall[]
      usage?: Partial<Usage>
    }
  | { kind: "error"; error: ProviderError }

export interface FakeProviderOptions {
  id?: string
  model?: string
  capabilities?: Partial<ProviderCapabilities>
  /** One entry per turn, consumed in order. The last entry repeats if exhausted. */
  script: FakeTurn[]
  /** Delay between events, so abort handling can be exercised. */
  eventDelayMs?: number
}

const DEFAULT_CAPABILITIES: ProviderCapabilities = {
  contextWindow: 8000,
  maxOutputTokens: 1024,
  supportsThinking: true,
  supportsToolUse: true,
  supportsParallelToolUse: true,
  supportsImages: false,
  supportsPromptCache: false,
  stopReasons: new Set(["stop", "length", "tool_calls", "content_filter"]),
}

function chunk(text: string, size: number): string[] {
  if (size <= 0) return [text]
  const out: string[] = []
  for (let i = 0; i < text.length; i += size) out.push(text.slice(i, i + size))
  return out
}

export class FakeProvider implements Provider {
  readonly id: string
  readonly capabilities: ProviderCapabilities

  /** Every request the loop made, in order — the basis for determinism tests. */
  readonly requests: ProviderRequest[] = []
  /** Number of `stream` calls, including retried ones. */
  streamCallCount = 0

  #script: FakeTurn[]
  #model: string
  #eventDelayMs: number
  #toolCallCounter = 0
  #usedTurns = 0

  constructor(options: FakeProviderOptions) {
    if (options.script.length === 0) {
      throw new Error("FakeProvider requires a non-empty script")
    }
    this.id = options.id ?? "fake"
    this.#model = options.model ?? "fake-model"
    this.#script = options.script
    this.#eventDelayMs = options.eventDelayMs ?? 0

    this.capabilities = { ...DEFAULT_CAPABILITIES, ...options.capabilities }
  }

  /** How many script entries have been consumed. */
  get turnsConsumed(): number {
    return this.#usedTurns
  }

  private nextTurn(): FakeTurn {
    const index = Math.min(this.#usedTurns, this.#script.length - 1)
    this.#usedTurns += 1
    const turn = this.#script[index]
    if (turn === undefined) throw new Error("FakeProvider script exhausted unexpectedly")
    return turn
  }

  async *stream(
    request: ProviderRequest,
    signal: AbortSignal,
  ): AsyncIterable<ProviderEvent> {
    this.requests.push(request)
    this.streamCallCount += 1

    const turn = this.nextTurn()
    const usage = (partial?: Partial<Usage>): Usage => ({
      inputTokens: estimateRequestTokens(request),
      outputTokens: 0,
      ...partial,
    })

    if (turn.kind === "error") {
      yield { kind: "provider_error", error: turn.error }
      return
    }

    const emitDelay = async (): Promise<void> => {
      if (this.#eventDelayMs > 0) {
        await new Promise((resolve) => setTimeout(resolve, this.#eventDelayMs))
      }
    }

    if (signal.aborted) {
      yield {
        kind: "provider_error",
        error: {
          kind: "ABORTED",
          message: "aborted before the stream produced anything",
          retryable: false,
        },
      }
      return
    }

    if (turn.thinking !== undefined && turn.thinking !== "") {
      for (const piece of chunk(turn.thinking, 32)) {
        await emitDelay()
        if (signal.aborted) {
          yield abortedError()
          return
        }
        yield { kind: "thinking_delta", text: piece }
      }
    }

    const text = turn.kind === "text" ? turn.text : (turn.text ?? "")
    if (text !== "") {
      for (const piece of chunk(text, 24)) {
        await emitDelay()
        if (signal.aborted) {
          yield abortedError()
          return
        }
        yield { kind: "text_delta", text: piece }
      }
    }

    const toolUseBlocks: ToolUseBlock[] = []

    if (turn.kind === "tools") {
      for (const call of turn.toolCalls) {
        const id = call.id ?? this.mintToolUseId()
        await emitDelay()
        if (signal.aborted) {
          yield abortedError()
          return
        }
        yield { kind: "tool_use_start", id, name: call.name }

        const rawInput = JSON.stringify(call.input) ?? "null"
        for (const piece of chunk(rawInput, call.chunkSize ?? 12)) {
          await emitDelay()
          if (signal.aborted) {
            yield abortedError()
            return
          }
          yield { kind: "tool_input_delta", id, partialJson: piece }
        }

        // Re-parse the reassembled text rather than reusing the object, so the
        // loop is tested against the same path a real provider takes.
        const parsed = JSON.parse(rawInput) as JsonValue
        yield { kind: "tool_use_complete", id, input: parsed, rawInput }

        toolUseBlocks.push({
          type: "tool_use",
          toolUseId: id,
          name: call.name,
          input: parsed,
          rawInput,
        })
      }
    }

    const stopReason: StopReason =
      turn.kind === "tools" ? "TOOL_USE" : (turn.stopReason ?? "END_TURN")
    const finalUsage = usage(turn.usage)

    yield { kind: "usage", usage: finalUsage }

    const message: AssistantMessage = {
      seq: 0,
      uuid: `fake-${this.id}-${this.streamCallCount}`,
      role: "ASSISTANT",
      content: buildContent(turn, toolUseBlocks),
      timestamp: new Date(0).toISOString(),
      visibility: "MODEL",
      origin: "NATIVE",
      model: this.#model,
      stopReason,
      usage: finalUsage,
    }

    yield { kind: "message_complete", message }
  }

  async countTokens(request: ProviderRequest) {
    return {
      input: estimateRequestTokens(request),
      method: "estimate" as const,
      confidence: "approximate" as const,
    }
  }

  private mintToolUseId(): string {
    this.#toolCallCounter += 1
    return `call_${this.#toolCallCounter}`
  }
}

function buildContent(turn: FakeTurn, toolUses: ToolUseBlock[]) {
  const blocks = []
  if (turn.kind !== "error") {
    if (turn.thinking !== undefined && turn.thinking !== "") {
      blocks.push({ type: "thinking" as const, text: turn.thinking })
    }
    const text = turn.kind === "text" ? turn.text : (turn.text ?? "")
    if (text !== "") blocks.push({ type: "text" as const, text })
  }
  blocks.push(...toolUses)
  return blocks
}

function abortedError(): ProviderEvent {
  return {
    kind: "provider_error",
    error: { kind: "ABORTED", message: "aborted", retryable: false },
  }
}
