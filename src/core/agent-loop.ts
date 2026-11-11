/**
 * `AgentLoop` — design/AGENT-LOOP.md.
 *
 * Invariants owned here:
 *   L1  every tool_use yields exactly one tool_result (delegated to ToolRuntime)
 *   L2  `turnCount` increases only when there is a tool_use, and never decreases
 *   L3  a RETRY does not consume a turn
 *   L4  this class does NOT write the transcript; it emits events, and the
 *       caller commits. The commit boundary is at the caller.
 *   L5  every provider call gets a NEW RequestState
 *   L6  usage accumulates across the whole loop and is never reset
 *   L7  there is NO default turn cap
 *   L8  a broken stream always leaves ERROR or ABORTED, never END_TURN
 *
 * It know nothing about DeepSeek, OpenAI or Anthropic wire formats (invariant
 * P1), and it never writes to the console (invariant I3) — the CLI subscribes to
 * the event stream instead.
 */

import type { AgentErrorInfo, AgentEvent } from "../types/events.ts"
import type {
  AssistantMessage,
  ContentBlock,
  InternalMessage,
  SystemInstruction,
  ToolResultBlock,
  ToolUseBlock,
  Usage,
} from "../types/message.ts"
import { isToolUseBlock } from "../types/message.ts"
import type { Provider, ProviderError, ProviderEvent, RequestMetadata } from "../types/provider.ts"
import type { RetryCause, Transition } from "../types/agent.ts"
import type { ToolSchema } from "../types/tools.ts"
import type { RegisteredTool } from "../types/tools.ts"
import { assembleRequest } from "./context-assembler.ts"
import type { ToolRuntime } from "./tool-runtime.ts"
import type { ToolContext } from "../types/tools.ts"

// ── state, three layers (design/AGENT-LOOP.md §3) ───────────────────────────

export interface UsageAccumulator extends Usage {
  requestCount: number
}

export class RetryBudget {
  readonly maxAttempts: number
  #attempts = new Map<RetryCause, number>()

  constructor(maxAttempts = 3) {
    this.maxAttempts = maxAttempts
  }

  attemptsFor(cause: RetryCause): number {
    return this.#attempts.get(cause) ?? 0
  }

  /** Spend one attempt. Returns false when the budget for this cause is gone. */
  spend(cause: RetryCause): boolean {
    const used = this.attemptsFor(cause)
    if (used >= this.maxAttempts) return false
    this.#attempts.set(cause, used + 1)
    return true
  }

  get exhausted(): boolean {
    let total = 0
    for (const count of this.#attempts.values()) total += count
    return total >= this.maxAttempts * 5
  }

  snapshot(): Record<string, number> {
    return Object.fromEntries(this.#attempts)
  }
}

/** REQUEST-LOCAL. A new one per provider call (L5). */
class RequestState {
  readonly openToolUses = new Map<string, { id: string; name: string; partialJson: string }>()
  #completed = new Map<string, ToolUseBlock>()
  #order: string[] = []
  text = ""
  thinking = ""
  finalMessage: AssistantMessage | undefined
  streamError: ProviderError | undefined

  openToolUse(event: { id: string; name: string }): void {
    if (this.openToolUses.has(event.id)) return
    this.openToolUses.set(event.id, { id: event.id, name: event.name, partialJson: "" })
    this.#order.push(event.id)
  }

  appendToolInput(event: { id: string; partialJson: string }): void {
    const open = this.openToolUses.get(event.id)
    if (open === undefined) return
    open.partialJson += event.partialJson
  }

  closeToolUse(event: { id: string; input: unknown; rawInput: string }): void {
    const open = this.openToolUses.get(event.id)
    this.openToolUses.delete(event.id)
    const name = open?.name ?? ""
    this.#completed.set(event.id, {
      type: "tool_use",
      toolUseId: event.id,
      name,
      input: event.input as ToolUseBlock["input"],
      rawInput: event.rawInput,
    })
    if (!this.#order.includes(event.id)) this.#order.push(event.id)
  }

  /** Completed tool uses, in the order the provider opened them (G2). */
  toolUses(): ToolUseBlock[] {
    const out: ToolUseBlock[] = []
    for (const id of this.#order) {
      const block = this.#completed.get(id)
      if (block !== undefined) out.push(block)
    }
    return out
  }

  /** Ids that were opened but never completed — cancelled, never executed (E4). */
  danglingIds(): string[] {
    return [...this.openToolUses.keys()]
  }

  buildContent(fallbackStopReason: AssistantMessage["stopReason"]): ContentBlock[] {
    const blocks: ContentBlock[] = []
    if (this.thinking !== "") blocks.push({ type: "thinking", text: this.thinking })
    if (this.text !== "") blocks.push({ type: "text", text: this.text })
    blocks.push(...this.toolUses())
    void fallbackStopReason
    return blocks
  }
}

export interface AgentLoopConfig {
  sessionId: string
  model: string
  systemBlocks: readonly SystemInstruction[]
  /**
   * OPTIONAL, and unset on the interactive path.
   *
   * There is NO default cap (L7). A cap exists for tests and for scripted runs,
   * never as an arbitrary guard on a human's session.
   */
  maxTurns?: number
  maxTokens?: number
  temperature?: number
  maxRetries?: number
}

export interface AgentLoopDeps {
  provider: Provider
  toolRuntime: ToolRuntime
  /** Only enabled tools are offered to the model. */
  toolsFor: (context: ToolContext) => ToolSchema[]
  /** Resolves a tool_use name to a registered tool for dispatch. */
  lookupTool: (name: string) => RegisteredTool | undefined
  toolContext: ToolContext
}

export interface RunOptions {
  signal: AbortSignal
  /** Emitted in order. The caller commits anything that must be persisted (L4). */
  onEvent?: (event: AgentEvent) => void
  /** Backoff sleep, injectable so tests do not actually wait. */
  sleep?: (ms: number, signal: AbortSignal) => Promise<void>
}

export interface TurnResult {
  transition: Transition
  reason?: string
  assistantMessages: AssistantMessage[]
  toolResultMessages: InternalMessage[]
  /**
   * The CAUSAL commit stream: every message this run produced, in the order the
   * transcript must store them (see `firstTranscriptOrderViolation`).
   *
   * This exists because the event stream is not a commit stream. Events are
   * published for the UI's benefit and their order is a presentation concern;
   * the transcript's order is a correctness concern. Deriving the commit order
   * from the event stream is what let a `tool_result` land after the assistant
   * turn that had already consumed it.
   *
   * `committedMessages` is the same causal state model the loop feeds into
   * `history` for the next provider request — the transcript and the wire
   * request derive from one sequence of messages, not from two representations
   * that can drift apart.
   *
   * The caller's `initialMessages` are NOT included: those messages belong to
   * the transcript BEFORE this run, and how they were committed is the caller's
   * business. The run contributes what the run produced.
   */
  committedMessages: InternalMessage[]
  usage: UsageAccumulator
  turnCount: number
}

export class AgentLoop {
  #config: AgentLoopConfig
  #deps: AgentLoopDeps

  constructor(config: AgentLoopConfig, deps: AgentLoopDeps) {
    this.#config = config
    this.#deps = deps
  }

  /**
   * `purpose` distinguishes a conversation request from a summarization one. It
   * exists so a provider adapter can pick a different model or disable tools for
   * summarization. `CompactionEngine` is not implemented at M0–M4, so this loop
   * only ever issues `"conversation"` requests — hence the unused parameter,
   * which is kept so the call site does not have to change when compaction lands.
   */
  async run(
    initialMessages: readonly InternalMessage[],
    options: RunOptions,
    purpose: RequestMetadata["purpose"] = "conversation",
  ): Promise<TurnResult> {
    const emit = (event: AgentEvent): void => options.onEvent?.(event)
    const sleep = options.sleep ?? defaultSleep

    // ── AgentState (LOOP-LIFETIME) ──────────────────────────────────────────
    const history: InternalMessage[] = [...initialMessages]
    const assistantMessages: AssistantMessage[] = []
    const toolResultMessages: InternalMessage[] = []
    // The causal commit stream. Pushed in the same breath as `history`, so the
    // two can never disagree about order.
    const committedMessages: InternalMessage[] = []
    const usage: UsageAccumulator = { inputTokens: 0, outputTokens: 0, requestCount: 0 }
    const retryBudget = new RetryBudget(this.#config.maxRetries ?? 3)

    let turnIndex = 0
    let turnCount = 0 // never reset, never decreased (L2)
    let transition: Transition = "COMPLETE"
    let reason: string | undefined

    while (true) {
      if (options.signal.aborted) {
        transition = "ABORT"
        reason = "signal aborted"
        break
      }

      emit({ kind: "turn_started", turnIndex })

      // ── per-turn retry loop (L3: a retry does not consume a turn) ─────────
      let requestState: RequestState | undefined
      let retryThisTurn = true

      while (retryThisTurn) {
        retryThisTurn = false

        if (options.signal.aborted) {
          transition = "ABORT"
          reason = "signal aborted"
          break
        }

        const tools = this.#deps.toolsFor(this.#deps.toolContext)
        const { request, report } = assembleRequest({
          sessionId: this.#config.sessionId,
          model: this.#config.model,
          messages: history.filter((m) => m.visibility === "MODEL"),
          systemBlocks: this.#config.systemBlocks,
          tools,
          capabilities: this.#deps.provider.capabilities,
          turnIndex,
          requestIndex: turnIndex,
          purpose,
          ...(this.#config.maxTokens !== undefined ? { maxTokens: this.#config.maxTokens } : {}),
          ...(this.#config.temperature !== undefined
            ? { temperature: this.#config.temperature }
            : {}),
        })

        emit({ kind: "request_assembled", report })

        // A NEW RequestState for every provider call (L5).
        const state = new RequestState()
        requestState = state

        for await (const event of this.#deps.provider.stream(request, options.signal)) {
          switch (event.kind) {
            case "text_delta":
              state.text += event.text
              emit({ kind: "assistant_text", delta: event.text })
              break
            case "thinking_delta":
              state.thinking += event.text
              emit({ kind: "assistant_thinking", delta: event.text })
              break
            case "tool_use_start":
              state.openToolUse(event)
              break
            case "tool_input_delta":
              state.appendToolInput(event)
              break
            case "tool_use_complete":
              state.closeToolUse(event)
              break
            case "usage":
              accumulateUsage(usage, event.usage)
              break
            case "message_complete":
              state.finalMessage = event.message
              break
            case "provider_error":
              state.streamError = event.error
              break
          }
        }

        if (state.streamError !== undefined) {
          const error = state.streamError
          const cause = classify(error)
          emit({
            kind: "agent_error",
            error: {
              message: error.message,
              layer: "provider",
              retryable: error.retryable,
              ...(error.providerCode !== undefined ? { detail: error.providerCode } : {}),
              ...(cause !== undefined ? { detail: `${cause}` } : {}),
            } satisfies AgentErrorInfo,
          })

          if (error.kind === "ABORTED") {
            transition = "ABORT"
            reason = "provider aborted"
            break
          }

          if (cause !== undefined && retryBudget.spend(cause)) {
            const attempt = retryBudget.attemptsFor(cause)
            const delayMs = backoffMs(cause, attempt, error.retryAfterMs)
            emit({ kind: "retry_scheduled", cause, attempt, delayMs })
            if (delayMs > 0) await sleep(delayMs, options.signal)
            retryThisTurn = true
            continue
          }

          transition = "ERROR"
          reason =
            cause !== undefined ? "retry_budget_exhausted" : `fatal: ${error.kind}`
          break
        }

        // L8: a stream that produced no message is an ERROR, not an END_TURN.
        if (state.finalMessage === undefined) {
          transition = "ERROR"
          reason = "stream ended without message_complete"
          emit({
            kind: "agent_error",
            error: {
              message: "stream ended without message_complete",
              layer: "provider",
              retryable: false,
            },
          })
          break
        }

        // E4: tool uses that started but never completed are CANCELLED. They are
        // never executed, and no result is synthesized for them — there is no
        // valid input to authorize.
        if (state.danglingIds().length > 0) {
          emit({
            kind: "agent_error",
            error: {
              message: `cancelled ${state.danglingIds().length} incomplete tool call(s)`,
              layer: "provider",
              retryable: false,
            },
          })
        }
      }

      if (transition === "ABORT" || transition === "ERROR") break

      const requestStateFinal = requestState
      if (requestStateFinal === undefined || requestStateFinal.finalMessage === undefined) {
        transition = "ERROR"
        reason = "no assistant message produced"
        break
      }

      // ── 4. publish the assistant message ────────────────────────────────────
      const assistant = requestStateFinal.finalMessage
      assistantMessages.push(assistant)
      history.push(assistant)
      committedMessages.push(assistant)
      emit({ kind: "assistant_message", message: assistant })

      const toolUses = assistant.content.filter(isToolUseBlock)

      // ── 5. no tool_use ⇒ the model is done ─────────────────────────────────
      if (toolUses.length === 0) {
        transition = "COMPLETE"
        reason = assistant.stopReason === "MAX_TOKENS" ? "max_tokens" : undefined
        break
      }

      turnCount += 1 // L2: increases only here

      for (const toolUse of toolUses) {
        emit({
          kind: "tool_requested",
          toolUseId: toolUse.toolUseId,
          name: toolUse.name,
        })
      }

      // ── 6. tool dispatch ───────────────────────────────────────────────────
      const resultBlocks = await this.#deps.toolRuntime.executeAll(
        toolUses,
        this.#deps.toolContext,
        this.#deps.lookupTool,
      )

      for (const block of resultBlocks) {
        emit({
          kind: "tool_completed",
          result: {
            toolUseId: block.toolUseId,
            content: typeof block.content === "string" ? [{ type: "text", text: block.content }] : block.content,
            isError: block.isError,
            truncated: block.truncated ?? false,
            durationMs: 0,
          },
        })
      }

      const resultMessage: InternalMessage = {
        seq: 0, // assigned by the Transcript at commit time
        uuid: "",
        role: "USER",
        content: resultBlocks as ToolResultBlock[],
        timestamp: new Date(0).toISOString(),
        visibility: "MODEL",
        origin: "SYNTHETIC",
      }
      toolResultMessages.push(resultMessage)
      history.push(resultMessage)
      // Committed here, BEFORE the next turn's assistant message can be — which
      // is the whole point: the model's answer to a result must never be stored
      // ahead of the result it answered (T2/T6).
      committedMessages.push(resultMessage)

      // ── 7. decide ──────────────────────────────────────────────────────────
      const decision = this.#decide(
        options.signal,
        toolUses.length > 0,
        turnCount,
      )
      transition = decision.transition
      if (decision.reason !== undefined) reason = decision.reason

      if (transition === "COMPLETE" || transition === "ERROR") break

      turnIndex += 1
    }

    emit({ kind: "agent_finished", transition, ...(reason !== undefined ? { reason } : {}) })

    return {
      transition,
      ...(reason !== undefined ? { reason } : {}),
      assistantMessages,
      toolResultMessages,
      committedMessages,
      usage,
      turnCount,
    }
  }

  /**
   * decide() — design/AGENT-LOOP.md §4.
   *
   * There is NO default turn cap (L7). A cap applies only when it was configured
   * explicitly, and normal interactive use never configures one.
   */
  #decide(
    signal: AbortSignal,
    hasToolUse: boolean,
    turnCount: number,
  ): { transition: Transition; reason?: string } {
    if (signal.aborted) return { transition: "ABORT", reason: "signal aborted" }
    if (!hasToolUse) return { transition: "COMPLETE" }

    const cap = this.#config.maxTurns
    if (cap !== undefined && turnCount >= cap) {
      return { transition: "COMPLETE", reason: "max_turns" }
    }

    // Compaction is NOT implemented at M0–M4, so COMPACT is never returned here.
    return { transition: "NEXT_TURN" }
  }
}

function accumulateUsage(accumulator: UsageAccumulator, usage: Usage): void {
  accumulator.inputTokens += usage.inputTokens
  accumulator.outputTokens += usage.outputTokens
  accumulator.requestCount += 1
  if (usage.cacheReadTokens !== undefined) {
    accumulator.cacheReadTokens = (accumulator.cacheReadTokens ?? 0) + usage.cacheReadTokens
  }
  if (usage.cacheWriteTokens !== undefined) {
    accumulator.cacheWriteTokens = (accumulator.cacheWriteTokens ?? 0) + usage.cacheWriteTokens
  }
  if (usage.reasoningTokens !== undefined) {
    accumulator.reasoningTokens = (accumulator.reasoningTokens ?? 0) + usage.reasoningTokens
  }
}

/**
 * Classify a provider error (design/PROVIDER.md §4.1).
 *
 * `CONTEXT_TOO_LONG` is deliberately absent: it is a COMPACT signal, not a retry
 * cause. FATAL kinds map to nothing here and end the loop with ERROR.
 */
export function classify(error: ProviderError): RetryCause | undefined {
  switch (error.kind) {
    case "NETWORK":
    case "TIMEOUT":
    case "OVERLOADED":
    case "SERVER_ERROR":
      return "API_UNAVAILABLE"
    case "RATE_LIMITED":
      return "RATE_LIMITED"
    case "UNKNOWN":
      return error.retryable ? "UNCLASSIFIED" : undefined
    case "CONTEXT_TOO_LONG":
    case "AUTH":
    case "BILLING":
    case "MODEL_NOT_FOUND":
    case "INVALID_REQUEST":
    case "CONTENT_FILTER":
    case "ABORTED":
      return undefined
  }
}

export function backoffMs(
  cause: RetryCause,
  attempt: number,
  retryAfterMs: number | undefined,
): number {
  if (retryAfterMs !== undefined && retryAfterMs > 0) return retryAfterMs
  switch (cause) {
    case "OUTPUT_LIMIT":
      return 0
    case "RATE_LIMITED":
      return Math.min(2000 * 2 ** (attempt - 1), 30_000)
    default:
      return Math.min(1000 * 2 ** (attempt - 1), 30_000)
  }
}

async function defaultSleep(ms: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted) return
  await new Promise<void>((resolve) => {
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", onAbort)
      resolve()
    }, ms)
    const onAbort = (): void => {
      clearTimeout(timer)
      resolve()
    }
    signal.addEventListener("abort", onAbort, { once: true })
  })
}

export type { ProviderEvent, RequestMetadata, ToolResultBlock }
