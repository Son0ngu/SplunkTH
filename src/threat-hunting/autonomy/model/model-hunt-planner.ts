/**
 * TH7C §3/§6/§11: `ModelHuntPlanner` — a model behind the `HuntPlanner` interface.
 *
 * §3's requirement is a statement about DEPENDENCIES, not about behaviour:
 * "`HuntController` MUST NOT know DeepSeek/OpenAI/Anthropic/wire JSON/streaming
 * deltas." This class is where that is made true. `HuntController` holds a
 * `HuntPlanner` and calls `nextAction(state, signal)`; it has no field, method
 * or type through which a provider name could reach it.
 *
 * WHY IT CONVERTS EVERYTHING INTO `PlannerOutcome`
 *
 * The controller already distinguishes "the planner chose badly" (an action that
 * fails validation) from "the planner could not be reached" (§29). Decoding
 * happens HERE, so a malformed response becomes `{status: "malformed"}` — a
 * RETURN, not a throw — while a transport fault becomes
 * `{status: "provider-error"}`. Both are recorded on the ledger; neither
 * invents an action.
 *
 * §11: "Do not silently switch to FakeHuntPlanner." There is no fallback here
 * of any kind. A failure produces a failed outcome, and the controller's own
 * retry/termination logic decides what that means. A fallback would convert a
 * provider outage into a scripted hunt, which is worse than stopping: the ledger
 * would show a hunt that ran and its actions would not be attributable.
 *
 * §6: THE PROVIDER IS NOT THE SECURITY BOUNDARY
 *
 * A successful decode returns the raw object, NOT a `HuntAction`. The
 * controller still runs `validateAction` and `validateAgainstState` over it. So
 * a provider that claims schema compliance, or a transport that fabricates a
 * perfectly-shaped action, still faces the allow-list, the id resolution and the
 * conclusion checks. This class never marks anything as authorised.
 */

import type { HuntAction } from "../actions.ts"
import type { HuntPlanner, PlannerOutcome } from "../planner.ts"
import type { PlannerHuntState } from "../planner-state.ts"
import { decodeAction } from "./decode.ts"
import {
  PlannerTransportError,
  classifyTransportThrow,
  isAbortError,
  type DecodeFailure,
} from "./errors.ts"
import { buildPlannerRequest, type PlannerFeedback } from "./prompt.ts"
import type { PlannerRequest, PlannerTransport } from "./planner-transport.ts"
import { actionJsonSchema, type StructuredOutputMode } from "./schema.ts"

/**
 * Options for the model planner.
 *
 * Note what is NOT here: no API key, no base URL, no model name. Those belong to
 * a concrete TRANSPORT, which this class is handed already constructed. That is
 * what keeps a credential out of a component that also handles hunt state.
 */
export interface ModelHuntPlannerOptions {
  transport: PlannerTransport
  /** Overridable so tests can pin a planner id in the ledger. */
  plannerId?: string
  /**
   * §9: written to the ledger and shown to the next turn after a refusal.
   * Injected rather than computed so the controller remains the authority on
   * what was refused — the planner only relays it.
   */
  feedback?: PlannerFeedback
  /** Off by default: the request is then exactly what it was before. */
  structuredOutput?: StructuredOutputMode
}

export class ModelHuntPlanner implements HuntPlanner {
  readonly plannerId: string
  readonly #transport: PlannerTransport
  #feedback: PlannerFeedback | undefined

  readonly #structuredOutput: StructuredOutputMode

  constructor(options: ModelHuntPlannerOptions) {
    this.#transport = options.transport
    this.#structuredOutput = options.structuredOutput ?? "off"
    this.plannerId = options.plannerId ?? options.transport.plannerId
    this.#feedback = options.feedback
  }

  /**
   * §9: record why the previous action was refused, for the next turn.
   *
   * The controller calls this after a validation failure. It is a separate
   * method rather than a parameter on `nextAction` because the `HuntPlanner`
   * interface is fixed — and adding provider-specific state to it would be the
   * exact coupling §3 forbids.
   */
  setFeedback(feedback: PlannerFeedback | undefined): void {
    this.#feedback = feedback
  }

  /** §29: reachability, for a pre-flight check rather than a hunt. */
  async ping(signal?: AbortSignal): Promise<void> {
    await this.#transport.ping(signal)
  }

  async nextAction(state: PlannerHuntState, signal: AbortSignal): Promise<PlannerOutcome> {
    const started = Date.now()
    const elapsed = (): number => Date.now() - started

    // §36: checked before the call, so a hunt cancelled between turns does not
    // open a request that then has to be discarded.
    if (signal.aborted) return { status: "cancelled", elapsedMs: 0 }

    const request: PlannerRequest = {
      ...buildPlannerRequest(state, this.#feedback),
      ...(this.#structuredOutput === "json_schema"
        ? { responseSchema: actionJsonSchema(state) }
        : this.#structuredOutput === "json_object"
          ? { responseSchema: { type: "object" } }
          : {}),
    }

    let raw: unknown
    try {
      raw = await this.#transport.planOnce(request, signal)
    } catch (error) {
      // §24/§11: an abort is reported as cancelled, NOT as a provider error.
      // Recording a user cancellation as an infrastructure fault would attribute
      // it to the wrong cause and would look like a retryable outage.
      if (isAbortError(error)) return { status: "cancelled", elapsedMs: elapsed() }

      const failure: PlannerTransportError = classifyTransportThrow(error)
      return {
        status: "provider-error",
        detail: `${failure.failure}: ${failure.message}`,
        elapsedMs: elapsed(),
      }
    }

    // §36: the transport may resolve after an abort. Reporting the action anyway
    // would let a cancelled hunt take one more step.
    if (signal.aborted) return { status: "cancelled", elapsedMs: elapsed() }

    const decoded = decodeAction(raw)
    if (!decoded.ok) {
      return {
        status: "malformed",
        detail: describeFailure(decoded.failure),
        elapsedMs: elapsed(),
      }
    }

    // §6: NOT authorised — the controller validates this.
    //
    // The cast is deliberate and is the one unsafe step in this file. Decoding
    // proves the payload is an object of the right SHAPE; it does not prove the
    // values are well-typed, and it must not, because that is `validateAction`'s
    // job. `PlannerOutcome`'s `ok` variant carries a `HuntAction`, and there is
    // no way to satisfy that type without asserting — so rather than launder the
    // assertion through a helper that looks like it does something, it is stated
    // here: the value is untrusted until the controller validates it.
    const action = decoded.value as unknown as HuntAction
    return { status: "ok", action, elapsedMs: elapsed() }
  }
}

/**
 * §10: one line combining the category and the detail.
 *
 * The controller records this on the ledger (§25). Prefixing the category keeps
 * the ledger greppable by failure kind without a schema change, which matters
 * because §25 requires malformed-output failures to leave an auditable record
 * just as successful turns do.
 */
function describeFailure(failure: DecodeFailure): string {
  return `${failure.category}: ${failure.detail}`
}
