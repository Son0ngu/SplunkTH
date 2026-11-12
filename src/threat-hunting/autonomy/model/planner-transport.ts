/**
 * TH7C §3/§4: the planner transport boundary.
 *
 * THE PATTERN, AND WHY IT IS REPEATED A THIRD TIME
 *
 * `SplunkMCPTransport` (TH6A) and `NotebookKnowledgeTransport` (TH6B) both
 * establish the same containment, and this module is the third instance rather
 * than a new idea:
 *
 *   1. **Named after the bounded semantic operation**, never after the wire
 *      tool. `planOnce` says what the system wants; a method called
 *      `chatCompletion` or `callDeepSeek` would leak the provider's vocabulary
 *      into a caller that is supposed to be provider-agnostic.
 *
 *   2. **Returns `unknown`.** No wire type crosses this boundary, so no caller
 *      can name one, pattern-match on one, or grow a dependency on the
 *      provider's JSON shape. `decode.ts` owns everything past this point.
 *
 *   3. **A closed request type.** `PlannerRequest` has exactly two fields and
 *      neither accepts free-form instruction text. This is the property that
 *      makes "a caller cannot smuggle a prompt" structural rather than a code
 *      review question: there is nowhere to put the string.
 *
 * WHY ONE METHOD AND NOT A PROVIDER INTERFACE
 *
 * The repo has a streaming `Provider` (`src/types/provider.ts`), and the model
 * planner deliberately does NOT use it. A planner call is a bounded
 * request/response: one action, finite state, no tool loop, no token stream the
 * controller should observe. Adapting the streaming provider here would mean
 * writing an SSE accumulator whose only purpose is to reassemble a response
 * this module then throws away and re-decodes — and every incremental delta
 * would be one more place a partial action could escape.
 *
 * The provider-agnosticism §3 requires is preserved by a different route: the
 * concrete transport for DeepSeek lives in its own module and satisfies this
 * interface, so `HuntController` — and `ModelHuntPlanner` itself — never learn
 * which provider answered.
 */

import type { JsonValue } from "../../../types/json.ts"
import type { PlannerHuntState } from "../planner-state.ts"

/**
 * §4: everything the model is allowed to receive — and nothing else.
 *
 * Two fields, and the smallness is the point. Compare what a naive
 * implementation would carry: the ledger, the recent transcript, the raw
 * evidence rows, the knowledge documents, the MCP handles. Each of those is an
 * exfiltration surface AND a §32 state-growth surface, and each would need a
 * deliberate decision to exclude. Here they are absent from the type, so the
 * question never arises.
 */
export interface PlannerRequest {
  /**
   * §7: the rendered system contract. Static for a given prompt version, so a
   * change to it is a reviewable diff rather than an emergent behaviour change.
   */
  readonly contract: string
  /** §4/§8: the serialized planner state — decisions, never a transcript. */
  readonly state: PlannerHuntState
  /**
   * A JSON Schema the reply must satisfy, derived by code from `state`. It
   * carries ids and enumerations, never instruction text.
   */
  readonly responseSchema?: JsonValue
}

/**
 * §3: the transport, as the planner uses it.
 *
 * Implementations: `DeepSeekPlannerTransport` (real) and
 * `FakePlannerTransport` (tests). Both are interchangeable here, and no test
 * needs a network because the fake satisfies the same contract.
 */
export interface PlannerTransport {
  /** Identifies the backing provider, for provenance. Never a credential. */
  readonly plannerId: string

  /**
   * §5: ask for exactly one action.
   *
   * Returns `unknown` because the wire shape stops here. `signal` is passed
   * rather than optional: §36 requires that a cancelled hunt does not leave a
   * request in flight, and an optional parameter is one a caller eventually
   * forgets.
   *
   * MAY THROW `PlannerTransportError` for a transport fault. A response that
   * arrived but is unusable is NOT a throw — it is an `unknown` that `decode.ts`
   * will reject, because "the provider answered with nonsense" and "the provider
   * could not be reached" are different failures (§11).
   */
  planOnce(request: PlannerRequest, signal: AbortSignal): Promise<unknown>

  /** §29: cheap reachability check, for a pre-flight rather than a hunt. */
  ping(signal?: AbortSignal): Promise<void>
}
