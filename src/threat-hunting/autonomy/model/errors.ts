/**
 * TH7C §10/§11: why a planner invocation failed, as structured categories.
 *
 * WHY CATEGORIES AND NOT MESSAGES
 *
 * A model planner fails in ways a scripted planner cannot, and several of them
 * are indistinguishable from the outside: a response that is not JSON, a
 * response that is JSON but names an action the union does not have, and a
 * response that is a perfectly valid action the allow-list forbids all arrive
 * as "the planner produced something unusable". They are not the same problem.
 *
 *   - `malformed-output` is a TRANSPORT/PROMPT problem — the adapter or the
 *     contract asking for structured output is wrong.
 *   - `unknown-action` is a MODEL problem — it invented a verb.
 *   - `action-not-allowed` is a POLICY outcome — the model proposed something
 *     real that the current state does not permit, which is the planner
 *     working correctly and being told no.
 *
 * Collapsing them into one string would make a prompt regression look like a
 * jailbreak attempt, and a jailbreak attempt look like a prompt regression.
 * The controller records the category on the ledger (§25), and §9's feedback to
 * the next turn is written in this vocabulary.
 *
 * SCOPE. These categories describe failures of the MODEL PLANNER path. They do
 * NOT replace the validator's `ViolationCode` union — decode-time failures
 * happen before validation, and validation happens after decoding. The two are
 * sequential stages with separate vocabularies on purpose: a decoder that
 * reused validator codes would make "the model sent garbage" and "the guard
 * refused a well-formed action" the same fact.
 */

/**
 * §10: the categories a model-planner failure is sorted into.
 *
 * Deliberately a closed union. A new failure mode must be named here, which
 * forces the question "is this actually a new KIND of failure, or the same one
 * with a different message?" — a question that a free-form string never asks.
 */
export type PlannerFailureCategory =
  /** Not exactly one JSON object. Includes prose, empty, truncated, trailing text. */
  | "malformed-output"
  /** A JSON object naming a `type` that is not in the closed action union. */
  | "unknown-action"
  /** A well-formed action the allow-list forbids in the current state (§9). */
  | "action-not-allowed"
  /** A well-formed action naming an id that does not resolve (§9). */
  | "invalid-reference"
  /** A well-formed action whose requested quantity exceeds a budget (§11). */
  | "budget-violation"
  /** A well-formed action whose prerequisite does not exist yet (§19). */
  | "missing-prerequisite"
  /**
   * The action carried executable-looking content — SPL, a query, a command.
   *
   * §14/§15: this is the one category that is a SECURITY event rather than a
   * correctness one. It is raised by the local validator, not by the decoder,
   * because the decoder's job is shape and the validator's job is meaning.
   */
  | "unexpected-executable-content"

/**
 * §11: the transport-level failure kinds, before any decoding happens.
 *
 * Kept separate from `PlannerFailureCategory` because these say nothing about
 * the model's intent — a timeout is not the model choosing badly, and recording
 * it as `malformed-output` would attribute an infrastructure fault to the
 * planner.
 */
export type PlannerTransportFailure =
  | "timeout"
  | "provider-error"
  | "aborted"
  | "empty"
  | "multiple-objects"
  | "malformed"

/**
 * §11: a transport failure, as a value.
 *
 * An error class rather than a returned result, because these cross a
 * `Promise` boundary that `ModelHuntPlanner` must convert into a
 * `PlannerOutcome`. Using a class means `instanceof` is enough to tell "the
 * provider could not be reached" from "the provider answered with nonsense",
 * and the latter is a RETURN value, not a throw — the distinction the outcome
 * union encodes.
 */
export class PlannerTransportError extends Error {
  readonly failure: PlannerTransportFailure
  /** Retryable transport faults: a timeout or a 5xx may succeed on a retry. */
  readonly recoverable: boolean

  constructor(
    failure: PlannerTransportFailure,
    options: { message: string; recoverable?: boolean; cause?: unknown },
  ) {
    super(options.message)
    this.name = "PlannerTransportError"
    this.failure = failure
    this.recoverable = options.recoverable ?? false
    if (options.cause !== undefined) this.cause = options.cause
  }
}

/**
 * §11: does this thrown value mean the CALLER aborted, rather than the
 * provider failing?
 *
 * This matters because `AbortError` escapes a slow provider as an ordinary
 * exception, and classifying it as `provider-error` would record a user
 * cancellation as an infrastructure fault — the same misattribution that
 * §24's "no later record may transition to successful completion" rule exists
 * to prevent on the search path.
 */
export function isAbortError(error: unknown): boolean {
  if (error instanceof PlannerTransportError) return error.failure === "aborted"
  if (error instanceof Error) {
    return error.name === "AbortError" || error.name === "TimeoutError"
  }
  return false
}

/**
 * §11: map an arbitrary throw from a transport onto the failure vocabulary.
 *
 * A transport is third-party code. It will throw whatever it likes, including
 * strings, and this is the one place that arbitrariness is turned into a value
 * the rest of the system can switch on.
 */
export function classifyTransportThrow(error: unknown): PlannerTransportError {
  if (error instanceof PlannerTransportError) return error
  if (isAbortError(error)) {
    return new PlannerTransportError("aborted", {
      message: "the planner request was aborted",
      cause: error,
    })
  }
  return new PlannerTransportError("provider-error", {
    message: error instanceof Error ? error.message : String(error),
    recoverable: true,
    cause: error,
  })
}

/**
 * A decode failure, as a value.
 *
 * Returned rather than thrown by `decode.ts`, because "the model sent
 * something unusable" is an EXPECTED outcome of calling a model and belongs in
 * the return type. The category travels with it so the ledger and the next
 * turn's feedback agree on what went wrong.
 */
export interface DecodeFailure {
  category: PlannerFailureCategory
  /** One line, safe to show the model on the next turn (§9: never a stack trace). */
  detail: string
}
