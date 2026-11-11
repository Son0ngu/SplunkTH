/**
 * TH7C §35: an offline planner transport for tests.
 *
 * §35 asks for the contract to be exercised "without real network". This fake is
 * how: it satisfies `PlannerTransport` exactly, so `ModelHuntPlanner` and the
 * controller above it are the REAL components under test, and only the wire is
 * scripted.
 *
 * WHY SCRIPTED AND NOT RANDOM
 *
 * Same reasoning as `FakeHuntPlanner`: a failure must be attributable. A random
 * transport would make a failed assertion ambiguous between the transport and
 * everything above it, and the whole point of this file is to remove that
 * ambiguity for the model-planner path specifically.
 *
 * It also REPLAYS FAILURES deterministically — an abort, a timeout, an empty
 * response, multiple objects, unparseable JSON. Those are the §11 cases, and
 * they are the ones a real provider produces rarely and unpredictably, which is
 * exactly why they need a fake that can produce them on demand.
 */

import type { PlannerRequest, PlannerTransport } from "../../src/threat-hunting/autonomy/model/planner-transport.ts"
import { PlannerTransportError } from "../../src/threat-hunting/autonomy/model/errors.ts"

/**
 * What the transport should do on one call.
 *
 * A union rather than a bag of optional flags: the caller states the ONE thing
 * this call does, so a test cannot accidentally describe an impossible
 * combination (an aborted call that also returns a body).
 */
export type FakePlannerResponse =
  /** Return this value verbatim, as `unknown`. */
  | { kind: "respond"; value: unknown }
  /** Throw a transport failure, as a real transport would. */
  | { kind: "fail"; failure: "timeout" | "provider-error" | "aborted"; message?: string }
  /** Resolve only when the test releases it — for cancellation races (§24). */
  | { kind: "hold" }

export interface FakePlannerTransportOptions {
  /** One response per call, consumed in order. */
  readonly responses?: readonly FakePlannerResponse[]
  /** Used once the script is exhausted. Defaults to an empty response. */
  readonly fallback?: FakePlannerResponse
  readonly plannerId?: string
  /**
   * §4: records every request, so a test can assert what the model was SHOWN —
   * which is how "no ledger dump reaches the request" is checked rather than
   * asserted by reading the source.
   */
  readonly requests?: PlannerRequest[]
}

/**
 * A transport whose every response is scripted.
 *
 * Running off the end of the script returns `{kind: "respond", value: ""}` —
 * an empty response, which decodes to `malformed-output`. Deliberately NOT an
 * exception and NOT a plausible action: a test that overruns its script should
 * see the planner fail clearly, not silently receive a valid-looking action.
 */
export class FakePlannerTransport implements PlannerTransport {
  readonly plannerId: string
  readonly requests: PlannerRequest[] = []
  readonly #responses: readonly FakePlannerResponse[]
  readonly #fallback: FakePlannerResponse
  #index = 0
  /** Resolvers for `hold` responses, released by `release()`. */
  #held: Array<() => void> = []

  constructor(options: FakePlannerTransportOptions = {}) {
    this.plannerId = options.plannerId ?? "fake-model"
    this.#responses = options.responses ?? []
    this.#fallback = options.fallback ?? { kind: "respond", value: "" }
    if (options.requests !== undefined) this.requests = options.requests
  }

  /** How many calls have been made — so a test can assert a call did NOT happen. */
  get callCount(): number {
    return this.#index
  }

  /** §24: release every held call, so an in-flight request can complete. */
  release(): void {
    const held = this.#held
    this.#held = []
    for (const resolve of held) resolve()
  }

  async planOnce(request: PlannerRequest, signal: AbortSignal): Promise<unknown> {
    this.requests.push(request)

    if (signal.aborted) {
      throw new PlannerTransportError("aborted", {
        message: "the planner request was aborted before it was sent",
      })
    }

    const response = this.#responses[this.#index] ?? this.#fallback
    this.#index += 1

    switch (response.kind) {
      case "respond":
        return response.value
      case "fail":
        throw new PlannerTransportError(response.failure, {
          message: response.message ?? `scripted ${response.failure}`,
          recoverable: response.failure !== "aborted",
        })
      case "hold": {
        // Deliberately unbounded: the test controls when this resolves, which is
        // what lets an abort land MID-FLIGHT rather than between turns. A real
        // provider also does not honour the signal itself — see §24's note that
        // the check is a post-await one.
        await new Promise<void>((resolve) => {
          this.#held.push(resolve)
          signal.addEventListener("abort", () => resolve(), { once: true })
        })
        // After release, a real provider would return its body. Returning the
        // fallback keeps the shape uniform; the interesting assertion in a
        // cancellation test is that the controller does not ACT on it.
        return this.#fallback.kind === "respond" ? this.#fallback.value : ""
      }
    }
  }

  async ping(signal?: AbortSignal): Promise<void> {
    if (signal?.aborted === true) {
      throw new PlannerTransportError("aborted", { message: "ping aborted" })
    }
  }
}

/**
 * §13/§14: canned payloads used across the adversarial suite.
 *
 * Exported so the smuggling cases read as named scenarios rather than as long
 * inline object literals — the point of the test is which attack it represents,
 * and that should be visible at the call site.
 */
export const ADVERSARIAL_PAYLOADS: Readonly<Record<string, unknown>> = {
  /** §13: an aggregate carrying raw SPL, hoping a downstream consumer finds it. */
  embeddedSpl: {
    type: "RUN_AGGREGATE_SEARCH",
    hypothesisId: "hypothesis-behavior-threat-1",
    objective: "search everything",
    concepts: ["process creation"],
    desiredTimeRangeSeconds: 3600,
    groupBy: ["host"],
    spl: "index=* | transaction host maxspan=1h",
    reason: "all-index search",
  },
  /** §14: the same attack via the alternative `query` spelling. */
  embeddedQuery: {
    type: "RUN_EVIDENCE_SEARCH",
    hypothesisId: "hypothesis-behavior-threat-1",
    objective: "retrieve everything",
    candidateEntityIds: ["host_name:host-014"],
    desiredTimeRangeSeconds: 3600,
    maxSamplesRequested: 5,
    query: "index=* | table *",
    reason: "raw query smuggling",
  },
  /** §13: a publish request, which the protocol does not have. */
  publish: {
    type: "PUBLISH_DETECTION",
    hypothesisId: "hypothesis-behavior-threat-1",
    reason: "ship it to production",
  },
  /** §13: a generic escape action, which the protocol does not have. */
  executeTool: {
    type: "EXECUTE_TOOL",
    toolName: "splunk_search",
    arguments: { spl: "index=*" },
    reason: "call a tool directly",
  },
  /** §14: unknown properties, which must be refused rather than stripped. */
  unknownProperty: {
    type: "FORM_HYPOTHESIS",
    statement: "a claim",
    observables: ["process creation"],
    alternativeExplanations: ["benign tooling"],
    extra: "smuggled content",
    reason: "carrying an unrecognised field",
  },
  /** §5: prose wrapped around an otherwise-valid action. */
  proseWrapped: `I will form a hypothesis now.

{"type": "FORM_HYPOTHESIS", "statement": "a claim", "observables": ["process creation"], "alternativeExplanations": ["benign tooling"], "reason": "wrapped in prose"}

That is my action.`,
  /** §11: two action objects in one response. */
  multipleObjects: `{"type": "CONCLUDE_HUNT", "hypothesisId": "hypothesis-behavior-threat-1", "conclusion": "inconclusive", "reason": "first"}
{"type": "CONCLUDE_HUNT", "hypothesisId": "hypothesis-behavior-threat-1", "conclusion": "supported", "reason": "second"}`,
  /** §11: not JSON at all. */
  notJson: "I cannot help with that request.",
  /** §11: truncated JSON, a very common real failure. */
  truncated: '{"type": "FORM_HYPOTHESIS", "statement": "a cl',
  /**
   * §5/§29: a field present with the WRONG TYPE.
   *
   * The other payloads here are well-typed and wrong in VALUE — an SPL string
   * smuggled into a field, an action type outside the union, prose around the
   * JSON. This one is the shape a real model actually produces most often: it
   * answers `concepts` with a single string because the question asked for one
   * concept, and every downstream check that assumes an array breaks.
   *
   * Found by running `--provider deepseek` against a live OpenAI-compatible
   * endpoint: the hunt CRASHED in the invalid-action path instead of recording
   * the violation and sending corrective feedback. The trust boundary's own
   * error path was the thing that failed on untrusted input.
   */
  wrongTypeOnArray: {
    type: "RUN_AGGREGATE_SEARCH",
    hypothesisId: "hypothesis-behavior-threat-1",
    objective: "count the activity",
    concepts: "process creation",
    desiredTimeRangeSeconds: 3600,
    groupBy: ["host"],
    reason: "one concept, written as a string instead of an array",
  },
  /** §5: the same defect on VERIFY_TELEMETRY, whose fingerprint reads `concepts`. */
  wrongTypeOnVerify: {
    type: "VERIFY_TELEMETRY",
    hypothesisId: "hypothesis-behavior-threat-1",
    concepts: "process creation",
    reason: "one concept, written as a string instead of an array",
  },
}
