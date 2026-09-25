/**
 * The NotebookLM transport boundary — brief TH6B §3, §4, §21.
 *
 * WHY THIS FILE EXISTS, AND WHY IT IS SHAPED THIS WAY
 *
 * §4: "No caller should supply arbitrary free-form prompts directly to
 * NotebookLM." §3 names what must not exist, in any form:
 *
 *     askNotebook(prompt)
 *     chatNotebook(prompt)
 *     queryKnowledge(anyString)
 *     runPrompt(prompt)
 *
 * THE FINDING THAT SHAPES THIS FILE
 *
 * A NotebookLM-family surface exposes exactly one primitive: a natural-language
 * query against a notebook. There is no "get me the field dictionary for
 * acme:process" endpoint. So an adapter written naively against the wire would
 * hold `askNotebook(prompt: string)` — precisely the capability §3 forbids — and
 * the containment would depend on nobody ever calling it.
 *
 * The fix is the same one TH6A used, for the same reason: name the transport
 * after the BOUNDED OPERATION rather than after the wire tool. Then
 * `askNotebook(anyString)` is not "undocumented" or "guarded at runtime" — it is
 * NOT EXPRESSIBLE, because no method here accepts free-form text as its subject.
 *
 * WHERE THE PROMPT GOES INSTEAD
 *
 * §4 explicitly permits the transport to render a controlled query template from
 * a closed enum internally. That is the honest place for it: the template is a
 * property of the transport implementation, reviewable in one file, rather than a
 * string that arrives from a caller. A real adapter renders its prompts there; the
 * fake answers from a fixture. Neither exposes the rendering.
 *
 * NO WIRE TYPE ESCAPES THIS DIRECTORY
 *
 * Every method returns `unknown`. There is no exported response type, so a caller
 * cannot name one — the same structural guarantee TH6A's `runBoundedQuery` uses.
 */

/**
 * The five knowledge operations, as a CLOSED set.
 *
 * A string union rather than free text, so "what can we ask the knowledge plane
 * for" is a fact about the type rather than a convention. Adding an operation is
 * a visible edit here, which is what makes it reviewable.
 */
export type KnowledgeOperation =
  | "telemetry"
  | "fields"
  | "guidelines"
  | "detections"
  | "data-models"

/**
 * §4: the structured request. Parameters are typed and enumerable.
 *
 * Note what is NOT here: any field that accepts arbitrary instruction text. There
 * is no `prompt`, no `question`, no `instructions`. A caller supplies WHAT to look
 * up; the transport decides how to ask, if it asks at all.
 */
export interface KnowledgeRequest {
  operation: KnowledgeOperation
  /**
   * The thing being asked about — a sourcetype, a data model, a concept list
   * rendered as a stable key. Never an instruction.
   */
  subject?: string
  /** Behaviour concepts to narrow by, in the hunt's own vocabulary. */
  concepts?: readonly string[]
}

/**
 * §21: the narrow transport. Five bounded operations and a liveness probe.
 *
 * `serverId` is the only non-method member, for provenance — so a ledger record
 * can say WHICH notebook answered.
 */
export interface NotebookKnowledgeTransport {
  readonly serverId: string

  /** §7: which indexes and sourcetypes the enterprise documents. */
  retrieveTelemetryKnowledge(request: KnowledgeRequest): Promise<unknown>

  /** §7: the field dictionary for one sourcetype or data model. */
  retrieveFieldKnowledge(request: KnowledgeRequest): Promise<unknown>

  /** §7, §12: the enterprise's own search conventions. */
  retrieveSearchGuidelines(request: KnowledgeRequest): Promise<unknown>

  /** §7, §11: existing detections, for the overlap judgement. */
  retrieveExistingDetections(request: KnowledgeRequest): Promise<unknown>

  /** §7: accelerated data models, which decide whether `tstats` is available. */
  retrieveDataModelKnowledge(request: KnowledgeRequest): Promise<unknown>

  ping(signal?: AbortSignal): Promise<void>
}

/**
 * A request key, for the cache (§15).
 *
 * Deterministic and order-independent for `concepts`, so the same question asked
 * with concepts in a different order is recognised as the same question and does
 * not cost a second retrieval.
 */
export function requestKey(request: KnowledgeRequest): string {
  const concepts = [...(request.concepts ?? [])].map((entry) => entry.toLowerCase()).sort()
  return [request.operation, request.subject ?? "", concepts.join("|")].join("\u0000")
}

/** The operation a transport method serves, declared once so tests can iterate it. */
export const KNOWLEDGE_OPERATIONS: readonly KnowledgeOperation[] = [
  "telemetry",
  "fields",
  "guidelines",
  "detections",
  "data-models",
]
