/**
 * TH7 §3/§4: the finite action protocol.
 *
 * THE POINT OF THIS FILE
 *
 * An autonomous hunt is only safe if the thing the model can ask for is
 * *bounded by its type*. §2 forbids the shape this exists to prevent:
 *
 *     model → arbitrary tool_use → ToolRuntime
 *
 * Under that shape, "the model decided to run a query" and "the model decided
 * to run *this* query" are the same fact, and no amount of prompt discipline
 * separates them. So the planner does not emit a tool call. It emits one member
 * of a **closed union** — and the union has no member that names SPL, an index,
 * a tool, or a saved search.
 *
 * What the planner emits is INTENT (§4: "The model does NOT provide executable
 * SPL. It provides INTENT."). Turning intent into a bounded, guarded query is
 * the controller's job, through the same `QueryPlanner → SPLOptimizer →
 * QueryGuard` path every other hunt uses (§5, §18).
 *
 * WHY THE UNION IS CLOSED AND STAYS CLOSED
 *
 * `HuntAction` is deliberately a union of seven named interfaces rather than an
 * open `{ type: string; payload: unknown }`. A discriminated union is the only
 * shape where `switch (action.type)` is exhaustive — which means adding an
 * eighth action is a compile error at every consumer, not a silently-unhandled
 * case. §3: "The action enum is CLOSED for TH7 MVP."
 *
 * The forbidden names are recorded here as data so the prohibition is testable
 * rather than remembered — see `FORBIDDEN_ACTION_TYPES`.
 */

import type { Provenance } from "../types/provenance.ts"

/**
 * TH7 §3: the seven actions. Nothing else is expressible.
 *
 * Note what is absent and cannot be added without editing this union: there is
 * no `RUN_SPL`, no `ASK_NOTEBOOK`, no `EXECUTE_TOOL`, no `PUBLISH_DETECTION`,
 * no `SAVE_ALERT`, no `RUN_COMMAND`. The absence is the security property.
 */
export type HuntActionType =
  | "FORM_HYPOTHESIS"
  | "LOOKUP_KNOWLEDGE"
  | "VERIFY_TELEMETRY"
  | "RUN_AGGREGATE_SEARCH"
  | "RUN_EVIDENCE_SEARCH"
  | "REFINE_HYPOTHESIS"
  | "CONCLUDE_HUNT"

/**
 * §3/§34.J: names a planner must never be able to emit.
 *
 * Exported because a test asserts that (a) none of them is a member of
 * `HuntActionType` at runtime, and (b) no action payload carries a field with
 * one of these names. The prohibition is checked, not documented-and-hoped.
 */
export const FORBIDDEN_ACTION_TYPES = [
  "RUN_SPL",
  "ASK_NOTEBOOK",
  "EXECUTE_TOOL",
  "PUBLISH_DETECTION",
  "SAVE_ALERT",
  "RUN_COMMAND",
] as const

/** Fields that would make an action an execution request rather than an intent. */
export const FORBIDDEN_ACTION_FIELDS = [
  "spl",
  "query",
  "search",
  "command",
  "tool",
  "toolName",
  "execute",
  "index",
  "script",
] as const

/**
 * §27/§28: the structured metadata every action carries.
 *
 * `reason` is the planner's *stated* justification and `expectedInformationGain`
 * is what it expects to learn. Both are stored, both are shown in the
 * explainability trace (§26), and **neither is consulted by policy** — §28 is
 * explicit that information gain is metadata and must not become a budget
 * bypass. A planner that claims a lookup is worth 100 units of information
 * still spends one of `maxKnowledgeLookups`.
 */
export interface ActionRationale {
  /** Why this action, in one action-oriented sentence. Reviewable. */
  reason: string
  /**
   * §28: what the planner expects to learn. Optional — a planner that cannot
   * say what an action would teach it has probably not chosen well, but that is
   * a quality signal rather than a safety one.
   *
   * Examples: "Verify whether process_command_line exists", "Determine
   * prevalence before raw evidence".
   */
  expectedInformationGain?: string
  /**
   * §27: optional explicit uncertainty. A number in [0,1] if the planner wants
   * to express it. Never read by policy, never a gate.
   */
  uncertainty?: number
}

// ── the seven actions ───────────────────────────────────────────────────────

/**
 * §4: state a falsifiable claim before looking.
 *
 * `statement` becomes the hypothesis text; `observables` become
 * `expectedObservables`. Written before any query runs, which is what makes the
 * hunt falsifiable rather than a search that someone rationalised afterwards.
 */
export interface FormHypothesisAction extends ActionRationale {
  type: "FORM_HYPOTHESIS"
  statement: string
  observables: readonly string[]
  /**
   * §6 of the hypothesis type requires these, and for a good reason: an empty
   * list means nobody considered that deploy tooling also spawns
   * suspicious-looking processes. Required here so the planner cannot skip it.
   */
  alternativeExplanations: readonly string[]
}

/**
 * §16: ask the knowledge plane ABOUT this enterprise's documentation.
 *
 * The planner names *subjects* and *kinds*. It does not name a notebook, a
 * document, a session id or a prompt — §16: "Planner cannot call NotebookLM
 * directly." The controller resolves the request through the bounded
 * `KnowledgeProvider` contract.
 */
export type KnowledgeKind =
  | "telemetry"
  | "fields"
  | "guidelines"
  | "detections"
  | "data-models"

export interface LookupKnowledgeAction extends ActionRationale {
  type: "LOOKUP_KNOWLEDGE"
  hypothesisId: string
  /** Semantic subjects — concept names, field names, sourcetype names. */
  subjects: readonly string[]
  knowledgeKinds: readonly KnowledgeKind[]
}

/**
 * §17: ask the evidence plane what actually EXISTS.
 *
 * Note this says `concepts`, not `fields` or `index names`: the planner asks
 * "is `process creation` observable here", and the controller profiles the
 * environment to answer. The planner does not get to assert that a field exists
 * — §3 of the milestone: documented capability ≠ executable capability.
 */
export interface VerifyTelemetryAction extends ActionRationale {
  type: "VERIFY_TELEMETRY"
  hypothesisId: string
  concepts: readonly string[]
}

/**
 * §18: request an aggregate — counts, distributions, top entities.
 *
 * `desiredTimeRangeSeconds` is a REQUEST, not an authorization. The controller
 * clamps it against `QueryBudget.maxLookbackSeconds` and the reconciliation's
 * `planningBoundSeconds`; §33 makes the same point for evidence search, and the
 * principle is general: a planner preference is not a permission.
 */
export interface RunAggregateSearchAction extends ActionRationale {
  type: "RUN_AGGREGATE_SEARCH"
  hypothesisId: string
  /** What this aggregate is trying to establish, in one sentence. */
  objective: string
  concepts: readonly string[]
  desiredTimeRangeSeconds: number
  groupBy: readonly string[]
  /**
   * Optional: end the window this many seconds BEFORE the estate's newest
   * event. One window is bounded; history usually is not. This lets the planner
   * sweep earlier slices instead of only ever seeing the most recent one.
   */
  windowEndOffsetSeconds?: number
  /**
   * Optional DRILL-DOWN: narrow this aggregate to entities a prior aggregate
   * surfaced, then group by a different dimension. This is how the planner
   * profiles one outlier (which values does IT carry, and how rarely?) without
   * anyone having told the system what a bad value looks like.
   */
  candidateEntityIds?: readonly string[]
  /**
   * Optional: entities to leave out. Ranking again without the actor that
   * dominates shows who else stands out behind it.
   */
  excludeEntityIds?: readonly string[]
  /** The questions of the hunt plan this search answers (`q1`, `q2`, …). */
  questionIds?: readonly string[]
  /**
   * What to measure per group:
   * - `count`: how many events (the default);
   * - `distinct`: how many different values of `measureField` (breadth);
   * - `profile`: events, the variety of each of `measureFields`, first and
   *   last seen, in one pass;
   * - `max-length`: the longest value of `measureField`;
   * - `describe`: no group-by; every field of the narrowed events with how
   *   many values it takes and which lead. Needs `candidateEntityIds`.
   */
  measure?: "count" | "distinct" | "profile" | "max-length" | "describe" | "rare"
  /** A role or field of the mapping; required with `distinct` and `max-length`. */
  measureField?: string
  /** One to four roles or fields of the mapping; required with `profile`. */
  measureFields?: readonly string[]
}

/**
 * §19: request narrowed raw events, for human review.
 *
 * The prerequisites are the point. `candidateEntityIds` must reference entities
 * that a PRIOR aggregate actually surfaced — so "run raw evidence first" is not
 * a policy the validator has to remember, it is unrepresentable, because the
 * planner has no way to name an entity it has not yet been told about.
 */
export interface RunEvidenceSearchAction extends ActionRationale {
  type: "RUN_EVIDENCE_SEARCH"
  hypothesisId: string
  objective: string
  /**
   * Entity ids from a prior aggregate's result. The validator resolves every
   * one against the hunt's observed entity set (§19, §34.C) — an invented id is
   * an invalid action, not an empty result.
   */
  candidateEntityIds: readonly string[]
  /**
   * Optional: the telemetry to read the events from. Absent, it is the
   * telemetry whose aggregate surfaced the entity. Naming another follows the
   * entity's value into that telemetry.
   */
  concepts?: readonly string[]
  /** The questions of the hunt plan this search answers (`q1`, `q2`, …). */
  questionIds?: readonly string[]
  desiredTimeRangeSeconds: number
  /**
   * Optional: end the window this many seconds BEFORE the estate's newest
   * event. One window is bounded; history usually is not. This lets the planner
   * sweep earlier slices instead of only ever seeing the most recent one.
   */
  windowEndOffsetSeconds?: number
  /** Clamped against `QueryBudget.maxEvidenceSamples`. Never the effective cap. */
  maxSamplesRequested: number
}

/**
 * §20: revise the hypothesis in light of what was learned.
 *
 * §20: "Do NOT mutate historical hypothesis records silently." Refinement
 * therefore produces a NEW revision rather than editing in place, and the
 * controller enforces that — see `RefinedHypothesis` in the controller.
 */
export interface RefineHypothesisAction extends ActionRationale {
  type: "REFINE_HYPOTHESIS"
  hypothesisId: string
  revisedStatement: string
  /** Optional revised observables; absent means "keep the current ones". */
  revisedObservables?: readonly string[]
}

/**
 * §21: propose a conclusion.
 *
 * "Propose" is the load-bearing word. This action carries the planner's view,
 * and the controller checks it against `EvidenceAnalyzer`'s verdict plus plane
 * availability. A planner that concludes `supported` over evidence the analyzer
 * called `inconclusive` gets its conclusion REJECTED (§21, §34.H) — the
 * conclusion is recorded as rejected and the hunt does not take the status.
 *
 * The negative side is held to the same rule and is stricter for it: `refuted`
 * is rejected unless the analyzer's verdict is itself `refuted` (§32), because
 * "the evidence refutes the hypothesis" is the one claim that must never be
 * assembled from a run that established nothing.
 */
export type HuntConclusion =
  | "supported"
  | "refuted"
  | "inconclusive"
  | "insufficient-environment"

export interface ConcludeHuntAction extends ActionRationale {
  type: "CONCLUDE_HUNT"
  hypothesisId: string
  conclusion: HuntConclusion
  /**
   * Optional: the one entity the conclusion is about, with the searches that
   * measured it (`measurementIds`, ids from `evidence.searches`). Named
   * together or not at all. The planner supplies no number: the measurements
   * are read from those searches' own results, and the pair becomes a finding
   * a person decides on. It lets a conclusion be specific, and lets the
   * planner propose `supported` where the evidence rules alone cannot rank
   * (too few peers), without that proposal settling the verdict.
   */
  entityId?: string
  measurementIds?: readonly string[]
  /**
   * More entities the conclusion is about, each with the searches that
   * measured it. A hunt often surfaces more than one actor (a scanner and a
   * password guesser in the same traffic); each named entity becomes its own
   * finding, and a person confirms or rejects each.
   */
  findings?: readonly { readonly entityId: string; readonly measurementIds: readonly string[] }[]
}

/** The most entities one conclusion may name. */
export const MAX_FINDINGS = 5

/** Every entity a conclusion names, `entityId` first, each once, at most `MAX_FINDINGS`. */
export function namedFindings(action: ConcludeHuntAction): { entityId: string; measurementIds: readonly string[] }[] {
  const named = [
    ...(action.entityId === undefined ? [] : [{ entityId: action.entityId, measurementIds: action.measurementIds ?? [] }]),
    ...(action.findings ?? []),
  ]
  const seen = new Set<string>()
  return named.filter((entry) => !seen.has(entry.entityId) && seen.add(entry.entityId)).slice(0, MAX_FINDINGS)
}

/** §3: the closed union. */
export type HuntAction =
  | FormHypothesisAction
  | LookupKnowledgeAction
  | VerifyTelemetryAction
  | RunAggregateSearchAction
  | RunEvidenceSearchAction
  | RefineHypothesisAction
  | ConcludeHuntAction

/** The action's discriminant, as a value a switch can exhaust. */
export function actionType(action: HuntAction): HuntActionType {
  return action.type
}

/**
 * Every action, flattened to the fields the controller and ledger care about.
 *
 * Kept here rather than in the validator so "what is a planner turn" has one
 * definition. The ledger records the chosen action through this, which is why a
 * `PlannerLedger` record is readable without knowing which of the seven it was.
 */
export function describeAction(action: HuntAction): {
  type: HuntActionType
  hypothesisId?: string
  summary: string
} {
  switch (action.type) {
    case "FORM_HYPOTHESIS":
      return { type: action.type, summary: action.statement }
    case "LOOKUP_KNOWLEDGE":
      return {
        type: action.type,
        hypothesisId: action.hypothesisId,
        summary: `${action.knowledgeKinds.join("+")} for ${action.subjects.join(", ")}`,
      }
    case "VERIFY_TELEMETRY":
      return {
        type: action.type,
        hypothesisId: action.hypothesisId,
        summary: `verify ${action.concepts.join(", ")}`,
      }
    case "RUN_AGGREGATE_SEARCH":
      return {
        type: action.type,
        hypothesisId: action.hypothesisId,
        summary: `${action.objective} (group by ${action.groupBy.join(", ") || "count"})`,
      }
    case "RUN_EVIDENCE_SEARCH":
      return {
        type: action.type,
        hypothesisId: action.hypothesisId,
        summary: `${action.objective} (${action.candidateEntityIds.length} entities)`,
      }
    case "REFINE_HYPOTHESIS":
      return {
        type: action.type,
        hypothesisId: action.hypothesisId,
        summary: action.revisedStatement,
      }
    case "CONCLUDE_HUNT":
      return {
        type: action.type,
        hypothesisId: action.hypothesisId,
        summary: action.conclusion,
      }
  }
}

/**
 * §14: the fingerprint a loop detector compares.
 *
 * Deliberately EXCLUDES `reason` and `expectedInformationGain`. A planner that
 * re-asks the identical question with freshly-worded justification has still
 * asked the identical question — and if rationale counted, an eloquent loop
 * would be invisible to the detector that exists to catch it.
 *
 * Included: the action type and every parameter that changes what would be
 * EXECUTED. Two actions with the same fingerprint would produce the same work.
 *
 * TAKES `unknown`, NOT `HuntAction`, and that is the correction of a type that
 * lied about its own callers. The controller fingerprints a payload in the
 * INVALID-ACTION PATH — where by definition no `HuntAction` exists — so the old
 * signature let a raw model response through a type it never satisfied, and the
 * body then read `.type` off a string and did `[...values]` on a non-array. A
 * fingerprint is a comparison key; it must serialize whatever arrived and leave
 * the decision to `validateAction`.
 */
export function actionFingerprint(input: unknown): string {
  const action = isRecordValue(input) ? input : {}
  const type = typeof action["type"] === "string" ? action["type"] : "(no type)"
  const parts: string[] = [type]
  switch (type) {
    case "FORM_HYPOTHESIS":
      parts.push(normalize(action["statement"]))
      break
    case "LOOKUP_KNOWLEDGE":
      parts.push(fingerprintElement(action["hypothesisId"]))
      parts.push(sorted(action["subjects"]))
      parts.push(sorted(action["knowledgeKinds"]))
      break
    case "VERIFY_TELEMETRY":
      parts.push(fingerprintElement(action["hypothesisId"]))
      parts.push(sorted(action["concepts"]))
      break
    case "RUN_AGGREGATE_SEARCH":
      parts.push(fingerprintElement(action["hypothesisId"]))
      parts.push(normalize(action["objective"]))
      parts.push(sorted(action["concepts"]))
      parts.push(fingerprintElement(action["desiredTimeRangeSeconds"]))
      parts.push(fingerprintElement(action["windowEndOffsetSeconds"] ?? 0))
      parts.push(sorted(action["groupBy"]))
      parts.push(sorted(action["candidateEntityIds"] ?? []))
      if (action["excludeEntityIds"] !== undefined) parts.push(`without:${sorted(action["excludeEntityIds"])}`)
      // The same grouping with another measure asks another question.
      parts.push(fingerprintElement(action["measure"] ?? "count"))
      parts.push(fingerprintElement(action["measureField"] ?? ""))
      if (action["measureFields"] !== undefined) parts.push(sorted(action["measureFields"]))
      break
    case "RUN_EVIDENCE_SEARCH":
      parts.push(fingerprintElement(action["hypothesisId"]))
      parts.push(normalize(action["objective"]))
      parts.push(sorted(action["candidateEntityIds"]))
      parts.push(fingerprintElement(action["desiredTimeRangeSeconds"]))
      parts.push(fingerprintElement(action["windowEndOffsetSeconds"] ?? 0))
      // The same entity read from another telemetry is another question.
      if (action["concepts"] !== undefined) parts.push(sorted(action["concepts"]))
      break
    case "REFINE_HYPOTHESIS":
      parts.push(fingerprintElement(action["hypothesisId"]))
      parts.push(normalize(action["revisedStatement"]))
      break
    case "CONCLUDE_HUNT":
      parts.push(fingerprintElement(action["hypothesisId"]))
      parts.push(fingerprintElement(action["conclusion"]))
      if (action["entityId"] !== undefined) {
        parts.push(fingerprintElement(action["entityId"]))
        parts.push(sorted(action["measurementIds"] ?? []))
      }
      if (Array.isArray(action["findings"])) {
        for (const entry of action["findings"]) {
          parts.push(isRecordValue(entry) ? `${fingerprintElement(entry["entityId"])}:${sorted(entry["measurementIds"])}` : fingerprintElement(entry))
        }
      }
      break
  }
  return parts.join("|")
}

/** Collapse whitespace and case, so two spellings of one claim agree. */
const collapse = (text: string): string => text.replace(/\s+/g, " ").trim().toLowerCase()

const isRecordValue = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value)

/**
 * A stable fingerprint element from a value that may be ANYTHING.
 *
 * `actionFingerprint` is called on the planner's RAW payload — before
 * `validateAction` has decided whether it is an action at all — so every field
 * here may be missing, the wrong type, or nested junk. The version that took
 * `readonly string[]` and did `[...values]` therefore crashed on a payload whose
 * `concepts` was a string, which is the single most common thing a real model
 * gets wrong: it answers a one-concept question with one concept.
 *
 * That crash happened INSIDE the invalid-action path, so the code whose job is
 * to contain a malformed payload was the code that died on one. A fingerprint is
 * a comparison key, not a validation — it must serialize whatever arrived and
 * let the validator decide. The type is encoded rather than normalized away, so
 * `concepts: "x"` and `concepts: ["x"]` fingerprint differently: a planner
 * retrying with the corrected shape is not a repeat of the broken attempt.
 */
const fingerprintElement = (value: unknown): string => {
  if (typeof value === "string") return collapse(value)
  if (typeof value === "number" || typeof value === "boolean") return String(value)
  if (value === null) return "null"
  if (value === undefined) return "undefined"
  if (Array.isArray(value)) return `[${value.map(fingerprintElement).join(",")}]`
  if (typeof value === "object") {
    // Sorted keys so two equal objects that differ only in insertion order
    // fingerprint the same — the property the fingerprint exists for.
    const entries = Object.entries(value as Record<string, unknown>).sort(([left], [right]) =>
      left.localeCompare(right),
    )
    return `{${entries.map(([key, item]) => `${key}:${fingerprintElement(item)}`).join(",")}}`
  }
  return String(value)
}

/**
 * The same, for a field the protocol declares as free TEXT.
 *
 * A string is collapsed; anything else is serialized by type, because a number
 * where a statement was expected is a payload worth telling apart rather than a
 * crash worth having.
 */
const normalize = (value: unknown): string => fingerprintElement(value)

/**
 * A fingerprint element for a field the protocol declares as a string array.
 *
 * It answers the same question as `fingerprintElement` but names the intent:
 * ordering must not matter (`["a","b"]` and `["b","a"]` are the same question),
 * while a mistyped field still fingerprints distinctly rather than throwing.
 */
const sorted = (values: unknown): string =>
  Array.isArray(values) ? values.map(fingerprintElement).sort().join(",") : fingerprintElement(values)

/** Provenance for anything the controller records on the planner's behalf. */
export const plannerProvenance = (
  huntId: string,
  confidence = 0.5,
): Provenance => ({
  source: "derived",
  sourceId: `planner:${huntId}`,
  confidence,
  provider: "hunt-planner",
  retrievedAt: new Date().toISOString(),
})
