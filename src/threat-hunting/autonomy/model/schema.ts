/**
 * The JSON Schema of the one action a planner may return this turn.
 *
 * Derived by code from the planner state: it lists only the action types
 * allowed now and only ids that exist, so a server with constrained decoding
 * cannot return anything else. It carries no instruction text. The strict
 * decoder and the validator still run on every reply.
 */

import type { JsonValue } from "../../../types/json.ts"
import type { PlannerHuntState } from "../planner-state.ts"
import { allowedFieldsFor } from "./decode.ts"

export type StructuredOutputMode = "off" | "json_object" | "json_schema"

export function parseStructuredOutputMode(value: string | undefined): StructuredOutputMode {
  if (value === undefined || value === "" || value === "off") return "off"
  if (value === "json_object" || value === "json_schema") return value
  throw new Error("MODEL_STRUCTURED_OUTPUT must be off, json_object or json_schema")
}

const DEFAULT_WINDOW_MAX_SECONDS = 604_800

const REQUIRED: Readonly<Record<string, readonly string[]>> = {
  FORM_HYPOTHESIS: ["type", "reason", "statement", "observables", "alternativeExplanations"],
  LOOKUP_KNOWLEDGE: ["type", "reason", "hypothesisId", "subjects", "knowledgeKinds"],
  VERIFY_TELEMETRY: ["type", "reason", "hypothesisId", "concepts"],
  RUN_AGGREGATE_SEARCH: [
    "type",
    "reason",
    "hypothesisId",
    "objective",
    "concepts",
    "desiredTimeRangeSeconds",
    "groupBy",
  ],
  RUN_EVIDENCE_SEARCH: [
    "type",
    "reason",
    "hypothesisId",
    "objective",
    "candidateEntityIds",
    "desiredTimeRangeSeconds",
    "maxSamplesRequested",
  ],
  REFINE_HYPOTHESIS: ["type", "reason", "hypothesisId", "revisedStatement"],
  CONCLUDE_HUNT: ["type", "reason", "hypothesisId", "conclusion"],
}

function distinct(values: Iterable<string>): string[] {
  return [...new Set(values)]
}

/** An enum is never empty: with nothing to list, any string is allowed. */
function enumOrString(values: readonly string[]): JsonValue {
  return values.length === 0 ? { type: "string" } : { enum: [...values] }
}

function conceptSchema(state: PlannerHuntState): JsonValue {
  return enumOrString(
    distinct([
      ...state.currentHypotheses.flatMap((hypothesis) => hypothesis.requiredTelemetry),
      ...state.mappings.map((mapping) => mapping.concept),
    ]),
  )
}

function usableFieldSchema(state: PlannerHuntState): JsonValue {
  return enumOrString(
    distinct(
      state.mappings.filter((mapping) => mapping.executable).flatMap((mapping) => mapping.usableFields),
    ),
  )
}

const NON_EMPTY_STRING: JsonValue = { type: "string", minLength: 1 }
const NON_EMPTY_STRINGS: JsonValue = { type: "array", items: { type: "string" }, minItems: 1 }

/** The schema of one field of one action type. Throws for a field it does not know. */
export function fieldSchema(field: string, actionType: string, state: PlannerHuntState): JsonValue {
  switch (field) {
    case "type":
      return { const: actionType }
    case "reason":
    case "statement":
    case "objective":
    case "revisedStatement":
      return NON_EMPTY_STRING
    case "expectedInformationGain":
      return { type: "string" }
    case "uncertainty":
      return { type: "number", minimum: 0, maximum: 1 }
    case "hypothesisId":
      return { enum: state.currentHypotheses.map((hypothesis) => hypothesis.id) }
    case "observables":
    case "alternativeExplanations":
    case "subjects":
      return NON_EMPTY_STRINGS
    case "revisedObservables":
      return { type: "array", items: { type: "string" } }
    case "knowledgeKinds":
      return {
        type: "array",
        items: { enum: ["telemetry", "fields", "guidelines", "detections", "data-models"] },
        minItems: 1,
      }
    case "concepts":
      return { type: "array", items: conceptSchema(state), minItems: 1 }
    case "groupBy":
      return { type: "array", items: usableFieldSchema(state) }
    case "desiredTimeRangeSeconds":
      return {
        type: "integer",
        minimum: 60,
        maximum: state.environment.searchWindowMaxSeconds ?? DEFAULT_WINDOW_MAX_SECONDS,
      }
    case "windowEndOffsetSeconds":
      return { type: "integer", minimum: 0 }
    case "candidateEntityIds":
      return {
        type: "array",
        items: { enum: state.evidence.candidateEntities.map((entity) => entity.id) },
        minItems: 1,
      }
    case "excludeEntityIds":
      return { type: "array", items: enumOrString(state.evidence.candidateEntities.map((entity) => entity.id)), minItems: 1 }
    case "questionIds":
      return { type: "array", items: enumOrString(state.evidence.questions.map((question) => question.id)), minItems: 1 }
    case "measure":
      return { enum: ["count", "distinct", "profile", "max-length", "describe", "rare"] }
    case "measureField":
      return usableFieldSchema(state)
    case "measureFields":
      return { type: "array", items: usableFieldSchema(state), minItems: 1 }
    case "maxSamplesRequested":
      return { type: "integer", minimum: 1, maximum: 10_000 }
    case "conclusion":
      return { enum: ["supported", "refuted", "inconclusive", "insufficient-environment"] }
    case "entityId":
      return enumOrString(state.evidence.candidateEntities.map((entity) => entity.id))
    case "measurementIds":
      return { type: "array", items: enumOrString(state.evidence.searches.map((search) => search.id)), minItems: 1 }
    case "findings":
      return {
        type: "array",
        maxItems: 4,
        items: {
          type: "object",
          additionalProperties: false,
          properties: {
            entityId: enumOrString(state.evidence.candidateEntities.map((entity) => entity.id)),
            measurementIds: { type: "array", items: enumOrString(state.evidence.searches.map((search) => search.id)), minItems: 1 },
          },
          required: ["entityId", "measurementIds"],
        },
      }
    default:
      throw new Error(`no schema for action field "${field}"`)
  }
}

/** Longer lists are already in the state; repeating them would only add length. */
const MAX_LISTED_VALUES = 8

function describeValue(schema: JsonValue): string {
  if (typeof schema !== "object" || schema === null || Array.isArray(schema)) return ""
  if (Array.isArray(schema["enum"])) {
    return schema["enum"].length <= MAX_LISTED_VALUES ? `one of: ${schema["enum"].join(" | ")}` : ""
  }
  if (schema["type"] === "array") {
    const items = describeValue(schema["items"] ?? {})
    const most = typeof schema["maxItems"] === "number" ? `, at most ${schema["maxItems"]}` : ""
    return items === "" ? `array${most}` : `array${most}, each ${items}`
  }
  if (schema["type"] === "object" && typeof schema["properties"] === "object" && schema["properties"] !== null && !Array.isArray(schema["properties"])) {
    return `{ ${Object.keys(schema["properties"]).join(", ")} }`
  }
  if (schema["type"] === "integer" || schema["type"] === "number") {
    const { minimum, maximum } = schema
    if (typeof minimum === "number" && typeof maximum === "number") return `${minimum} to ${maximum}`
    return typeof minimum === "number" ? `at least ${minimum}` : ""
  }
  return ""
}

/**
 * One action type in a line of text: its fields, which are required (`*`),
 * and the values a closed field may take. Read from the same schemas, so the
 * text a model reads and the schema a server enforces cannot disagree.
 */
export function describeAction(type: string, state: PlannerHuntState): string {
  const required = new Set(REQUIRED[type] ?? [])
  const fields = allowedFieldsFor(type)
    .filter((name) => name !== "type")
    .map((name) => {
      const values = describeValue(fieldSchema(name, type, state))
      return `${name}${required.has(name) ? "*" : ""}${values === "" ? "" : ` (${values})`}`
    })
  return `${type}: ${fields.join(", ")}`
}

export function actionJsonSchema(state: PlannerHuntState): JsonValue {
  const noEntities = state.evidence.candidateEntities.length === 0
  const satisfiable = (type: string): boolean => {
    const required = REQUIRED[type] ?? []
    // An id enum with nothing in it can match no reply, and a strict server
    // refuses the empty enum itself, so that alternative is not offered.
    if (required.includes("hypothesisId") && state.currentHypotheses.length === 0) return false
    return !(required.includes("candidateEntityIds") && noEntities)
  }
  return {
    anyOf: state.allowedNextActions.filter(satisfiable).map((type) => {
      const properties: Record<string, JsonValue> = {}
      for (const name of allowedFieldsFor(type)) {
        // An optional entity filter with nothing to name is left out, not emptied.
        if ((name === "candidateEntityIds" || name === "excludeEntityIds") && noEntities && type === "RUN_AGGREGATE_SEARCH") continue
        if (name === "questionIds" && state.evidence.questions.length === 0) continue
        // Likewise a conclusion cannot name an entity before any was measured.
        if ((name === "entityId" || name === "measurementIds" || name === "findings") && (noEntities || state.evidence.searches.length === 0)) continue
        properties[name] = fieldSchema(name, type, state)
      }
      return {
        type: "object",
        additionalProperties: false,
        properties,
        required: [...(REQUIRED[type] ?? ["type", "reason"])],
      }
    }),
  }
}
