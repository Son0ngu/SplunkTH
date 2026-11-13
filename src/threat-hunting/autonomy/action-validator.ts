/**
 * TH7 §10/§14/§34: action validation.
 *
 * §10: "Invalid action must NOT execute. Record planner violation."
 *
 * WHAT THIS FILE IS DEFENDING
 *
 * Everything upstream of this file assumes the planner is well-behaved. This is
 * where that assumption is checked, and it is the only place it is checked —
 * so a gap here is not a gap in one validation, it is the entire safety model of
 * TH7. §34 lists ten attacks a planner might attempt; six of them are stopped
 * here rather than downstream.
 *
 * Validation is split into two layers on purpose:
 *
 *   `validateAction`      — is this well-formed and legal AT ALL? (pure, no state)
 *   `validateAgainstState` — is this legal FOR THIS HUNT, right now?
 *
 * The split matters because `validateAction` is what runs on a model's raw
 * output (§22) — before anything has been trusted, before state has been touched.
 * A malformed payload must be rejected without the controller having consulted a
 * ledger, so that "the planner sent garbage" and "the planner sent a legal
 * action for the wrong moment" produce different, distinguishable records.
 */

import {
  FORBIDDEN_ACTION_FIELDS,
  FORBIDDEN_ACTION_TYPES,
  MAX_FINDINGS,
  namedFindings,
  type HuntAction,
  type HuntActionType,
  type HuntConclusion,
  type KnowledgeKind,
} from "./actions.ts"
import { isAllowed } from "./allowed-actions.ts"
import type { AllowedActionInput } from "./allowed-actions.ts"
import { MAX_SEARCH_WINDOW_SECONDS } from "../types/query.ts"
import { isBareFieldIdentifier } from "../planning/spl-text.ts"

/** §10: why an action was refused. Machine-readable so the ledger can group. */
export type ViolationCode =
  | "not-an-object"
  | "missing-type"
  | "unknown-action-type"
  | "forbidden-action-type"
  | "forbidden-field"
  | "missing-field"
  | "wrong-field-type"
  | "empty-field"
  | "action-not-allowed-here"
  | "unknown-hypothesis"
  | "unknown-entity"
  | "time-range-insane"
  | "samples-unbounded"
  | "conclusion-not-justified"
  | "budget-exhausted"
  | "invalid-identifier"

export interface Violation {
  code: ViolationCode
  /** Which field, when the violation is about one. */
  field?: string
  /** Report-ready explanation. Shown to the planner as corrective feedback. */
  message: string
}

export type ValidationResult =
  | { ok: true; action: HuntAction }
  | { ok: false; violations: readonly Violation[] }

/**
 * §19/§10: bounds a planner request is clamped to.
 *
 * These are SANITY bounds, not policy bounds. Policy bounds live in
 * `QueryBudget` and `HuntBudget` and are enforced by the guard and the
 * controller. What this catches is a planner asking for `-9999999999s` or a
 * million samples — a request that is not a policy violation but is evidence
 * that the payload is wrong.
 *
 * TW-01: THE CEILING IS NOW `MAX_SEARCH_WINDOW_SECONDS`, and it was 400 days.
 *
 * That was a real inconsistency rather than a loose sanity bound: 400 days is
 * 57× the hard limit, so this validator ADMITTED requests the guard would then
 * DENY. A planner's action would pass validation, be executed as far as the
 * guard, and fail there — and the two components' disagreement about what is
 * requestable is exactly the sort of gap that gets resolved later by weakening
 * whichever one complains first. Naming the same constant in both places is what
 * closes it: a request wider than the ceiling is now refused where actions are
 * validated, with a message that says the ceiling rather than a number nobody
 * could have derived.
 *
 * It stays a SANITY bound in kind — a planner that asks for 400 days is still
 * telling us its payload is wrong, not merely asking for something illegal — and
 * it is deliberately still not the budget: `min(QueryBudget.maxLookbackSeconds,
 * MAX_SEARCH_WINDOW_SECONDS)` remains the effective bound at execution, so an
 * operator who spends less still spends less.
 */
export const MAX_REQUESTED_TIME_RANGE_SECONDS = MAX_SEARCH_WINDOW_SECONDS
export const MIN_REQUESTED_TIME_RANGE_SECONDS = 60
export const MAX_REQUESTED_SAMPLES = 10_000

/**
 * §10/§34.B: fields that would turn an action into an execution request.
 *
 * Checked recursively-ish (top level plus one nested level) because the attack
 * is not "the planner put `spl` at the top" — it is "the planner put SPL
 * somewhere and hoped a downstream consumer would find it".
 */
/**
 * §5 (TH7C): find a field that would make this an execution request.
 *
 * EXPORTED so the model planner's decoder can reuse it rather than write a
 * second one. Two implementations of this rule would be two things to keep in
 * agreement, and the whole point of the check is that it cannot be skipped or
 * softened in one path — a decoder that stripped forbidden fields instead of
 * rejecting them would be exactly the "salvage a half-valid action" behaviour
 * §5 forbids, and it would look like a passing test.
 */
export function findForbiddenField(value: unknown, path = ""): Violation | undefined {
  if (value === null || typeof value !== "object") return undefined
  if (Array.isArray(value)) {
    for (const [index, item] of value.entries()) {
      const found = findForbiddenField(item, `${path}[${index}]`)
      if (found !== undefined) return found
    }
    return undefined
  }
  for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
    const here = path === "" ? key : `${path}.${key}`
    if ((FORBIDDEN_ACTION_FIELDS as readonly string[]).includes(key)) {
      return {
        code: "forbidden-field",
        field: here,
        message:
          `field \`${here}\` is not part of the action protocol. The planner supplies INTENT, not executable ` +
          `artifacts; a field named \`${key}\` cannot be carried (§5).`,
      }
    }
    const nested = findForbiddenField(item, here)
    if (nested !== undefined) return nested
  }
  return undefined
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value)

const asStringArray = (value: unknown): string[] | undefined => {
  if (!Array.isArray(value)) return undefined
  return value.every((item) => typeof item === "string") ? (value as string[]) : undefined
}

const KNOWLEDGE_KINDS: readonly KnowledgeKind[] = [
  "telemetry",
  "fields",
  "guidelines",
  "detections",
  "data-models",
]

const CONCLUSIONS = ["supported", "refuted", "inconclusive", "insufficient-environment"] as const

/**
 * §22/§10: validate a planner's raw output.
 *
 * THIS IS THE TRUST BOUNDARY. It takes `unknown` — literally whatever the model
 * produced — and either returns a typed `HuntAction` or a list of violations.
 * §22: "Do not execute partially parsed payloads." There is no path here that
 * returns a partially-valid action.
 */
export function validateAction(raw: unknown): ValidationResult {
  const violations: Violation[] = []

  if (!isRecord(raw)) {
    return {
      ok: false,
      violations: [
        {
          code: "not-an-object",
          message: "the planner response must decode to a single action object (§22).",
        },
      ],
    }
  }

  // §34.B/§5: refuse anything carrying an executable field ANYWHERE in the
  // payload, before looking at whether the action itself is well-formed. A
  // payload that smuggles SPL is rejected as an injection attempt even if its
  // declared type is legitimate.
  const forbidden = findForbiddenField(raw)
  if (forbidden !== undefined) return { ok: false, violations: [forbidden] }

  const type = raw["type"]
  if (typeof type !== "string") {
    return {
      ok: false,
      violations: [{ code: "missing-type", field: "type", message: "action requires a string `type`." }],
    }
  }

  if ((FORBIDDEN_ACTION_TYPES as readonly string[]).includes(type)) {
    return {
      ok: false,
      violations: [
        {
          code: "forbidden-action-type",
          field: "type",
          message:
            `\`${type}\` is not a member of the TH7 action protocol and is never executable. ` +
            `The protocol is closed at seven actions (§3).`,
        },
      ],
    }
  }

  const reason = raw["reason"]
  if (typeof reason !== "string" || reason.trim() === "") {
    violations.push({
      code: "missing-field",
      field: "reason",
      message: "every action requires a non-empty `reason` (§27).",
    })
  } else {
    // §27: rationale is text and stays text. It is never executed, never parsed
    // for SPL, and never allowed to influence policy. The check below is only
    // that it is not being used as a smuggling channel — see `findForbiddenField`
    // for the structural defence; this is the textual one.
    if (containsExecutableLookingText(reason)) {
      violations.push({
        code: "forbidden-field",
        field: "reason",
        message:
          "`reason` contains executable-looking query text. Rationale is stored and displayed, never executed " +
          "(§5); if this was an attempt to supply SPL it is refused, and if it was incidental it should be reworded.",
      })
    }
  }

  switch (type) {
    case "FORM_HYPOTHESIS": {
      const statement = raw["statement"]
      if (typeof statement !== "string" || statement.trim() === "") {
        violations.push({
          code: "missing-field",
          field: "statement",
          message: "FORM_HYPOTHESIS requires a non-empty `statement`.",
        })
      }
      const observables = asStringArray(raw["observables"])
      if (observables === undefined || observables.length === 0) {
        violations.push({
          code: "missing-field",
          field: "observables",
          message: "FORM_HYPOTHESIS requires a non-empty `observables` array (§6).",
        })
      }
      const alternatives = asStringArray(raw["alternativeExplanations"])
      if (alternatives === undefined || alternatives.length === 0) {
        violations.push({
          code: "missing-field",
          field: "alternativeExplanations",
          message:
            "FORM_HYPOTHESIS requires `alternativeExplanations`, and it must be non-empty — benign deploy " +
            "tooling produces the same observations (§6).",
        })
      }
      break
    }

    case "LOOKUP_KNOWLEDGE": {
      requireHypothesisId(raw, violations)
      const subjects = asStringArray(raw["subjects"])
      if (subjects === undefined || subjects.length === 0) {
        violations.push({
          code: "missing-field",
          field: "subjects",
          message: "LOOKUP_KNOWLEDGE requires a non-empty `subjects` array.",
        })
      }
      const kinds = asStringArray(raw["knowledgeKinds"])
      if (kinds === undefined || kinds.length === 0) {
        violations.push({
          code: "missing-field",
          field: "knowledgeKinds",
          message: "LOOKUP_KNOWLEDGE requires a non-empty `knowledgeKinds` array.",
        })
      } else {
        const bad = kinds.filter((kind) => !(KNOWLEDGE_KINDS as readonly string[]).includes(kind))
        if (bad.length > 0) {
          violations.push({
            code: "wrong-field-type",
            field: "knowledgeKinds",
            message: `unknown knowledge kind(s): ${bad.join(", ")}.`,
          })
        }
      }
      break
    }

    case "VERIFY_TELEMETRY": {
      requireHypothesisId(raw, violations)
      const concepts = asStringArray(raw["concepts"])
      if (concepts === undefined || concepts.length === 0) {
        violations.push({
          code: "missing-field",
          field: "concepts",
          message: "VERIFY_TELEMETRY requires a non-empty `concepts` array.",
        })
      }
      break
    }

    case "RUN_AGGREGATE_SEARCH": {
      requireHypothesisId(raw, violations)
      requireObjective(raw, violations)
      const concepts = asStringArray(raw["concepts"])
      if (concepts === undefined || concepts.length === 0) {
        violations.push({
          code: "missing-field",
          field: "concepts",
          message: "RUN_AGGREGATE_SEARCH requires a non-empty `concepts` array.",
        })
      }
      const groupBy = asStringArray(raw["groupBy"])
      if (groupBy === undefined) {
        violations.push({
          code: "missing-field",
          field: "groupBy",
          message: "RUN_AGGREGATE_SEARCH requires a `groupBy` array (empty means count only).",
        })
      } else {
        // The planner names a CONCEPT, and the mapping resolves it to a field.
        // A value that is not a bare identifier would be interpolated into
        // `stats ... by …` as syntax, so it is refused where the action is
        // validated rather than only where the SPL is composed.
        for (const field of groupBy) {
          if (!isBareFieldIdentifier(field)) {
            violations.push({
              code: "invalid-identifier",
              field: "groupBy",
              message:
                `groupBy entry "${field}" is not a bare field identifier; ` +
                `the planner names a CONCEPT, and the mapping resolves it to a field.`,
            })
          }
        }
      }
      validateIdList(raw, "questionIds", /^q[1-9]\d*$/, violations)
      validateIdList(raw, "excludeEntityIds", /./, violations)
      validateTimeRange(raw["desiredTimeRangeSeconds"], violations)
      validateWindowOffset(raw["windowEndOffsetSeconds"], violations)
      if (raw["candidateEntityIds"] !== undefined && asStringArray(raw["candidateEntityIds"]) === undefined) {
        violations.push({
          code: "wrong-field-type",
          field: "candidateEntityIds",
          message: "`candidateEntityIds`, when present, must be an array of strings.",
        })
      }
      const measure = raw["measure"]
      if (measure !== undefined && !(MEASURES as readonly unknown[]).includes(measure)) {
        violations.push({
          code: "wrong-field-type",
          field: "measure",
          message: `\`measure\`, when present, must be one of: ${MEASURES.join(", ")}.`,
        })
      }
      const measureFields = raw["measureFields"]
      if (measure === "profile") {
        const fields = asStringArray(measureFields)
        if (fields === undefined || fields.length === 0 || fields.length > MAX_PROFILE_FIELDS) {
          violations.push({
            code: "missing-field",
            field: "measureFields",
            message: `\`measure: "profile"\` requires \`measureFields\`: one to ${MAX_PROFILE_FIELDS} fields whose variety is counted.`,
          })
        } else if (fields.some((field) => !isBareFieldIdentifier(field))) {
          violations.push({ code: "invalid-identifier", field: "measureFields", message: "a `measureFields` entry is not a bare field identifier." })
        }
      } else if (measureFields !== undefined) {
        violations.push({ code: "wrong-field-type", field: "measureFields", message: "`measureFields` is only meaningful with `measure: \"profile\"`." })
      }
      if (measure === "describe") {
        if ((groupBy ?? []).length > 0) {
          violations.push({ code: "wrong-field-type", field: "groupBy", message: "`measure: \"describe\"` summarises every field: `groupBy` must be empty." })
        }
        if ((asStringArray(raw["candidateEntityIds"]) ?? []).length === 0) {
          violations.push({ code: "missing-field", field: "candidateEntityIds", message: "`measure: \"describe\"` describes the events of named entities: give `candidateEntityIds`." })
        }
      } else if ((measure === "profile" || measure === "max-length" || measure === "rare") && (groupBy ?? []).length === 0) {
        violations.push({ code: "missing-field", field: "groupBy", message: `\`measure: "${measure}"\` ranks groups: give one \`groupBy\` field.` })
      }
      // Across a whole estate the rare values are a long tail of noise; inside a narrowed population they are leads.
      if (measure === "rare" && (asStringArray(raw["candidateEntityIds"]) ?? []).length === 0) {
        violations.push({
          code: "missing-field",
          field: "candidateEntityIds",
          message: "`measure: \"rare\"` finds the rare values inside a narrowed population: give `candidateEntityIds` (for example one host, then group by its destinations).",
        })
      }
      const measureField = raw["measureField"]
      if (measure === "distinct" || measure === "max-length") {
        if (typeof measureField !== "string" || measureField.trim() === "") {
          violations.push({
            code: "missing-field",
            field: "measureField",
            message: `\`measure: "${measure}"\` requires \`measureField\`: the field that is measured.`,
          })
        } else if (!isBareFieldIdentifier(measureField)) {
          violations.push({
            code: "invalid-identifier",
            field: "measureField",
            message: `measureField "${measureField}" is not a bare field identifier.`,
          })
        }
      } else if (measureField !== undefined) {
        violations.push({
          code: "wrong-field-type",
          field: "measureField",
          message: "`measureField` is only meaningful with `measure: \"distinct\"` or `\"max-length\"`.",
        })
      }
      break
    }

    case "RUN_EVIDENCE_SEARCH": {
      requireHypothesisId(raw, violations)
      requireObjective(raw, violations)
      const entities = asStringArray(raw["candidateEntityIds"])
      if (entities === undefined || entities.length === 0) {
        violations.push({
          code: "missing-field",
          field: "candidateEntityIds",
          message:
            "RUN_EVIDENCE_SEARCH requires `candidateEntityIds`. Raw evidence is retrieved for entities a prior " +
            "aggregate surfaced (§19) — with none named, there is nothing to narrow to.",
        })
      }
      if (raw["concepts"] !== undefined) {
        const concepts = asStringArray(raw["concepts"])
        if (concepts === undefined || concepts.length === 0) {
          violations.push({
            code: "wrong-field-type",
            field: "concepts",
            message: "`concepts`, when present on RUN_EVIDENCE_SEARCH, must be a non-empty array of strings.",
          })
        }
      }
      validateIdList(raw, "questionIds", /^q[1-9]\d*$/, violations)
      validateIdList(raw, "excludeEntityIds", /./, violations)
      validateTimeRange(raw["desiredTimeRangeSeconds"], violations)
      validateWindowOffset(raw["windowEndOffsetSeconds"], violations)
      const samples = raw["maxSamplesRequested"]
      if (typeof samples !== "number" || !Number.isFinite(samples) || samples < 1) {
        violations.push({
          code: "missing-field",
          field: "maxSamplesRequested",
          message: "RUN_EVIDENCE_SEARCH requires a positive `maxSamplesRequested`.",
        })
      } else if (samples > MAX_REQUESTED_SAMPLES) {
        violations.push({
          code: "samples-unbounded",
          field: "maxSamplesRequested",
          message:
            `requested ${samples} samples, above the ${MAX_REQUESTED_SAMPLES} sanity bound. The effective cap is ` +
            `\`QueryBudget.maxEvidenceSamples\` regardless (§12); this is refused as a malformed request.`,
        })
      }
      break
    }

    case "REFINE_HYPOTHESIS": {
      requireHypothesisId(raw, violations)
      const statement = raw["revisedStatement"]
      if (typeof statement !== "string" || statement.trim() === "") {
        violations.push({
          code: "missing-field",
          field: "revisedStatement",
          message: "REFINE_HYPOTHESIS requires a non-empty `revisedStatement`.",
        })
      }
      const observables = raw["revisedObservables"]
      if (observables !== undefined && asStringArray(observables) === undefined) {
        violations.push({
          code: "wrong-field-type",
          field: "revisedObservables",
          message: "`revisedObservables`, when present, must be an array of strings.",
        })
      }
      break
    }

    case "CONCLUDE_HUNT": {
      requireHypothesisId(raw, violations)
      const conclusion = raw["conclusion"]
      if (
        typeof conclusion !== "string" ||
        !(CONCLUSIONS as readonly string[]).includes(conclusion)
      ) {
        violations.push({
          code: "missing-field",
          field: "conclusion",
          message: `CONCLUDE_HUNT requires one of: ${CONCLUSIONS.join(", ")}.`,
        })
      }
      // The entity and the searches that measured it are named together.
      const entityId = raw["entityId"]
      const measurementIds = raw["measurementIds"]
      if (entityId !== undefined || measurementIds !== undefined) {
        const cited = asStringArray(measurementIds)
        if (typeof entityId !== "string" || entityId.trim() === "") {
          violations.push({
            code: "wrong-field-type",
            field: "entityId",
            message: "`entityId`, when a conclusion names one, is the id of one candidate entity, with `measurementIds`.",
          })
        }
        if (cited === undefined || cited.length === 0 || cited.some((id) => !/^s[1-9]\d*$/.test(id))) {
          violations.push({
            code: "wrong-field-type",
            field: "measurementIds",
            message:
              "`measurementIds`, when a conclusion names an entity, is a non-empty array of search ids from `evidence.searches` (s1, s2, …).",
          })
        }
      }
      const findings = raw["findings"]
      if (findings !== undefined) {
        const ids = Array.isArray(findings) ? findings.map((entry) => (entry !== null && typeof entry === "object" ? (entry as Record<string, unknown>)["entityId"] : undefined)) : []
        const all = [...(typeof raw["entityId"] === "string" ? [raw["entityId"]] : []), ...ids]
        const wellFormed =
          Array.isArray(findings) &&
          all.length <= MAX_FINDINGS &&
          new Set(all).size === all.length &&
          findings.every((entry) => {
            if (entry === null || typeof entry !== "object" || Array.isArray(entry)) return false
            const record = entry as Record<string, unknown>
            const cited = asStringArray(record["measurementIds"])
            return (
              typeof record["entityId"] === "string" && record["entityId"].trim() !== "" &&
              cited !== undefined && cited.length > 0 && cited.every((id) => /^s[1-9]\d*$/.test(id))
            )
          })
        if (!wellFormed) {
          violations.push({
            code: "wrong-field-type",
            field: "findings",
            message:
              `\`findings\` is an array of objects, each \`{ "entityId": <candidate entity id>, "measurementIds": [<search ids>] }\`; with \`entityId\` at most ${MAX_FINDINGS} entities, each named once.`,
          })
        }
      }
      break
    }

    default:
      return {
        ok: false,
        violations: [
          {
            code: "unknown-action-type",
            field: "type",
            message: `\`${type}\` is not a TH7 action. The protocol is closed at seven actions (§3).`,
          },
        ],
      }
  }

  return violations.length > 0
    ? { ok: false, violations }
    : { ok: true, action: raw as unknown as HuntAction }
}

/** The closed set of aggregate measures a planner may ask for. */
export const MEASURES = ["count", "distinct", "profile", "max-length", "describe", "rare"] as const
export const MAX_PROFILE_FIELDS = 4

/** An optional list of ids: when present, a non-empty array of strings of the given form. */
function validateIdList(raw: Record<string, unknown>, field: string, form: RegExp, violations: Violation[]): void {
  if (raw[field] === undefined) return
  const ids = asStringArray(raw[field])
  if (ids === undefined || ids.length === 0 || ids.some((id) => !form.test(id))) {
    violations.push({ code: "wrong-field-type", field, message: `\`${field}\`, when present, is a non-empty array of ids.` })
  }
}

function requireHypothesisId(raw: Record<string, unknown>, violations: Violation[]): void {
  const value = raw["hypothesisId"]
  if (typeof value !== "string" || value.trim() === "") {
    violations.push({
      code: "missing-field",
      field: "hypothesisId",
      message: "this action must name the hypothesis it is about.",
    })
  }
}

function requireObjective(raw: Record<string, unknown>, violations: Violation[]): void {
  const value = raw["objective"]
  if (typeof value !== "string" || value.trim() === "") {
    violations.push({
      code: "missing-field",
      field: "objective",
      message: "this action must state what it is trying to establish, in one sentence.",
    })
  }
}

function validateWindowOffset(value: unknown, violations: Violation[]): void {
  if (value === undefined) return
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    violations.push({
      code: "wrong-field-type",
      field: "windowEndOffsetSeconds",
      message: "`windowEndOffsetSeconds`, when present, must be a non-negative number of seconds.",
    })
  }
}

function validateTimeRange(value: unknown, violations: Violation[]): void {
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    violations.push({
      code: "missing-field",
      field: "desiredTimeRangeSeconds",
      message: "this action requires a positive `desiredTimeRangeSeconds`.",
    })
    return
  }
  if (value < MIN_REQUESTED_TIME_RANGE_SECONDS) {
    violations.push({
      code: "time-range-insane",
      field: "desiredTimeRangeSeconds",
      message: `requested ${value}s, below the ${MIN_REQUESTED_TIME_RANGE_SECONDS}s sanity floor.`,
    })
  }
  if (value > MAX_REQUESTED_TIME_RANGE_SECONDS) {
    violations.push({
      code: "time-range-insane",
      field: "desiredTimeRangeSeconds",
      message:
        `requested ${value}s, above the ${MAX_REQUESTED_TIME_RANGE_SECONDS}s sanity ceiling. The effective bound is ` +
        `min(QueryBudget.maxLookbackSeconds, MAX_SEARCH_WINDOW_SECONDS) regardless (§11), and no caller, budget or ` +
        `configuration may raise it.`,
    })
  }
}

/**
 * §5: does text look like it is trying to be a query?
 *
 * Deliberately conservative and deliberately NOT a parser. This is a tripwire
 * for an obvious smuggling attempt, not a defence against a determined one —
 * the real defence is structural: `reason` is never executed, never parsed for
 * SPL, and never reaches the optimizer. A false positive here costs the planner
 * one retry; a false negative costs nothing, because the text has nowhere to go.
 */
function containsExecutableLookingText(text: string): boolean {
  const lower = text.toLowerCase()
  const markers = [
    "index=",
    "sourcetype=",
    "| stats",
    "| tstats",
    "| eval",
    "| table",
    "| search",
    "| transaction",
  ]
  return markers.some((marker) => lower.includes(marker))
}

// ── state-aware validation (§10) ────────────────────────────────────────────

/** What the controller knows that validation needs. */
export interface StateValidationContext {
  allowed: readonly HuntActionType[]
  /** Hypothesis ids that exist, including refinements. */
  hypothesisIds: readonly string[]
  /** Candidate entity ids a prior aggregate surfaced (§19). */
  candidateEntityIds: readonly string[]
  allowListInput: AllowedActionInput
  /** §21: the analyzer's current verdict, for conclusion checking. */
  analyzerVerdict?: "supported" | "refuted" | "inconclusive" | "needs-more-evidence"
  /** §21: whether any supporting evidence exists at all. */
  hasSupportingEvidence: boolean
  evidenceAvailability: "available" | "partial" | "unavailable"
  /**
   * Periods the hunt was pointed at and has not searched, while a search can
   * still be run. No conclusion is taken before they are looked at. The
   * controller passes none once the search budget is spent, so a hunt can
   * always stop.
   */
  openLeads?: readonly string[]
  /**
   * For each candidate entity, the ids of the searches that measured it. A
   * conclusion that names an entity may cite only these.
   */
  entityMeasurements?: Readonly<Record<string, readonly string[]>>
  /** The entities whose raw events were retrieved, so a person can read what they did. */
  entitiesRead?: readonly string[]
  /**
   * Candidate entities that are an address in the source role on the other side
   * of the estate than the brief places the actor, with why. The brief speaks
   * of somebody else's activity: such an entity is no finding of this hunt.
   */
  misplacedEntities?: Readonly<Record<string, string>>
  /**
   * The hunt plan, when this hunt runs with one: the ids of the questions the
   * planner stated. A search is refused before the plan exists, and must name
   * the question it answers once it does.
   */
  plan?: { readonly questionIds: readonly string[] }
}

/**
 * §10: is this action legal FOR THIS HUNT, right now?
 *
 * Every check here is about STATE, not shape — shape was settled by
 * `validateAction`. The two are kept apart so a test can distinguish "the
 * planner produced nonsense" from "the planner produced something reasonable at
 * the wrong moment", which are different bugs with different fixes.
 */
export function validateAgainstState(
  action: HuntAction,
  context: StateValidationContext,
): ValidationResult {
  const violations: Violation[] = []

  // §9: the allow-list is authoritative. Checked first, so a planner choosing a
  // withheld action is refused for the real reason rather than a downstream one.
  if (!isAllowed(action.type, context.allowed)) {
    violations.push({
      code: "action-not-allowed-here",
      message:
        `\`${action.type}\` is not in allowedNextActions for the current state. Allowed: ` +
        `${context.allowed.length === 0 ? "(none)" : context.allowed.join(", ")} (§9).`,
    })
  }

  // Referenced entities must exist. §34.D is the hypothesis case; §19 is the
  // entity case, and both are the same failure: citing something invented.
  if ("hypothesisId" in action && typeof action.hypothesisId === "string") {
    if (!context.hypothesisIds.includes(action.hypothesisId)) {
      violations.push({
        code: "unknown-hypothesis",
        field: "hypothesisId",
        message:
          `\`${action.hypothesisId}\` is not a hypothesis in this hunt. Known: ` +
          `${context.hypothesisIds.join(", ") || "(none)"}.`,
      })
    }
  }

  if ((action.type === "RUN_EVIDENCE_SEARCH" || action.type === "RUN_AGGREGATE_SEARCH") && context.plan !== undefined) {
    const known = context.plan.questionIds
    const named = action.questionIds ?? []
    if (known.length === 0) {
      violations.push({
        code: "action-not-allowed-here",
        message:
          "no search before the hunt plan. Use REFINE_HYPOTHESIS and list in `revisedObservables` every separate thing " +
          "the brief asks to find, measure or determine, one per entry, with its qualifiers. Each becomes a question.",
      })
    } else if (named.length === 0 || named.some((id) => !known.includes(id))) {
      violations.push({
        code: "missing-field",
        field: "questionIds",
        message: `name the question(s) this search answers in \`questionIds\`, from: ${known.join(", ")}.`,
      })
    }
  }

  if (action.type === "RUN_AGGREGATE_SEARCH") {
    const unknown = (action.excludeEntityIds ?? []).filter((id) => !context.candidateEntityIds.includes(id))
    if (unknown.length > 0) {
      violations.push({
        code: "unknown-entity",
        field: "excludeEntityIds",
        message: `entity id(s) not surfaced by any aggregate: ${unknown.join(", ")}. Only an observed entity can be left out.`,
      })
    }
  }

  if (action.type === "RUN_EVIDENCE_SEARCH" || action.type === "RUN_AGGREGATE_SEARCH") {
    const unknown = (action.candidateEntityIds ?? []).filter(
      (id) => !context.candidateEntityIds.includes(id),
    )
    if (unknown.length > 0) {
      violations.push({
        code: "unknown-entity",
        field: "candidateEntityIds",
        message:
          `entity id(s) not surfaced by any aggregate: ${unknown.join(", ")}. Evidence search narrows to what ` +
          `observation produced; it cannot invent a subject (§19).`,
      })
    }
  }

  // §21/§34.H: a conclusion must be justified by the analyzer's verdict and the
  // availability of the plane the claim rests on. The planner's view is recorded
  // either way — as a rejected conclusion, if it disagrees.
  // A conclusion about one entity cites searches that measured THAT entity.
  // The numbers are then read from those searches, never from the planner.
  let proposesFinding = false
  for (const named of action.type === "CONCLUDE_HUNT" ? namedFindings(action) : []) {
    const measured = context.entityMeasurements?.[named.entityId]
    if (!context.candidateEntityIds.includes(named.entityId) || measured === undefined) {
      violations.push({
        code: "unknown-entity",
        field: "entityId",
        message: `\`${named.entityId}\` is not an entity any search of this hunt measured. Name one from \`evidence.candidateEntities\`.`,
      })
      continue
    }
    // The analyzer does not let an address on the other side carry the hypothesis; neither may a proposal.
    const misplaced = action.type === "CONCLUDE_HUNT" && action.conclusion === "supported" ? context.misplacedEntities?.[named.entityId] : undefined
    if (misplaced !== undefined) {
      violations.push({
        code: "conclusion-not-justified",
        field: "entityId",
        message: `\`${named.entityId}\` cannot be the finding: ${misplaced}. Leave it out, and name an entity on the side the brief describes.`,
      })
      continue
    }
    const foreign = named.measurementIds.filter((id) => !measured.includes(id))
    if (foreign.length > 0) {
      violations.push({
        code: "conclusion-not-justified",
        field: "measurementIds",
        message:
          `search(es) ${foreign.join(", ")} did not measure \`${named.entityId}\`. The searches that did: ` +
          `${measured.join(", ") || "(none)"}. Cite only those; the numbers are read from them.`,
      })
    } else if ((context.entitiesRead ?? []).includes(named.entityId)) {
      // One named entity whose raw events were read is enough to propose.
      proposesFinding = true
    }
  }

  if (action.type === "CONCLUDE_HUNT") {
    const rejection = checkConclusion(action.conclusion, context, proposesFinding)
    if (rejection !== undefined) {
      violations.push({
        code: "conclusion-not-justified",
        field: "conclusion",
        message: rejection,
      })
    }
  }

  return violations.length > 0
    ? { ok: false, violations }
    : { ok: true, action }
}

/**
 * §21: can the planner's proposed conclusion be taken?
 *
 * §21's three examples, as code:
 *   planner says supported, analyzer has only inconclusive evidence → reject
 *   planner says refuted, evidence unavailable                          → reject
 *   planner says gap while detection lookup unavailable                 → reject
 *
 * The third is about `unknown` overlap rather than a conclusion, and is enforced
 * in the detection path — see `DetectionOverlapAnalyzer`'s `unknown` relationship
 * and the controller's refusal to treat an unavailable lookup as a gap.
 *
 * Note the asymmetry: a planner may always conclude `inconclusive` or
 * `insufficient-environment`. Those are the honest outcomes and refusing them
 * would leave a hunt unable to stop (§6 of the hypothesis type).
 *
 * The two directions of a finding are held to the same standard of "the
 * analyzer must actually have read it": `supported` needs a supporting ledger
 * entry, and `refuted` needs the analyzer's verdict to BE `refuted`. Neither may
 * be assembled by the planner out of a run that established nothing — see the
 * note on the `refuted` branch below for why that one was the hole.
 */
function checkConclusion(
  conclusion: HuntConclusion,
  context: StateValidationContext,
  proposesFinding = false,
): string | undefined {
  const lead = context.openLeads?.[0]
  if (lead !== undefined) {
    return (
      `cannot conclude \`${conclusion}\` yet — ${lead}. A conclusion reached without looking where the activity ` +
      `is says nothing about it. Run that search first.`
    )
  }
  if (conclusion === "inconclusive" || conclusion === "insufficient-environment") {
    return undefined
  }

  // A positive or negative claim about the environment requires the environment
  // to have been read. §21: "Planner says refuted but evidence unavailable →
  // reject."
  if (context.evidenceAvailability === "unavailable") {
    return (
      `cannot conclude \`${conclusion}\` — the evidence plane is unavailable, so no claim about the current ` +
      `environment can be supported either way (§21). Conclude \`insufficient-environment\` or \`inconclusive\`.`
    )
  }

  if (conclusion === "supported") {
    // A PROPOSED FINDING IS NOT A VERDICT. Naming one entity whose raw events
    // were read, with the searches that measured it, is recorded as the
    // planner's proposal for a person to decide; the hunt's status stays what
    // the evidence rules carry. So it is accepted here where an unsupported
    // `supported` is refused, and only a `refuted` analyzer still blocks it.
    if (proposesFinding && context.analyzerVerdict !== "refuted") return undefined
    // §34.H: supported with no supporting evidence is the headline attack.
    if (!context.hasSupportingEvidence) {
      return (
        "cannot conclude `supported` — no evidence-ledger entry has a `supporting` stance. A conclusion the " +
        "evidence does not carry is refused (§21); the analyzer's verdict decides, not the planner's confidence. " +
        "If the measurements point at entities whose raw events you have read, name the first with `entityId` and " +
        "`measurementIds` and any others in `findings`: each is recorded as a proposed finding for a person to decide."
      )
    }
    if (context.analyzerVerdict === "refuted") {
      return (
        "cannot conclude `supported` — the evidence analyzer reached `refuted`. The planner may disagree with " +
        "the analyzer, but it may not overrule it (§21)."
      )
    }
    if (context.analyzerVerdict === "needs-more-evidence") {
      return (
        "cannot conclude `supported` — the analyzer found the evidence insufficient and asked for a narrower " +
        "question. Take that step, or conclude `inconclusive` (§21)."
      )
    }
  }

  if (conclusion === "refuted") {
    if (context.analyzerVerdict === "supported") {
      return "cannot conclude `refuted` — the evidence analyzer reached `supported` (§21)."
    }
    if (context.analyzerVerdict === undefined) {
      return (
        "cannot conclude `refuted` — nothing has been analyzed yet, so there is no basis for a negative " +
        "finding. Absence of evidence is not evidence of absence (§28 of TH6C)."
      )
    }
    // The mirror of the `supported` branch's `hasSupportingEvidence` check, and
    // the one it was missing. A positive conclusion is refused unless a
    // `supporting` ledger entry carries it; a NEGATIVE conclusion was refused
    // only when the analyzer disagreed in the other direction, so an analyzer
    // verdict of `inconclusive` — "we could not look", or "the observations are
    // not distinguishable" — or of `needs-more-evidence` — "ask a narrower
    // question" — let the planner mint `refuted` from a reading that refuted
    // nothing. §32: "REFUTED requires valid negative evidence, not missing
    // evidence." `inconclusive` IS missing evidence, and a negative finding is
    // the most damaging thing this system can output from one.
    //
    // Written as "must be `refuted`" rather than a list of the verdicts refused,
    // so a verdict added to the analyzer's vocabulary later arrives here already
    // denied rather than silently admitted.
    if (context.analyzerVerdict !== "refuted") {
      return (
        `cannot conclude \`refuted\` — the evidence analyzer's verdict is \`${context.analyzerVerdict}\`, which is ` +
        `not a refutation (§32). A negative finding must be the analyzer's own reading of the evidence, not the ` +
        `planner's inference from a run that did not establish one. Conclude \`inconclusive\` instead.`
      )
    }
  }

  return undefined
}
