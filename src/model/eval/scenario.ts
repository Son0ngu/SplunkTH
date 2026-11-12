/**
 * One evaluation scenario: a hunt brief and what a correct hunt arrives at.
 *
 * Scenario files are specific to a dataset by nature, so they live outside
 * `src/` (see `eval/scenarios/README.md`). This module only reads and checks
 * them.
 */

import type { ThreatInput } from "../../threat-hunting/types/threat.ts"

const VERDICTS = ["supported", "refuted", "inconclusive", "insufficient-environment"] as const
const KINDS = ["idea", "poc", "cve", "threat-intelligence", "existing-rule"] as const

export interface EvalScenario {
  readonly id: string
  readonly threat: ThreatInput
  readonly expect: {
    readonly verdict: (typeof VERDICTS)[number]
    /** An entity the hunt must have retrieved raw evidence for. */
    readonly entity?: { readonly field?: string; readonly value: string }
    /**
     * Values the hunt's finding may name: the finding is right when its entity
     * contains any of them, compared without case. For answers that can be
     * stated as a host, an address or a file alike.
     */
    readonly findingAnyOf?: readonly string[]
    readonly maxPlannerTurns?: number
  }
}

function record(value: unknown, field: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw new Error(`${field} must be an object`)
  return value as Record<string, unknown>
}

function text(value: unknown, field: string): string {
  if (typeof value !== "string" || value.trim() === "") throw new Error(`${field} must be a non-empty string`)
  return value
}

/** Throws an Error naming the offending field when `value` is not a scenario. */
export function parseScenario(value: unknown): EvalScenario {
  const scenario = record(value, "scenario")
  const threat = record(scenario["threat"], "scenario.threat")
  const expect = record(scenario["expect"], "scenario.expect")
  const kind = threat["kind"]
  if (typeof kind !== "string" || !(KINDS as readonly string[]).includes(kind)) {
    throw new Error(`scenario.threat.kind must be one of ${KINDS.join(", ")}`)
  }
  const verdict = expect["verdict"]
  if (typeof verdict !== "string" || !(VERDICTS as readonly string[]).includes(verdict)) {
    throw new Error(`scenario.expect.verdict must be one of ${VERDICTS.join(", ")}`)
  }
  let entity: { field?: string; value: string } | undefined
  if (expect["entity"] !== undefined) {
    const raw = record(expect["entity"], "scenario.expect.entity")
    entity = {
      value: text(raw["value"], "scenario.expect.entity.value"),
      ...(raw["field"] === undefined ? {} : { field: text(raw["field"], "scenario.expect.entity.field") }),
    }
  }
  const anyOf = expect["findingAnyOf"]
  if (anyOf !== undefined && (!Array.isArray(anyOf) || anyOf.length === 0 || anyOf.some((entry) => typeof entry !== "string" || entry.trim() === ""))) {
    throw new Error("scenario.expect.findingAnyOf must be a non-empty array of non-empty strings")
  }
  const turns = expect["maxPlannerTurns"]
  if (turns !== undefined && (typeof turns !== "number" || !Number.isInteger(turns) || turns < 1)) {
    throw new Error("scenario.expect.maxPlannerTurns must be a positive integer")
  }
  return {
    id: text(scenario["id"], "scenario.id"),
    threat: {
      id: text(threat["id"], "scenario.threat.id"),
      kind: kind as ThreatInput["kind"],
      title: text(threat["title"], "scenario.threat.title"),
      text: text(threat["text"], "scenario.threat.text"),
    },
    expect: {
      verdict: verdict as (typeof VERDICTS)[number],
      ...(entity === undefined ? {} : { entity }),
      ...(anyOf === undefined ? {} : { findingAnyOf: anyOf as string[] }),
      ...(turns === undefined ? {} : { maxPlannerTurns: turns as number }),
    },
  }
}
