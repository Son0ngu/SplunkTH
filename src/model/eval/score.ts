/**
 * Scoring one hunt run against its scenario, and summarising many runs.
 *
 * Pure: the facts are read from a finished hunt elsewhere. A model or a prompt
 * change is judged by these numbers on the project's own scenarios.
 */

import type { EvalScenario } from "./scenario.ts"

export interface EvalFacts {
  readonly finalStatus: string
  readonly termination: string
  readonly plannerTurns: number
  /** Planner turns that did not produce an accepted action. */
  readonly invalidTurns: number
  readonly searches: number
  /** Entities named by the EVIDENCE searches that ran. */
  readonly evidenceEntities: readonly { readonly field: string; readonly value: string }[]
  /** The entities of the findings the hunt proposed, in the order named. */
  readonly findings: readonly { readonly field: string; readonly value: string; readonly carriedByEvidence: boolean }[]
  readonly elapsedMs: number
}

export interface EvalCheck {
  readonly name: "verdict" | "entity" | "finding" | "turns" | "terminated"
  readonly ok: boolean
  readonly detail: string
}

export interface EvalScore {
  readonly scenarioId: string
  readonly passed: boolean
  readonly checks: readonly EvalCheck[]
  readonly facts: EvalFacts
  /** Findings naming an expected answer, findings naming none, and expected answers no finding named. */
  readonly truePositives: number
  readonly falsePositives: number
  readonly missed: readonly string[]
}

export interface EvalSummary {
  readonly runs: number
  readonly passed: number
  readonly passRate: number
  /** Runs whose finding named an expected entity, whatever the verdict. */
  readonly findingRate: number
  readonly validTurnRate: number
  readonly medianTurns: number
  readonly medianElapsedMs: number
}

export function scoreRun(scenario: EvalScenario, facts: EvalFacts): EvalScore {
  const expect = scenario.expect
  const entity = expect.entity
  const named = facts.evidenceEntities.map((found) => `${found.field}:${found.value}`).join(", ") || "none"
  const anyOf = expect.findingAnyOf
  const names = (value: string, answer: string): boolean => value.toLowerCase().includes(answer.toLowerCase())
  const right = facts.findings.filter((finding) => anyOf !== undefined && anyOf.some((answer) => names(finding.value, answer)))
  const checks: EvalCheck[] = [
    { name: "terminated", ok: facts.termination === "concluded", detail: `expected concluded, got ${facts.termination}` },
    { name: "verdict", ok: facts.finalStatus === expect.verdict, detail: `expected ${expect.verdict}, got ${facts.finalStatus}` },
    {
      name: "entity",
      ok:
        entity === undefined ||
        facts.evidenceEntities.some((found) => found.value === entity.value && (entity.field === undefined || found.field === entity.field)),
      detail:
        entity === undefined
          ? "no entity expected"
          : `expected raw evidence for ${entity.field === undefined ? "" : `${entity.field}:`}${entity.value}, got ${named}`,
    },
    {
      name: "finding",
      ok: anyOf === undefined || right.length > 0,
      detail:
        anyOf === undefined
          ? "no finding expected"
          : `expected a finding naming one of ${anyOf.join(", ")}, got ${facts.findings.length === 0 ? "no finding" : facts.findings.map((finding) => `${finding.field}:${finding.value}`).join(", ")}`,
    },
    {
      name: "turns",
      ok: expect.maxPlannerTurns === undefined || facts.plannerTurns <= expect.maxPlannerTurns,
      detail: `expected at most ${expect.maxPlannerTurns ?? "any"} turn(s), got ${facts.plannerTurns}`,
    },
  ]
  return {
    scenarioId: scenario.id,
    passed: checks.every((check) => check.ok),
    checks,
    facts,
    truePositives: right.length,
    falsePositives: facts.findings.length - right.length,
    // `findingAnyOf` lists spellings of one answer: missed when no finding names any of them.
    missed: anyOf !== undefined && right.length === 0 ? [...anyOf] : [],
  }
}

const rate = (value: number): number => Math.round(value * 1000) / 1000

function median(values: readonly number[]): number {
  if (values.length === 0) return 0
  const sorted = [...values].sort((left, right) => left - right)
  const middle = sorted.length >> 1
  return sorted.length % 2 === 1 ? sorted[middle]! : (sorted[middle - 1]! + sorted[middle]!) / 2
}

export function summarize(scores: readonly EvalScore[]): EvalSummary {
  const runs = scores.length
  const passed = scores.filter((score) => score.passed).length
  const turns = scores.reduce((sum, score) => sum + score.facts.plannerTurns, 0)
  const invalid = scores.reduce((sum, score) => sum + score.facts.invalidTurns, 0)
  const found = scores.filter((score) => score.checks.some((check) => check.name === "finding" && check.ok && check.detail !== "no finding expected")).length
  return {
    runs,
    passed,
    passRate: runs === 0 ? 0 : rate(passed / runs),
    findingRate: runs === 0 ? 0 : rate(found / runs),
    validTurnRate: turns === 0 ? 0 : rate(1 - invalid / turns),
    medianTurns: median(scores.map((score) => score.facts.plannerTurns)),
    medianElapsedMs: median(scores.map((score) => score.facts.elapsedMs)),
  }
}
