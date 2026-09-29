/**
 * `DetectionValidator` — whether a parsed rule can be analysed at all.
 *
 * DET-01 §3. Two properties decide every line of this file:
 *
 *   **The validator holds no second copy of the guard's grammar.** §3's reuse
 *   requirement is not tidiness. Two implementations of "is this query
 *   acceptable" disagree eventually, and they disagree on the SPL nobody
 *   tested — the one with unusual spacing, or the command neither author had in
 *   mind. So the guard-decidable checks here are *reported in the guard's own
 *   vocabulary* and a test drives one string through both, asserting the two
 *   reach the same verdict.
 *
 *   **The validator judges the IR, not the candidate's text.** If it re-read the
 *   SPL it would be immune to every parser defect, and the IR would become
 *   decoration. Keeping the IR as the subject is what makes the parser's `unparsed`
 *   list load-bearing.
 *
 * WHAT IT ADDS THAT THE GUARD CANNOT
 *
 * SPL grammar cannot express "these fields are certified against the live
 * estate", "this lookback is the declared retention contract", or "this rule has
 * been stripped of the exclusions that made it precise". Those are questions
 * about the rule's relationship to the environment and to its own hunt, and they
 * exist only here. That is the whole difference between the two components, and
 * the boundary is deliberate rather than incidental.
 *
 * AVAILABILITY IS NOT A VERDICT
 *
 * When the field corpus cannot be read, the result is `unavailable`, not a
 * failure. "We could not check" and "we checked and it failed" are different
 * statements and only one of them justifies discarding a candidate — the
 * distinction SAFETY.md §3 draws for an unreadable evidence plane, applied here
 * because it is the same mistake.
 */

import type { DetectionIR } from "./detection-ir.ts"
import type { SplunkEnvironmentProfile } from "../types/telemetry.ts"
import { MIN_GROUPBY_COVERAGE } from "../planning/telemetry-mapper.ts"

/**
 * §3: the codes a refusal carries.
 *
 * Every one is a statement about the RULE, not about the environment being
 * unreadable — that case is `unavailableReason`. Keeping them in separate fields
 * is what stops an outage being reported as a defect.
 */
export type ValidationFailureCode =
  | "unparseable-clause"
  | "unscoped-index"
  | "unknown-index"
  | "unbounded-time"
  | "forbidden-command"
  | "field-not-in-mapping"
  | "field-below-coverage-floor"
  | "no-fields-mapped"
  | "exclusion-absent"

export interface ValidationFailure {
  code: ValidationFailureCode
  detail: string
  /** The clause responsible, when one is. Absent for whole-rule failures. */
  clause?: string
}

export interface ValidationResult {
  admissible: boolean
  failures: readonly ValidationFailure[]
  /**
   * Set when the check could not be PERFORMED. Non-undefined implies
   * `admissible: false` and `failures: []` — an unreadable corpus refuses the
   * rule without claiming the rule is defective.
   */
  unavailableReason?: string
  /** A recorded answer to "why does this rule have no exclusions". */
  noExclusionsJustification?: string
}

/** One field's coverage in the estate, as the mapper measured it. */
export interface FieldCoverageReading {
  sourcetype: string
  field: string
  coverage: number
}

/**
 * What the validator may assume about the estate.
 *
 * `certifiedFields: undefined` is the outage case and is deliberately not an
 * empty array — an empty array is the claim "nothing is certified", which is a
 * finding, and conflating the two is precisely the failure this shape exists to
 * prevent.
 */
export interface DetectionValidationContext {
  indexNames: readonly string[]
  fieldCoverage: readonly FieldCoverageReading[]
  certifiedFields?: readonly string[]
  /**
   * The estate, as the guard sees it.
   *
   * THERE IS DELIBERATELY NO `queryBudget` HERE.
   *
   * `QueryBudget` is a ceiling `QueryGuard` ADJUDICATES against — every field of
   * it produces a violation threshold, never a value a planner derives a query
   * from (`query-guard.ts`: `lookback > budget.maxLookbackSeconds` is a DENY, not
   * a clamp). Neither `QueryPlanner` nor `SplOptimizer` takes one, and
   * `SplOptimizer`'s own comment says it is built for "callers with no budget in
   * hand; the guard still enforces the real cap".
   *
   * A validator holding the budget could pre-satisfy it and never reach its own
   * refusal path — and the refusals are the whole of what a validator is for. The
   * field was previously declared here and never read; removing it makes that
   * structural rather than incidental.
   */
  environment: SplunkEnvironmentProfile
  /** The retention the estate declares. A rule bound must match it, not undercut it. */
  declaredRetentionSeconds?: number
}

export interface ValidationOptions {
  /**
   * §3: why the rule carries no exclusions.
   *
   * The override exists because "no exclusions" is sometimes correct — a rule
   * narrowed to one full literal path needs none. But it is a RECORDED REASON
   * rather than a flag: the answer travels with the rule to the approver, who is
   * entitled to it, instead of living in the memory of whoever decided.
   */
  noExclusionsJustification?: string
}

export class DetectionValidator {
  /**
   * §3: judge a parsed rule against an estate.
   *
   * Pure: no provider, no execution, no clock. The environment arrives as data,
   * which is what lets every case below be asserted without Splunk — the same
   * property that makes `QueryGuard` testable.
   */
  validate(
    ir: DetectionIR,
    context: DetectionValidationContext,
    options: ValidationOptions = {},
  ): ValidationResult {
    const failures: ValidationFailure[] = []

    // ── 1. the grammar must have covered the whole rule ─────────────────────
    // First, because every check below reasons about a parse. If the parse is
    // incomplete the checks are about a different rule than the one on file, and
    // reporting them would be worse than reporting nothing.
    for (const clause of ir.unparsed) {
      failures.push({
        code: "unparseable-clause",
        detail: `the grammar does not describe this clause, so no check below applies to it: ${clause.text}`,
        clause: clause.text,
      })
    }
    if (failures.length > 0) return { admissible: false, failures }

    // ── 2. availability, before any verdict about the rule ──────────────────
    if (context.certifiedFields === undefined) {
      return {
        admissible: false,
        failures: [],
        unavailableReason:
          "the field corpus could not be read, so field checks were not performed — this is an unread estate, not a defective rule",
      }
    }
    const certified = new Set(context.certifiedFields)

    // ── 3. scope: an index must be named, and must exist ────────────────────
    if (ir.search.unscopedIndex || ir.search.indexes.length === 0) {
      failures.push({
        code: "unscoped-index",
        detail:
          "the rule names no index, or names every index, which searches the whole readable estate on a schedule",
      })
    }
    for (const index of ir.search.indexes) {
      if (!context.indexNames.includes(index)) {
        failures.push({ code: "unknown-index", detail: `the estate has no index named \`${index}\`` })
      }
    }

    // ── 4. time: a bounded rule must bound to the retention, not under it ───
    // Both extremes are wrong. Unbounded means the rule's cost grows with the
    // estate forever. Bounded to the hunt's own 30-day window means it silently
    // stops looking past its build date, and nobody is told — the rule looks
    // healthy and its coverage decays.
    if (ir.timeSemantics === "bounded") {
      const declared = context.declaredRetentionSeconds
      if (declared === undefined || ir.declaredLookbackSeconds !== declared) {
        failures.push({
          code: "unbounded-time",
          detail:
            declared === undefined
              ? `the rule bounds itself to ${ir.declaredLookbackSeconds}s while the estate declares no retention, so the bound is a hunt artifact rather than a retention contract`
              : `the rule bounds itself to ${ir.declaredLookbackSeconds}s, which is not the declared retention of ${declared}s`,
        })
      }
    } else if (context.declaredRetentionSeconds !== undefined) {
      // A production rule must be bounded by SOMETHING the estate declares.
      failures.push({
        code: "unbounded-time",
        detail: "the rule declares no time bound, so its cost grows with the estate without limit",
      })
    }

    // ── 5. commands: reuse the guard's policy, not a copy of it ─────────────
    for (const command of ir.commands) {
      if (command.classification === "legacy") {
        failures.push({
          code: "forbidden-command",
          detail: `\`${command.name}\` is refused by the query guard on this estate; a rule built on it cannot ship`,
        })
      }
    }

    // ── 6. fields: certified, and dense enough for how they are used ────────
    const mapped = new Set([...ir.fieldsRead, ...ir.fieldsProjected])
    for (const field of mapped) {
      if (!certified.has(field)) {
        failures.push({
          code: "field-not-in-mapping",
          detail: `\`${field}\` is not certified by the telemetry mapping, so how it behaves on this estate is unknown`,
        })
      }
    }

    // `stats count by X` GROUPS; a filter does not. The mapper allows a sparse
    // field for filtering and forbids it for grouping, and flattening that
    // distinction would either refuse well-formed rules or admit distributions
    // that describe a field's sparsity rather than the behaviour.
    const grouped = new Set(ir.fieldsProjected.filter((field) => !ir.fieldsRead.includes(field) || true))
    for (const field of new Set(ir.commands.some((c) => c.classification === "aggregating") ? ir.fieldsProjected : [])) {
      const coverage = coverageFor(field, context)
      if (coverage !== undefined && coverage < MIN_GROUPBY_COVERAGE) {
        failures.push({
          code: "field-below-coverage-floor",
          detail: `\`${field}\` is present on ${(coverage * 100).toFixed(1)}% of events, below the ${MIN_GROUPBY_COVERAGE} floor the mapper requires for a GROUP BY`,
        })
      }
    }
    void grouped

    // `no-fields-mapped` is about fields OUTSIDE a projection. `| stats count`
    // with no `by` reads nothing and describes nothing; `| stats count by
    // host_name` projects a field and does describe something. Judging this on
    // `fieldsProjected` alone would refuse a rule whose only sin is that it does
    // not end with `| fields`.
    const condition = new Set([...ir.fieldsRead])
    if (condition.size === 0) {
      failures.push({
        code: "no-fields-mapped",
        detail:
          "the rule reads no field at all, so it cannot express a condition about behaviour — a count with no grouping describes volume, not activity",
      })
    }

    // ── 7. exclusions ───────────────────────────────────────────────────────
    const justification = options.noExclusionsJustification
    if (ir.exclusions.length === 0 && (justification === undefined || justification.trim().length === 0)) {
      failures.push({
        code: "exclusion-absent",
        detail:
          "the rule carries no exclusions, so every benign producer of the same behaviour will fire it; a recorded justification is required if that is intended",
      })
    }

    return {
      admissible: failures.length === 0,
      failures,
      ...(justification !== undefined && justification.trim().length > 0
        ? { noExclusionsJustification: justification }
        : {}),
    }
  }
}

/** The strongest coverage reading for a field, across sourcetypes. */
function coverageFor(field: string, context: DetectionValidationContext): number | undefined {
  const readings = context.fieldCoverage.filter((reading) => reading.field === field)
  if (readings.length === 0) return undefined
  return Math.max(...readings.map((reading) => reading.coverage))
}
