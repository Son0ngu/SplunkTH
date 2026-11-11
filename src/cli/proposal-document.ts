/**
 * `readProposalDocument` — how a `DetectionProposal` reaches the review command.
 *
 * DET-01-02. `recordDecision` and `buildApproved` had no caller anywhere in
 * `src/`; this reader is what makes the review command able to hand them one.
 *
 * WHAT THIS IS, AND WHAT IT IS NOT
 *
 * It is NOT a second constructor of `DetectionProposal`. `buildProposal` remains
 * the only thing that MAKES one, and nothing here can turn parts into a
 * proposal: a document is admitted whole or refused whole. What this module does
 * is RE-DERIVE, from the document's own readings, the outputs `buildProposal`
 * would have computed — and refuse the document if any of them disagrees.
 *
 * That is the difference between a door and a hole. A reader that merely checked
 * the shape of `outcome` would let a document choose its own verdict, and the
 * verdict is the sentence the reviewer's judgement rests on. So the `outcome` is
 * not trusted at all: it is recomputed with `classifyBacktest` and must match
 * the document byte for byte, `detail` prose included. A forged outcome would
 * have to reproduce the producer's own generated sentence exactly.
 *
 * The same treatment is given to:
 *
 *   `cost`           — re-read through `readCost`, and refused if the reading is
 *                      a refusal. An estimate whose reliability flag disagrees
 *                      with its own measurements is not admitted, for the reason
 *                      that module states: it puts a number in front of a human
 *                      with a status that lies about where the number came from.
 *   `openQuestions`  — re-derived through `derivedOpenQuestions`, the SAME
 *                      function `buildProposal` calls, and every derived
 *                      question must be present. An open question is what a
 *                      human acknowledges when they approve, so a document that
 *                      dropped one would be asking for approval of a rule whose
 *                      limits nobody was shown. This is the
 *                      `#coverageInsufficient` defect, closed at the door.
 *
 * WHAT IT REFUSES OUTRIGHT
 *
 *   `status` other than `"awaiting-human"`. Only a proposal the machine has not
 *   already moved on is reviewable; `awaiting-human` is the pipeline's terminal
 *   state, and a document claiming anything else is describing a different
 *   artifact.
 *
 *   `validation.admissible !== true`, or a `unavailableReason`. These are the two
 *   refusals `buildProposal` makes, and a document cannot undo them by asserting
 *   otherwise. "We could not look" is not "we looked and it was clean".
 *
 *   `backtest.evaluable !== true`, and `window.disjointnessProven !== true`. An
 *   untested rule reports zero firings by construction, and "the rule did not
 *   fire" is the most reassuring sentence in the pipeline.
 *
 *   A `candidateId` that the IR, the backtest or the outcome do not agree with.
 *   Four fields naming the same rule is one claim, and a document where they
 *   disagree is a document assembled from parts.
 *
 *   A `plan`. See below.
 *
 * WHY A PLAN IS REFUSED, AND WHAT THAT COSTS
 *
 * `classifyBacktest` reads the plan — `evidence.zeroRowsMeans` and the
 * `coverage[]` readings decide `adequacy`, and therefore whether a zero is a
 * finding or an admission that the estate could not have shown the rule. This
 * reader does not verify `DetectionQueryPlan`'s shape, so admitting an
 * unverified plan would hand the document control of exactly the field the
 * re-derivation exists to pin down. Refusing is the honest option: the plan's
 * verifier belongs with the producer that emits both, which is DET-01-03.
 *
 * The cost is stated plainly rather than hidden: a proposal that carries a plan
 * cannot be reviewed through this channel YET. Nothing in `src/` produces one
 * either, so no working path is blocked today — and when one is, this refusal
 * fails loudly instead of silently reviewing an unverified plan.
 *
 * UNKNOWN FIELDS ARE REFUSED
 *
 * The top-level shape is closed. A document carrying a key this reader does not
 * understand is refused rather than read past, because the key it does not
 * understand may be the one a later author would have read.
 *
 * The exception is the fields NO consumer reads — `backtest.samples`,
 * `entityFirings` and `warnings`. Those are checked for arity and element shape
 * and passed through; re-deriving their full definitions here would be a second
 * copy of types this module does not own, and a second copy is what disagrees
 * eventually.
 */

import type {
  AdmissibleValidation,
  CostEstimate,
  DetectionProposal,
  FalsePositiveSummary,
} from "../threat-hunting/detection/detection-proposal.ts"
import type { ValidationFailure } from "../threat-hunting/detection/detection-validator.ts"
import type { BacktestResult, BacktestCoverage } from "../threat-hunting/detection/backtest-engine.ts"
import type { BacktestOutcome } from "../threat-hunting/detection/backtest-outcome.ts"
import type { DetectionIR } from "../threat-hunting/detection/detection-ir.ts"
import type { ExistingDetectionCheck } from "../threat-hunting/types/detection.ts"
import type { EvidenceSample, ObservedEntity, ReductionWarning } from "../threat-hunting/types/evidence.ts"
import { classifyBacktest } from "../threat-hunting/detection/backtest-outcome.ts"
import { derivedOpenQuestions } from "../threat-hunting/detection/detection-proposal.ts"
import { isCostRefusal, readCost } from "../threat-hunting/detection/cost-reading.ts"

/**
 * A document that could not be admitted as a proposal.
 *
 * Distinct from a plain `Error` so the review command can report "this file is
 * not a reviewable proposal" — an ordinary thing for a person to point the
 * command at — without swallowing a programming fault.
 */
export class ProposalDocumentRefusedError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "ProposalDocumentRefusedError"
  }
}

function refuse(what: string, detail: string): never {
  throw new ProposalDocumentRefusedError(`${what}: ${detail}`)
}

// ── field readers ──────────────────────────────────────────────────────────
//
// Every one of these refuses rather than defaulting. A default is how a missing
// reading becomes a plausible-looking one, and this reader exists to keep a
// reviewer from being shown a proposal assembled out of gaps.

function asObject(value: unknown, path: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    refuse(path, `expected an object, got ${describe(value)}`)
  }
  return value as Record<string, unknown>
}

function asArray(value: unknown, path: string): readonly unknown[] {
  if (!Array.isArray(value)) refuse(path, `expected an array, got ${describe(value)}`)
  return value
}

function asString(value: unknown, path: string): string {
  if (typeof value !== "string") refuse(path, `expected a string, got ${describe(value)}`)
  return value
}

function asBoolean(value: unknown, path: string): boolean {
  if (typeof value !== "boolean") refuse(path, `expected a boolean, got ${describe(value)}`)
  return value
}

function asFiniteNumber(value: unknown, path: string): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    refuse(path, `expected a finite number, got ${describe(value)}`)
  }
  return value
}

function asTrue(value: unknown, path: string, why: string): true {
  if (value !== true) refuse(path, `must be \`true\` — ${why}`)
  return true
}

function asOneOf<T extends string>(value: unknown, path: string, allowed: readonly T[]): T {
  const text = asString(value, path)
  if (!allowed.includes(text as T)) {
    refuse(path, `expected one of ${allowed.join(" | ")}, got ${JSON.stringify(text)}`)
  }
  return text as T
}

function asStringArray(value: unknown, path: string): readonly string[] {
  return asArray(value, path).map((entry, index) => asString(entry, `${path}[${index}]`))
}

/** Only the keys the reader understands. A closed shape, on purpose. */
function asClosedObject(
  value: unknown,
  path: string,
  allowed: readonly string[],
): Record<string, unknown> {
  const object = asObject(value, path)
  for (const key of Object.keys(object)) {
    if (!allowed.includes(key)) {
      refuse(
        `${path}.${key}`,
        `unknown field. This reader admits only ${allowed.join(", ")}, because a field it does not ` +
          "understand may be the one a later author would have read",
      )
    }
  }
  return object
}

function describe(value: unknown): string {
  if (value === null) return "null"
  if (Array.isArray(value)) return `an array of ${value.length}`
  return typeof value
}

// ── the readers ────────────────────────────────────────────────────────────

const OUTCOME_KINDS = ["matched", "no-firing", "inconclusive", "not-run"] as const
const ADEQUACIES = ["adequate", "insufficient", "unknown"] as const
const OUTCOME_REASONS = [
  "matched",
  "no-matches",
  "coverage-insufficient",
  "field-absent",
  "plan-declared-inconclusive",
  "coverage-unmeasured",
  "not-evaluable",
] as const
const RELATIONSHIPS = ["covered", "partially-covered", "gap", "duplicate-risk", "unknown"] as const
const PREDICATE_OPERATORS = ["equals", "contains", "matches", "in"] as const
const COMMAND_CLASSES = ["streaming", "aggregating", "legacy"] as const
const WARNING_CODES = [
  "rows-truncated",
  "samples-truncated",
  "distribution-truncated",
  "no-rows",
  "negative-unestablished",
  "high-cardinality",
] as const
const FAILURE_CODES = [
  "unparseable-clause",
  "unscoped-index",
  "unknown-index",
  "unbounded-time",
  "forbidden-command",
  "field-not-in-mapping",
  "field-below-coverage-floor",
  "no-fields-mapped",
  "exclusion-absent",
] as const

function readValidation(raw: unknown): AdmissibleValidation {
  const object = asClosedObject(raw, "validation", [
    "admissible",
    "failures",
    "unavailableReason",
    "noExclusionsJustification",
  ])

  asTrue(
    object["admissible"],
    "validation.admissible",
    "only a validation that SUCCEEDED can be reviewed, and a document cannot undo `buildProposal`'s refusal by asserting otherwise",
  )

  // The two refusals `buildProposal` makes, restated here because this reader is
  // a different door into the same artifact. "We could not look" is not "we
  // looked and it was clean".
  if (object["unavailableReason"] !== undefined) {
    refuse(
      "validation.unavailableReason",
      `the checks could not be performed (${JSON.stringify(object["unavailableReason"])}), and a validation ` +
        "whose checks did not run is not a passed validation",
    )
  }

  const failures: ValidationFailure[] = asArray(object["failures"], "validation.failures").map(
    (entry, index) => {
      const failure = asClosedObject(entry, `validation.failures[${index}]`, ["code", "detail", "clause"])
      const clause = failure["clause"]
      return {
        code: asOneOf(failure["code"], `validation.failures[${index}].code`, FAILURE_CODES),
        detail: asString(failure["detail"], `validation.failures[${index}].detail`),
        ...(clause === undefined
          ? {}
          : { clause: asString(clause, `validation.failures[${index}].clause`) }),
      }
    },
  )

  const justification = object["noExclusionsJustification"]
  return {
    admissible: true,
    failures,
    ...(justification === undefined
      ? {}
      : { noExclusionsJustification: asString(justification, "validation.noExclusionsJustification") }),
  }
}

function readCoverage(raw: unknown, path: string): BacktestCoverage[] {
  return asArray(raw, path).map((entry, index) => {
    const reading = asClosedObject(entry, `${path}[${index}]`, ["field", "available", "detail"])
    return {
      field: asString(reading["field"], `${path}[${index}].field`),
      available: asBoolean(reading["available"], `${path}[${index}].available`),
      detail: asString(reading["detail"], `${path}[${index}].detail`),
    }
  })
}

function readSamples(raw: unknown): EvidenceSample[] {
  return asArray(raw, "backtest.samples").map((entry, index) => {
    const path = `backtest.samples[${index}]`
    const sample = asClosedObject(entry, path, ["queryId", "fields", "selectedBecause"])
    const fields = asObject(sample["fields"], `${path}.fields`)
    const projected: Record<string, string> = {}
    for (const [key, value] of Object.entries(fields)) {
      projected[key] = asString(value, `${path}.fields.${key}`)
    }
    return {
      queryId: asString(sample["queryId"], `${path}.queryId`),
      fields: projected,
      selectedBecause: asString(sample["selectedBecause"], `${path}.selectedBecause`),
    }
  })
}

function readEntityFirings(raw: unknown): ObservedEntity[] {
  return asArray(raw, "backtest.entityFirings").map((entry, index) => {
    const path = `backtest.entityFirings[${index}]`
    const entity = asClosedObject(entry, path, ["field", "value", "count"])
    return {
      field: asString(entity["field"], `${path}.field`),
      value: asString(entity["value"], `${path}.value`),
      count: asFiniteNumber(entity["count"], `${path}.count`),
    }
  })
}

function readWarnings(raw: unknown, path: string): ReductionWarning[] {
  return asArray(raw, path).map((entry, index) => {
    const warning = asClosedObject(entry, `${path}[${index}]`, ["code", "message"])
    return {
      code: asOneOf(warning["code"], `${path}[${index}].code`, WARNING_CODES),
      message: asString(warning["message"], `${path}[${index}].message`),
    }
  })
}

function readBacktest(raw: unknown): BacktestResult & { evaluable: true } {
  const object = asClosedObject(raw, "backtest", [
    "candidateId",
    "window",
    "firings",
    "samples",
    "entityFirings",
    "coverage",
    "warnings",
    "evaluable",
  ])

  asTrue(
    object["evaluable"],
    "backtest.evaluable",
    "a rule nobody could test is not a proposal, and an unevaluable backtest reports zero firings by construction",
  )

  const window = asClosedObject(object["window"], "backtest.window", [
    "earliest",
    "latest",
    "disjointnessProven",
  ])

  return {
    candidateId: asString(object["candidateId"], "backtest.candidateId"),
    window: {
      earliest: asString(window["earliest"], "backtest.window.earliest"),
      latest: asString(window["latest"], "backtest.window.latest"),
      // §5: the window must be proven disjoint from the one the rule was written
      // from, or the backtest is not a test of anything.
      disjointnessProven: asTrue(
        window["disjointnessProven"],
        "backtest.window.disjointnessProven",
        "a backtest window not proven disjoint from the rule's own period tests nothing",
      ),
    },
    firings: asFiniteNumber(object["firings"], "backtest.firings"),
    samples: readSamples(object["samples"]),
    entityFirings: readEntityFirings(object["entityFirings"]),
    coverage: readCoverage(object["coverage"], "backtest.coverage"),
    warnings: readWarnings(object["warnings"], "backtest.warnings"),
    evaluable: true,
  }
}

function readOutcome(raw: unknown): BacktestOutcome {
  const object = asClosedObject(raw, "outcome", [
    "candidateId",
    "kind",
    "adequacy",
    "reason",
    "firings",
    "limitingFields",
    "detail",
  ])
  return {
    candidateId: asString(object["candidateId"], "outcome.candidateId"),
    kind: asOneOf(object["kind"], "outcome.kind", OUTCOME_KINDS),
    adequacy: asOneOf(object["adequacy"], "outcome.adequacy", ADEQUACIES),
    reason: asOneOf(object["reason"], "outcome.reason", OUTCOME_REASONS),
    firings: asFiniteNumber(object["firings"], "outcome.firings"),
    limitingFields: asStringArray(object["limitingFields"], "outcome.limitingFields"),
    detail: asString(object["detail"], "outcome.detail"),
  }
}

function readFalsePositives(raw: unknown): FalsePositiveSummary {
  const object = asClosedObject(raw, "falsePositives", [
    "findings",
    "unattributed",
    "predicted",
    "observed",
  ])
  const findings = asArray(object["findings"], "falsePositives.findings").map((entry, index) => {
    const path = `falsePositives.findings[${index}]`
    const finding = asClosedObject(entry, path, ["pattern", "explanation", "benignProducers"])
    return {
      pattern: asString(finding["pattern"], `${path}.pattern`),
      explanation: asString(finding["explanation"], `${path}.explanation`),
      benignProducers: asStringArray(finding["benignProducers"], `${path}.benignProducers`),
    }
  })
  return {
    findings,
    unattributed: asFiniteNumber(object["unattributed"], "falsePositives.unattributed"),
    predicted: asStringArray(object["predicted"], "falsePositives.predicted"),
    observed: asStringArray(object["observed"], "falsePositives.observed"),
  }
}

function readCostEstimate(raw: unknown): CostEstimate {
  const object = asClosedObject(raw, "cost", ["measured", "unreliable"])
  const measured = asArray(object["measured"], "cost.measured").map((entry, index) => {
    const path = `cost.measured[${index}]`
    const window = asClosedObject(entry, path, ["window", "scannedBytes", "rowsReturned"])
    return {
      window: asString(window["window"], `${path}.window`),
      scannedBytes: asFiniteNumber(window["scannedBytes"], `${path}.scannedBytes`),
      rowsReturned: asFiniteNumber(window["rowsReturned"], `${path}.rowsReturned`),
    }
  })
  return { measured, unreliable: asBoolean(object["unreliable"], "cost.unreliable") }
}

function readOverlap(raw: unknown, path: string): ExistingDetectionCheck {
  const object = asClosedObject(raw, path, ["relationship", "considered", "closest", "recommendation"])
  const closest = object["closest"]
  return {
    relationship: asOneOf(object["relationship"], `${path}.relationship`, RELATIONSHIPS),
    considered: asStringArray(object["considered"], `${path}.considered`),
    ...(closest === undefined
      ? {}
      : {
          closest: ((): ExistingDetectionCheck["closest"] => {
            const inner = asClosedObject(closest, `${path}.closest`, [
              "id",
              "name",
              "overlappingConcepts",
              "distinctness",
            ])
            return {
              id: asString(inner["id"], `${path}.closest.id`),
              name: asString(inner["name"], `${path}.closest.name`),
              overlappingConcepts: asStringArray(
                inner["overlappingConcepts"],
                `${path}.closest.overlappingConcepts`,
              ),
              distinctness: asString(inner["distinctness"], `${path}.closest.distinctness`),
            }
          })(),
        }),
    recommendation: asString(object["recommendation"], `${path}.recommendation`),
  }
}

function readIr(raw: unknown): DetectionIR {
  const object = asClosedObject(raw, "ir", [
    "id",
    "candidateId",
    "sourceSpl",
    "search",
    "predicates",
    "fieldsRead",
    "fieldsProjected",
    "exclusions",
    "commands",
    "timeSemantics",
    "declaredLookbackSeconds",
    "unparsed",
  ])

  const search = asClosedObject(object["search"], "ir.search", [
    "indexes",
    "sourcetypes",
    "unscopedIndex",
  ])

  const predicates = asArray(object["predicates"], "ir.predicates").map((entry, index) => {
    const path = `ir.predicates[${index}]`
    const predicate = asClosedObject(entry, path, ["field", "operator", "value", "clause"])
    return {
      field: asString(predicate["field"], `${path}.field`),
      operator: asOneOf(predicate["operator"], `${path}.operator`, PREDICATE_OPERATORS),
      value: asString(predicate["value"], `${path}.value`),
      clause: asString(predicate["clause"], `${path}.clause`),
    }
  })

  const exclusions = asArray(object["exclusions"], "ir.exclusions").map((entry, index) => {
    const path = `ir.exclusions[${index}]`
    const exclusion = asClosedObject(entry, path, ["field", "pattern", "literal"])
    return {
      field: asString(exclusion["field"], `${path}.field`),
      pattern: asString(exclusion["pattern"], `${path}.pattern`),
      literal: asString(exclusion["literal"], `${path}.literal`),
    }
  })

  const commands = asArray(object["commands"], "ir.commands").map((entry, index) => {
    const path = `ir.commands[${index}]`
    const command = asClosedObject(entry, path, ["name", "classification"])
    return {
      name: asString(command["name"], `${path}.name`),
      classification: asOneOf(command["classification"], `${path}.classification`, COMMAND_CLASSES),
    }
  })

  const unparsed = asArray(object["unparsed"], "ir.unparsed").map((entry, index) => {
    const path = `ir.unparsed[${index}]`
    const clause = asClosedObject(entry, path, ["text", "offset"])
    return {
      text: asString(clause["text"], `${path}.text`),
      offset: asFiniteNumber(clause["offset"], `${path}.offset`),
    }
  })

  const lookback = object["declaredLookbackSeconds"]

  return {
    id: asString(object["id"], "ir.id"),
    candidateId: asString(object["candidateId"], "ir.candidateId"),
    sourceSpl: asString(object["sourceSpl"], "ir.sourceSpl"),
    search: {
      indexes: asStringArray(search["indexes"], "ir.search.indexes"),
      sourcetypes: asStringArray(search["sourcetypes"], "ir.search.sourcetypes"),
      unscopedIndex: asBoolean(search["unscopedIndex"], "ir.search.unscopedIndex"),
    },
    predicates,
    fieldsRead: asStringArray(object["fieldsRead"], "ir.fieldsRead"),
    fieldsProjected: asStringArray(object["fieldsProjected"], "ir.fieldsProjected"),
    exclusions,
    commands,
    timeSemantics: asOneOf(object["timeSemantics"], "ir.timeSemantics", ["open", "bounded"] as const),
    ...(lookback === undefined
      ? {}
      : { declaredLookbackSeconds: asFiniteNumber(lookback, "ir.declaredLookbackSeconds") }),
    unparsed,
  }
}

// ── the entry point ────────────────────────────────────────────────────────

const PROPOSAL_FIELDS = [
  "id",
  "candidateId",
  "hypothesisId",
  "validation",
  "backtest",
  "outcome",
  "falsePositives",
  "cost",
  "existingDetection",
  "overlapAtProposal",
  "ir",
  "plan",
  "openQuestions",
  "status",
  "createdAt",
] as const

/**
 * Read a proposal from a document, or refuse it.
 *
 * The returned value is a `DetectionProposal` whose every meaning-bearing field
 * has been re-derived or re-checked against the document's own readings. What
 * comes out is what the reviewer saw, and nothing about it is the document's
 * word alone.
 */
export function readProposalDocument(text: string): DetectionProposal {
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch (error) {
    refuse(
      "proposal document",
      `is not valid JSON (${error instanceof Error ? error.message : String(error)})`,
    )
  }

  const object = asClosedObject(parsed, "proposal document", PROPOSAL_FIELDS)

  // Refused before anything else about it is read, because a plan changes what
  // the outcome MEANS and this reader cannot verify the plan's shape. See the
  // header — this is a stated limitation, not an oversight.
  if (object["plan"] !== undefined) {
    refuse(
      "proposal document.plan",
      "this proposal carries a plan, and a plan is not reviewable through this channel yet: " +
        "`classifyBacktest` reads the plan's evidence and coverage readings, this reader does not verify " +
        "the plan's shape, and admitting an unverified plan would let the document decide `adequacy` — " +
        "the one field the re-derivation exists to pin down. The plan's verifier belongs with the producer " +
        "that emits both (DET-01-03)",
    )
  }

  const status = asString(object["status"], "status")
  if (status !== "awaiting-human") {
    refuse(
      "status",
      `is ${JSON.stringify(status)}. Only a proposal the machine has not already moved on is reviewable, ` +
        "and `awaiting-human` is the pipeline's terminal state — a document claiming another status is " +
        "describing a different artifact",
    )
  }

  const candidateId = asString(object["candidateId"], "candidateId")
  const ir = readIr(object["ir"])
  const backtest = readBacktest(object["backtest"])
  const documentOutcome = readOutcome(object["outcome"])
  const cost = readCostEstimate(object["cost"])
  const existingDetection = readOverlap(object["existingDetection"], "existingDetection")
  const overlapAtProposal = readOverlap(object["overlapAtProposal"], "overlapAtProposal")

  // Four fields naming the same rule is one claim. A document where they
  // disagree was assembled from parts, and reviewing it would mean reviewing a
  // proposal that describes more than one thing.
  for (const [path, value] of [
    ["ir.candidateId", ir.candidateId],
    ["backtest.candidateId", backtest.candidateId],
    ["outcome.candidateId", documentOutcome.candidateId],
  ] as const) {
    if (value !== candidateId) {
      refuse(path, `names ${JSON.stringify(value)} but candidateId is ${JSON.stringify(candidateId)}`)
    }
  }

  // ── the outcome is recomputed, never trusted ─────────────────────────────
  const outcome = classifyBacktest(backtest)
  for (const field of ["kind", "adequacy", "reason", "firings", "detail"] as const) {
    if (outcome[field] !== documentOutcome[field]) {
      refuse(
        "outcome",
        `disagrees with the backtest it claims to describe: \`${field}\` reads ` +
          `${JSON.stringify(documentOutcome[field])} but classifying the document's own backtest gives ` +
          `${JSON.stringify(outcome[field])}. The outcome is recomputed here rather than trusted, because it is ` +
          "the sentence the reviewer's judgement rests on",
      )
    }
  }
  if (outcome.limitingFields.join("\u0000") !== documentOutcome.limitingFields.join("\u0000")) {
    refuse(
      "outcome.limitingFields",
      `reads ${JSON.stringify(documentOutcome.limitingFields)} but classifying the document's own backtest ` +
        `gives ${JSON.stringify(outcome.limitingFields)}`,
    )
  }

  // ── the cost must be coherent enough to put in front of a person ─────────
  const reading = readCost(cost)
  if (isCostRefusal(reading)) {
    refuse(
      "cost",
      `is not self-consistent (${reading.code}: ${reading.detail}), so it would report a figure with a ` +
        "status that lies about where the figure came from",
    )
  }

  // ── the caveats cannot be stripped ───────────────────────────────────────
  const openQuestions = asStringArray(object["openQuestions"], "openQuestions")
  const derived = derivedOpenQuestions(outcome, reading, existingDetection, overlapAtProposal)
  const missing = derived.filter((question) => !openQuestions.includes(question))
  if (missing.length > 0) {
    refuse(
      "openQuestions",
      `omits ${missing.length} question(s) the readings imply: ${missing
        .map((question) => JSON.stringify(question))
        .join("; ")}. An open question is what a human acknowledges when they approve, so a proposal ` +
        "that reached a reviewer with its caveats stripped would be approving a rule whose limits " +
        "nobody was shown",
    )
  }

  return {
    id: asString(object["id"], "id"),
    candidateId,
    hypothesisId: asString(object["hypothesisId"], "hypothesisId"),
    validation: readValidation(object["validation"]),
    backtest,
    outcome,
    falsePositives: readFalsePositives(object["falsePositives"]),
    cost: reading.estimate,
    existingDetection,
    overlapAtProposal,
    ir,
    openQuestions,
    status: "awaiting-human",
    createdAt: asString(object["createdAt"], "createdAt"),
  }
}

/** Re-exported so a caller can label a document without reaching into the type. */
export type { DetectionProposal }
