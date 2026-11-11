/**
 * `DetectionBuilder` — brief §22 and §23.
 *
 * §23: "Hunt query != alert rule. Do not copy the last hunting SPL blindly into
 * DetectionCandidate.spl. DetectionBuilder must intentionally construct a
 * detection rule."
 *
 * The difference is not cosmetic, and it is worth stating concretely because the
 * naive version looks identical on the synthetic data:
 *
 *   THE HUNT QUERY asks "does this happen here?" over a bounded window, grouped
 *   as widely as the hypothesis needs, and is read by an analyst who will
 *   interpret the result.
 *
 *   THE ALERT RULE asks "is THIS event one of the bad ones?" one event at a
 *   time, forever, with nobody reading it. It must name its exclusions IN the
 *   query rather than in a comment, must project only the fields the alert
 *   action needs, and must not group — an aggregate cannot fire per-event.
 *
 * So the builder does four things the hunt query never did:
 *
 *   1. BAKES IN THE EXCLUSIONS. The hypothesis's `alternativeExplanations` name
 *      the benign producers; the rule has to exclude them explicitly, because an
 *      unexcluded detection fires on the administrative inventory script twelve
 *      times a day and gets muted within a week.
 *   2. NARROWS TO THE DISCRIMINATING CONDITION, not the broad shape. "PowerShell
 *      ran" is not a detection; "PowerShell ran a download primitive against an
 *      external host" is.
 *   3. DROPS THE AGGREGATION. A `stats count by host` cannot be an alert.
 *   4. STATES ITS FALSE POSITIVES AND ITS VALIDATION PLAN, because a rule that
 *      cannot say what will fire it wrongly has not been designed, it has been
 *      extracted.
 */

import type {
  DetectionCandidate,
  ExistingDetectionCheck,
  HuntVersusDetection,
} from "../types/detection.ts"
import type { HuntingHypothesis } from "../types/hypothesis.ts"
import type { TelemetryMapping } from "../types/telemetry.ts"
import type { QueryIntent, SPLCandidate } from "../types/query.ts"
import type { EvidenceLedgerEntry } from "../types/evidence.ts"
import { derived } from "../types/provenance.ts"
import { escapeSplValue } from "../planning/spl-optimizer.ts"

export interface DetectionBuildInput {
  hypothesis: HuntingHypothesis
  mapping: TelemetryMapping
  /** The hunt intent and candidate the detection was derived from, for traceability. */
  huntIntent: QueryIntent
  huntCandidate: SPLCandidate
  /** The ledger entries that justified building a detection at all. */
  evidence: readonly EvidenceLedgerEntry[]
  existingDetection: ExistingDetectionCheck
  /**
   * TH6C §14: the environment snapshot this candidate is built against.
   *
   * Required, so the compiler asks every construction site the question. A
   * candidate that cannot name the environment state it came from cannot
   * support the audit claim §14 makes — that Monday's candidate stays traceable
   * to Monday's state after later verification changes what the system believes.
   */
  snapshotId: string
  /** §22's validation window. Defaults to the hunt's own bounded window. */
  validationLookbackSeconds?: number
}

export class DetectionBuilder {
  /**
   * §22: construct a candidate rule.
   *
   * Returns `undefined` when §24's analysis says the enterprise is already
   * covered — refusing to build is a legitimate and important outcome, and
   * making it a returned value rather than an exception means the caller must
   * handle it rather than let it pass silently.
   */
  build(input: DetectionBuildInput): DetectionCandidate | undefined {
    const { hypothesis, mapping, huntCandidate, existingDetection } = input

    if (
      existingDetection.relationship === "covered" ||
      existingDetection.relationship === "duplicate-risk"
    ) {
      return undefined
    }

    const supporting = input.evidence.filter((entry) => entry.stance === "supporting")
    if (supporting.length === 0) {
      // §22: "evidenceReferences" is not decoration. A detection built with no
      // supporting evidence is a guess with a name.
      return undefined
    }

    const spl = this.#detectionSpl(hypothesis, mapping, input)
    // Only exclusions the rule can EXPRESS count as exclusions. A pattern named
    // on a surface with no path-bearing field is still a known false positive,
    // but no clause was emitted for it, and saying otherwise would describe a
    // rule that does not exist.
    const exclusionPlan = this.#exclusionPlan(hypothesis, mapping)
    const exclusions =
      exclusionPlan.field === undefined ? [] : exclusionPlan.patterns

    const huntVersusDetection: HuntVersusDetection = {
      huntSpl: huntCandidate.spl,
      whyNotIdentical: [
        `the hunt query aggregates (${huntCandidate.spl.includes("stats") ? "stats" : "grouped"}) and an alert must evaluate per event`,
        exclusions.length > 0
          ? `the rule excludes ${exclusions.length} named benign pattern(s) that the hunt query deliberately left visible so a human could see them`
          : "the rule narrows to the discriminating condition rather than the behaviour's broad shape",
        `the hunt query was bounded to ${input.huntIntent.timeRangeSeconds ?? 0}s for a one-off reading; the rule runs continuously against incoming events`,
      ].join("; "),
      additionsForProduction: [
        ...(exclusions.length > 0
          ? [`exclusion terms for ${exclusions.length} benign producers named in the hypothesis alternatives`]
          : []),
        "per-event evaluation rather than aggregation",
        "a stated validation plan and success criteria",
        "explicit known-false-positive documentation",
      ],
    }

    return {
      id: `detection-${hypothesis.id}`,
      hypothesisId: hypothesis.id,
      name: this.#name(hypothesis, mapping),
      description: this.#description(hypothesis, existingDetection),
      behaviorCovered: behaviorCovered(hypothesis),
      spl,
      huntVersusDetection,
      requiredTelemetry: [...hypothesis.requiredTelemetry],
      knownFalsePositives: this.#knownFalsePositives(hypothesis, exclusions),
      assumptions: this.#assumptions(mapping),
      validationPlan: {
        steps: [
          `Run the rule with the exclusions removed over the hunt's ${input.validationLookbackSeconds ?? input.huntIntent.timeRangeSeconds ?? 0}s window and record every host/user it fires on.`,
          `Run it again with the exclusions applied and record the difference — the delta is the exclusions' measured effect, not an estimate.`,
          "For each remaining host/user, attribute the activity to a named benign producer or leave it unexplained. Do not promote the rule while any occurrence is unexplained.",
          "Confirm the required telemetry still exists at usable coverage on the target index before promotion; a silent coverage loss makes the rule silently blind.",
        ],
        successCriteria: [
          "Every firing during the validation window is attributable to the described behaviour or to a named benign producer.",
          "The rule produces no firing that an analyst cannot act on within five minutes.",
          "Field coverage for every referenced field is at or above the mapper's grouping floor.",
        ],
        proposedLookbackSeconds:
          input.validationLookbackSeconds ?? input.huntIntent.timeRangeSeconds ?? 30 * 24 * 60 * 60,
      },
      evidenceReferences: supporting.map((entry) => entry.id),
      existingDetection,
      snapshotId: input.snapshotId,
      status: "candidate",
      provenance: derived(`hypothesis:${hypothesis.id}`, 0.7),
      timestamp: new Date().toISOString(),
    }
  }

  // ── the rule itself ─────────────────────────────────────────────────────

  /**
   * §23's "intentionally construct": per-event, narrowed to the discriminating
   * condition, with the benign producers excluded in-query.
   */
  #detectionSpl(
    hypothesis: HuntingHypothesis,
    mapping: TelemetryMapping,
    input: DetectionBuildInput,
  ): string {
    const terms: string[] = [`index=${mapping.index}`]
    if (mapping.sourcetype !== undefined) terms.push(`sourcetype=${mapping.sourcetype}`)

    const processName = mapping.fieldMapping["process name"]
    if (processName !== undefined) {
      terms.push(`${processName}="${escapeSplValue(actorProcess(hypothesis))}"`)
    }

    const commandLineField = mapping.fieldMapping["command line"]
    if (commandLineField !== undefined) {
      const condition = discriminatingCondition(hypothesis, commandLineField)
      if (condition !== undefined) terms.push(condition)
    }

    const { field: exclusionField, patterns: exclusions } = this.#exclusionPlan(hypothesis, mapping)
    const exclusionClause =
      exclusions.length > 0 && exclusionField !== undefined
        ? ` NOT (${exclusions.map((pattern) => `${exclusionField}="${escapeSplValue(pattern)}"`).join(" OR ")})`
        : ""

    // No aggregation, no time bound in the rule text: an alert evaluates each
    // incoming event, and a hard-coded `earliest=-30d` in a saved search is a
    // common and confusing mistake.
    //
    // The projection is every field the mapping actually resolved, not only the
    // command line. A credential-access or file rule has no command line, and
    // without a projection its rows describe nothing — the backtest adapter
    // refuses it as `no-projection`, which is right, because a firing that
    // returns no fields cannot be acted on.
    const projectionFields = [
      mapping.fieldMapping["host"],
      mapping.fieldMapping["user"],
      processName,
      commandLineField,
      mapping.fieldMapping["file name"],
      mapping.fieldMapping["file path"],
      mapping.fieldMapping["action"],
    ].filter((field): field is string => field !== undefined)
    const projected = [...new Set(projectionFields)]
    const projection = projected.length > 0 ? ` | fields ${projected.join(" ")}` : ""

    return `search ${terms.join(" ")}${exclusionClause}${projection}`
  }

  /**
   * The field an exclusion can be expressed on, and the patterns it would carry.
   *
   * The pattern the hypothesis names is a path prefix. Only the command line,
   * the file path and the file name can express one. A surface with none of
   * those — authentication, for instance — gets no clause rather than a
   * `process_command_line` fallback that names a field the estate never
   * certified. The absence is then the validator's `exclusion-absent`, which
   * asks a human to say why; inventing a field would ask nobody anything.
   */
  #exclusionPlan(
    hypothesis: HuntingHypothesis,
    mapping: TelemetryMapping,
  ): { field: string | undefined; patterns: readonly string[] } {
    const field =
      mapping.fieldMapping["command line"] ??
      mapping.fieldMapping["file path"] ??
      mapping.fieldMapping["file name"]
    return { field, patterns: this.#exclusions(hypothesis) }
  }

  #exclusions(hypothesis: HuntingHypothesis): string[] {
    // Derived from the hypothesis's OWN alternatives, which is what makes them
    // specific: the alternatives name path prefixes, not categories.
    const fromAlternatives = hypothesis.alternativeExplanations
      .map((alternative) => pathPrefixIn(alternative))
      .filter((pattern): pattern is string => pattern !== undefined)

    return [...new Set(fromAlternatives)]
  }

  #knownFalsePositives(
    hypothesis: HuntingHypothesis,
    exclusions: readonly string[],
  ): string[] {
    const list = [...hypothesis.alternativeExplanations]
    if (exclusions.length > 0) {
      list.push(
        `Activity matching the ${exclusions.length} in-query exclusion pattern(s) is suppressed and will NOT fire this rule. If one of those producers is itself compromised, this rule will not detect it.`,
      )
    }
    list.push(
      "Any other process that runs the same command line, including a user following an internal instruction or a troubleshooting runbook, will fire this rule.",
    )
    return list
  }

  #assumptions(mapping: TelemetryMapping): string[] {
    return [
      `Field availability: the rule assumes ${Object.entries(mapping.fieldMapping)
        .map(([role, name]) => `${role}=${name}`)
        .join(", ")} are present and populated on ${mapping.sourcetype ?? mapping.index}.`,
      `The mapping was verified as "${mapping.verification}", so if the underlying coverage changes the rule degrades silently rather than erroring.`,
      mapping.dataModel !== undefined
        ? `Data model ${mapping.dataModel} was known to the environment at build time; the rule reads raw events, so it does not depend on the model remaining accelerated.`
        : "The rule reads raw events; no accelerated data model is relied upon.",
    ]
  }

  #name(hypothesis: HuntingHypothesis, mapping: TelemetryMapping): string {
    const subject = actorProcess(hypothesis)
    const noun = hypothesis.behavior.network.downloadsPayload
      ? "Download Activity"
      : "Suspicious Activity"
    return `${subject} ${noun} — ${mapping.index}`
  }

  #description(
    hypothesis: HuntingHypothesis,
    existingDetection: ExistingDetectionCheck,
  ): string {
    const base = `Candidate rule derived from hypothesis ${hypothesis.id}: ${hypothesis.statement}`
    if (existingDetection.relationship === "partially-covered" && existingDetection.closest !== undefined) {
      return `${base} Scoped deliberately against the partially overlapping existing detection "${existingDetection.closest.name}" (${existingDetection.closest.overlappingConcepts.join(", ")}), which does not cover this behaviour in full.`
    }
    return `${base} No existing detection covers this behaviour (gap).`
  }
}

// ── helpers ─────────────────────────────────────────────────────────────────

/** The actor process the hypothesis is about, or a neutral fallback. */
function actorProcess(hypothesis: HuntingHypothesis): string {
  const process = hypothesis.behavior.entities.find((entity) => entity.type === "process")
  return process?.value ?? "powershell.exe"
}

/**
 * The discriminating condition, built from the behaviour rather than chosen.
 *
 * A rule that says only "this process ran" is not a detection. So the condition
 * is assembled from whichever behaviour surfaces the hypothesis actually
 * asserts — a download adds a retrieval primitive, credential access would add a
 * credential reference — and `undefined` is returned when the behaviour asserts
 * nothing discriminating, which is the honest answer and produces a rule scoped
 * by exclusions alone.
 */
function discriminatingCondition(
  hypothesis: HuntingHypothesis,
  field: string,
): string | undefined {
  const conditions: string[] = []

  if (hypothesis.behavior.network.downloadsPayload) {
    conditions.push(
      `${field}="*DownloadString*"`,
      `${field}="*DownloadFile*"`,
      `${field}="*Invoke-WebRequest*"`,
      `${field}="*IEX*"`,
    )
  }

  if (hypothesis.behavior.authentication.touchesCredentials) {
    conditions.push(`${field}="*credential*"`)
  }

  if (conditions.length === 0) return undefined
  return `(${conditions.join(" OR ")})`
}

/**
 * A file path prefix named inside an alternative explanation.
 *
 * `C:\ProgramData\Acme\Scheduled\Inventory.ps1` becomes
 * `C:\ProgramData\Acme\Scheduled\*`. Extracting a PREFIX rather than the whole
 * path is what makes the exclusion durable: the specific script name changes
 * with every deployment, the directory does not.
 */
function pathPrefixIn(text: string): string | undefined {
  const match = /[A-Za-z]:\\[^\s"',;)]+|\/[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)+/.exec(text)
  if (match === null) return undefined
  const full = match[0]
  const lastSeparator = Math.max(full.lastIndexOf("\\"), full.lastIndexOf("/"))
  if (lastSeparator <= 2) return undefined
  return `${full.slice(0, lastSeparator)}\\*`
}

function behaviorCovered(hypothesis: HuntingHypothesis): string[] {
  const covered: string[] = []
  const { process: proc, network, file, authentication } = hypothesis.behavior
  if (proc.createsProcess) covered.push(`process execution of ${actorProcess(hypothesis)}`)
  if (network.downloadsPayload) covered.push("payload retrieval over the network")
  else if (network.makesNetworkConnection) covered.push("outbound network connection")
  if (file.createsFile) covered.push("file creation on the executing host")
  if (authentication.touchesCredentials) covered.push("credential material access")
  return covered
}
