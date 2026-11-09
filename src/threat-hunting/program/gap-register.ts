/**
 * PEAK-01-02: the gap register — PEAK's Act phase.
 *
 * ── THE ONE SENTENCE THIS MODULE EXISTS FOR ───────────────────────────────
 *
 * The pipeline can already detect a gap. It has never been able to say a gap
 * RECURRED, because every ledger is built inside the runner and dies with it.
 * `ReconciliationEngine` emits an `EnvironmentDriftReport` with seven named
 * categories, `TelemetryMappingResult` carries `unmappedConcepts`, and
 * `ReductionWarning` reports truncation — all of it computed per hunt, consumed
 * by that hunt, and discarded.
 *
 * So this is an ACCUMULATION problem, not a detection problem, and that is the
 * whole design. Nothing here decides whether something is a gap. Every member of
 * `GapKind` is a reading of a value the pipeline already produced and already
 * explained in prose. This module's entire content is the table below, plus the
 * identity function that makes two sightings of one gap the same record.
 *
 * ── THE DERIVATION TABLE ──────────────────────────────────────────────────
 *
 *   already computed by the pipeline                       → GapKind
 *   ─────────────────────────────────────────────────────────────────────
 *   `TelemetryMappingResult.unmappedConcepts[].concept`    → telemetry-gap
 *   `ReconciliationState === "knowledge-only"`             → telemetry-gap
 *   `ReconciliationState === "schema-drift"`               → documentation-drift
 *   `ReconciliationState === "conflict"`                   → documentation-drift
 *   `ReconciliationState === "knowledge-stale"`            → documentation-drift
 *   `ReconciliationState === "coverage-drift"`             → coverage-gap
 *   `ExistingDetectionCheck.relationship === "gap"`        → detection-gap
 *   `finalStatus === "insufficient-environment"`           → visibility-gap
 *   `evidenceAvailability === "unavailable"`               → visibility-gap
 *   `knowledgeAvailability === "unavailable"`              → knowledge-gap
 *   `ReductionWarning` truncation codes                    → bounding-gap
 *   a `GapSourceAvailability` flag that is `false`         → bounding-gap
 *
 * ── WHAT IS DELIBERATELY NOT A GAP ────────────────────────────────────────
 *
 * Five exclusions, each of which would be the easy mistake:
 *
 *   **`live-only` is NOT a gap.** `reconciliation/types.ts` states it outright:
 *   "Observed live with no documentation. NOT an error (§7)." An undocumented
 *   sourcetype that is visibly present is a documentation BACKLOG item, not
 *   blindness — the enterprise can see it perfectly well. A register that
 *   counted it would report a working sensor as a missing one.
 *
 *   **`aligned` is not a gap.** Obviously — but it is listed because the
 *   tempting implementation is `state !== "aligned"`, and that one line would
 *   silently absorb `live-only` and `unresolved` along with the real findings.
 *
 *   **`unresolved` is not classified here.** The state means neither plane
 *   answered, so the record does not say WHICH one was silent — and choosing
 *   `knowledge-gap` or `visibility-gap` from it would be a guess. The outage
 *   case is already covered at execution level by the availability rules above,
 *   which know which plane failed; the per-subject case is left alone rather
 *   than guessed at.
 *
 *   **`no-rows` is not a gap.** A search that returned nothing is "we looked and
 *   saw nothing", which is a result. Only truncation is a gap, because only
 *   truncation means the hunt saw part of the picture.
 *
 *   **`TelemetryMappingResult.disagreements` is not counted.** Those are the
 *   mapper's own inline knowledge/live conflicts, and TH6C's reconciliation
 *   records supersede them. Counting both would report one problem twice, under
 *   two ids, and make a single drift look like a recurrence.
 *
 * ── WHY RECURRENCE IS COUNTED BY IDENTITY, NOT BY TIME ────────────────────
 *
 * `gapId(kind, subject)` is the mechanism. Identity has to be a function of WHAT
 * the gap is about rather than of when it was found — otherwise every hunt mints
 * a fresh record and `occurrences.length` is always one, which is exactly the
 * number this module exists to compute honestly.
 *
 * ── WHAT THIS MODULE DOES NOT DO ──────────────────────────────────────────
 *
 * It reads no file, holds no state, and has no `now`. `accumulateGaps` is a pure
 * function of the executions it is handed, which is what makes the register
 * DERIVED rather than stored — see `program/store.ts` for why that distinction
 * is load-bearing rather than tidy. It writes no prose of its own beyond joining
 * the pipeline's own sentences; it never re-words a finding.
 */

import { gapId } from "../types/program.ts"
import type {
  GapKind,
  GapOccurrence,
  GapRecord,
  GapSourceAvailability,
  HuntExecution,
} from "../types/program.ts"
import type { ReductionWarning } from "../types/evidence.ts"
import type { ReconciliationState } from "../reconciliation/types.ts"

/**
 * A gap as ONE hunt observed it, before it is accumulated with the others.
 *
 * Deliberately not a `GapRecord`: a record with a single occurrence is the shape
 * that makes a register look correct while counting nothing. Keeping the
 * per-hunt reading as its own type means the only way to reach a `GapRecord` is
 * through `accumulateGaps`, which is where the counting happens.
 */
export interface GapObservation {
  /** `gapId(kind, subject)` — what makes two sightings one gap. */
  id: string
  kind: GapKind
  subject: string
  concept?: string
  /** The pipeline's own sentence for this sighting, carried verbatim. */
  detail: string
  /** Only where a source actually states what to do. Never invented. */
  remedy?: string
  /** TH6C §26: ids that attest this sighting, when the source carries any. */
  attestationIds: readonly string[]
}

/**
 * Which `ReconciliationState` members are gaps, and which kind each is.
 *
 * A `Record` over the union rather than a chain of `if`s, so that adding a state
 * to `ReconciliationState` is a compile error here rather than a silent
 * omission. The four absent members — `aligned`, `live-only`, `unresolved` and
 * the two that map elsewhere — are absent on purpose and explained in the header.
 *
 * `knowledge-stale` is mapped although the brief's table does not name it: a
 * document that predates the observation is out of date, which is what
 * `documentation-drift` means, and leaving it out would let a program report a
 * stale runbook as clean.
 */
const RECONCILIATION_GAP_KINDS: Readonly<Partial<Record<ReconciliationState, GapKind>>> = {
  "knowledge-only": "telemetry-gap",
  "schema-drift": "documentation-drift",
  conflict: "documentation-drift",
  "knowledge-stale": "documentation-drift",
  "coverage-drift": "coverage-gap",
}

/**
 * Which `ReductionWarning` codes bound the hunt's view.
 *
 * `no-rows` is `false` and that is the whole point of writing the map out in
 * full rather than testing `code !== "no-rows"`: a search that returned nothing
 * is a result, and the two must not collapse. Typed over the code union so a new
 * warning code cannot be added without deciding which it is.
 *
 * `negative-unestablished` is the mirror image and is `true`. `no-rows` is not a
 * gap because the search could speak; this one IS a gap because it could not —
 * the response was unreadable, the set was clipped, the run never completed, or
 * the estate lacks the data. Filing it as a non-gap would say a hunt saw the
 * estate when all it saw was a run it could not account for. (This entry is what
 * the type caught when the code was added: the map is exhaustive and the
 * compiler refused to accept the new member without a decision.)
 */
const BOUNDING_WARNING_CODES: Readonly<Record<ReductionWarning["code"], boolean>> = {
  "rows-truncated": true,
  "samples-truncated": true,
  "distribution-truncated": true,
  "high-cardinality": true,
  "no-rows": false,
  "negative-unestablished": true,
}

/**
 * The four `GapSourceAvailability` flags, with what each one's absence hides.
 *
 * A `false` flag is reported as a gap rather than skipped. The alternative —
 * silence — would make a hunt that ran with no mapping source look identical to
 * one that mapped everything, which is the precise confusion
 * `GapSourceAvailability` exists to prevent.
 *
 * These collapse to at most four records however many hunts are in the store,
 * because `gapId` is stable: "eleven hunts ran without a mapping source" is one
 * actionable finding, not eleven.
 */
const GAP_SOURCES: readonly {
  name: keyof GapSourceAvailability
  why: string
  unknown: string
}[] = [
  {
    name: "mapping",
    why: "the controller path returns a `HuntOutcome`, which computes no `TelemetryMappingResult`",
    unknown: "unmapped-concept reading",
  },
  {
    name: "reconciliation",
    why: "no reconciliation records were copied into the bundle",
    unknown: "reconciliation state",
  },
  {
    name: "overlap",
    why: "no existing-detection check ran for this hunt",
    unknown: "detection-overlap reading",
  },
  {
    name: "reduction",
    why: "no reduced result was carried, so truncation is unrecorded",
    unknown: "truncation reading",
  },
]

/** Every gap one hunt observed, deduplicated by identity within the hunt. */
export function gapsInExecution(execution: HuntExecution): readonly GapObservation[] {
  return dedupe([
    ...mappingGaps(execution),
    ...reconciliationGaps(execution),
    ...detectionGaps(execution),
    ...availabilityGaps(execution),
    ...boundingGaps(execution),
    ...sourceGaps(execution),
  ])
}

/**
 * Fold every hunt's sightings into the register.
 *
 * Pure: same executions in, same register out, with no clock and no store. That
 * is what lets `HuntProgram` derive the register on every call rather than
 * persist it, and therefore what keeps a derived reading from ever overwriting
 * the executions it was derived from.
 *
 * `dispositions` is the one authored input — a human's `open`/`closed` decision,
 * keyed by gap id. It is applied as the default for a gap nobody has ruled on,
 * and it can never ADD a gap: a disposition naming an id no hunt produced is
 * simply never consulted.
 */
export function accumulateGaps(
  executions: readonly HuntExecution[],
  dispositions: Readonly<Record<string, "open" | "closed">> = {},
): readonly GapRecord[] {
  const byId = new Map<string, { observation: GapObservation; occurrences: GapOccurrence[] }>()

  for (const execution of executions) {
    for (const observation of gapsInExecution(execution)) {
      const entry = byId.get(observation.id) ?? { observation, occurrences: [] }
      entry.occurrences.push({
        huntId: execution.huntId,
        ...(execution.backlogItemId === undefined ? {} : { backlogItemId: execution.backlogItemId }),
        snapshotId: execution.snapshotId,
        at: execution.finishedAt,
        detail: observation.detail,
        attestationIds: observation.attestationIds,
      })
      byId.set(observation.id, entry)
    }
  }

  const records: GapRecord[] = []
  for (const { observation, occurrences } of byId.values()) {
    // Oldest first, so `firstSeenAt` is the earliest hunt rather than whichever
    // happened to be recorded first — a register reloaded from a file in a
    // different order must still say the same thing.
    const ordered = [...occurrences].sort((left, right) => left.at.localeCompare(right.at))
    const first = ordered[0]
    const last = ordered[ordered.length - 1]
    if (first === undefined || last === undefined) continue // unreachable: entries are born with one occurrence

    records.push({
      id: observation.id,
      kind: observation.kind,
      subject: observation.subject,
      ...(observation.concept === undefined ? {} : { concept: observation.concept }),
      occurrences: ordered,
      firstSeenAt: first.at,
      lastSeenAt: last.at,
      // The EARLIEST hunt's own sentence. Re-wording it here would be this layer
      // interpreting, and it does not interpret.
      detail: first.detail,
      ...(observation.remedy === undefined ? {} : { remedy: observation.remedy }),
      status: dispositions[observation.id] ?? "open",
    })
  }

  return records.sort((left, right) => left.id.localeCompare(right.id))
}

// ── the derivations ─────────────────────────────────────────────────────────

/**
 * A concept the behaviour needed and the enterprise cannot observe.
 *
 * `knowledgeClaimsCoverage` is carried into the prose rather than into a field:
 * it is not a different kind of gap, it is the same gap with an aggravating
 * detail — the documentation says this is covered and the environment says it is
 * not, which is what makes it a runbook fix rather than a collection project.
 */
function mappingGaps(execution: HuntExecution): GapObservation[] {
  const mapping = execution.mapping
  if (mapping === undefined) return []

  return mapping.unmappedConcepts.map((entry) => ({
    id: gapId("telemetry-gap", entry.concept),
    kind: "telemetry-gap" as const,
    subject: entry.concept,
    concept: entry.concept,
    detail:
      `the behaviour needs \`${entry.concept}\` and no usable telemetry was found for it: ${entry.reason}` +
      (entry.knowledgeClaimsCoverage
        ? " — the documentation claims coverage, so the document and the environment disagree"
        : ""),
    // `unmappedConcepts` carries no id of its own. The occurrence still resolves
    // to a hunt and a snapshot; inventing a record id here would be worse than
    // saying there is none.
    attestationIds: [],
  }))
}

/** Documentation and live observation disagree, or a subject cannot be executed. */
function reconciliationGaps(execution: HuntExecution): GapObservation[] {
  const observations: GapObservation[] = []

  for (const record of execution.reconciliationRecords) {
    const kind = RECONCILIATION_GAP_KINDS[record.state]
    if (kind === undefined) continue
    observations.push({
      id: gapId(kind, record.subject),
      kind,
      subject: record.subject,
      concept: record.concept,
      detail: `\`${record.subject}\` (${record.subjectKind}) reconciled as \`${record.state}\`: ${record.resolutionReason}`,
      // The remedy is NOT `resolutionReason` — that field explains what was
      // decided and why, which is the detail above. Nothing on a reconciliation
      // record states what to DO, so nothing here claims it does.
      attestationIds: [record.id],
    })
  }

  return observations
}

/**
 * Existing detections do not cover this behaviour.
 *
 * `relationship === "gap"` only. `unknown` is not a softer gap — it means the
 * lookup that would establish coverage never succeeded, and the two call for
 * opposite actions: `gap` justifies writing a rule, `unknown` says establish
 * coverage first. Reporting `unknown` as a gap during a knowledge outage is how
 * a program ships a duplicate rule, so the exclusion is the important half.
 */
function detectionGaps(execution: HuntExecution): GapObservation[] {
  const overlap = execution.overlap
  if (overlap === undefined || overlap.relationship !== "gap") return []

  const behaviours = execution.detection?.behaviorCovered ?? []
  const subjects = behaviours.length > 0 ? behaviours : [execution.objective]

  return subjects.map((subject) => ({
    id: gapId("detection-gap", subject),
    kind: "detection-gap" as const,
    subject,
    detail: `nothing in the enterprise's existing detections covers \`${subject}\`: ${overlap.recommendation}`,
    // `recommendation` is the one field in the repository that states what to
    // do about a relationship, so it is the one thing that may populate a remedy.
    remedy: overlap.recommendation,
    attestationIds: [],
  }))
}

/**
 * A plane that did not answer.
 *
 * The two visibility conditions are merged into one observation before they are
 * returned, because they are one finding about one hunt: a hunt whose evidence
 * plane was silent AND whose status says the environment was insufficient has
 * one visibility problem, not two, and emitting both would double-count a single
 * hunt's occurrence.
 */
function availabilityGaps(execution: HuntExecution): GapObservation[] {
  // A cancelled run's unavailability is not a finding about the estate: the
  // readings are `unavailable` because nobody finished asking, not because the
  // planes were silent. Recording a visibility gap here would enter the
  // program's backlog as "telemetry is missing" on the strength of an operator
  // pressing Ctrl-C.
  if (execution.termination === "cancelled") return []

  const observations: GapObservation[] = []

  const visibilityReasons: string[] = []
  if (execution.finalStatus === "insufficient-environment") {
    visibilityReasons.push(
      `the hunt ended \`insufficient-environment\` (${execution.termination}), which is a statement about what the estate can be seen to do rather than about the threat`,
    )
  }
  if (execution.evidenceAvailability === "unavailable") {
    visibilityReasons.push(
      "the evidence plane did not answer at all, so the profile is empty because the hunt was BLIND rather than because the environment is empty",
    )
  }
  if (visibilityReasons.length > 0) {
    observations.push({
      id: gapId("visibility-gap", "environment"),
      kind: "visibility-gap",
      subject: "environment",
      detail: visibilityReasons.join("; "),
      attestationIds: [],
    })
  }

  if (execution.knowledgeAvailability === "unavailable") {
    observations.push({
      id: gapId("knowledge-gap", "environment"),
      kind: "knowledge-gap",
      subject: "environment",
      detail:
        "the knowledge plane did not answer, so this hunt reached its verdict with no documentation at all — the runbooks are the thing to fix, and the hunt's own reading of the environment is unaffected",
      attestationIds: [],
    })
  }

  return observations
}

/** The hunt's view was cut short, so it saw part of the picture. */
function boundingGaps(execution: HuntExecution): GapObservation[] {
  const observations: GapObservation[] = []

  for (const warning of execution.reductionWarnings) {
    if (!BOUNDING_WARNING_CODES[warning.code]) continue
    observations.push({
      id: gapId("bounding-gap", warning.code),
      kind: "bounding-gap",
      subject: warning.code,
      detail: `the result was cut short, so the hunt saw part of the picture: ${warning.message}`,
      attestationIds: [],
    })
  }

  return observations
}

/**
 * A gap source that was never in the record.
 *
 * The same `bounding-gap` kind as a truncation, because it is the same finding
 * one level up: the hunt's view is bounded, and what is missing is UNKNOWN
 * rather than empty. The subject is prefixed `record-source:` so these can never
 * collide with a warning code.
 */
function sourceGaps(execution: HuntExecution): GapObservation[] {
  const observations: GapObservation[] = []

  for (const source of GAP_SOURCES) {
    if (execution.sources[source.name]) continue
    observations.push({
      id: gapId("bounding-gap", `record-source:${source.name}`),
      kind: "bounding-gap",
      subject: `record-source:${source.name}`,
      detail:
        `this hunt's record carries no ${source.name} source (${source.why}), so its ${source.unknown} is UNKNOWN ` +
        "rather than absent — and the two must not be reported as the same thing",
      attestationIds: [],
    })
  }

  return observations
}

/**
 * One observation per identity, per hunt.
 *
 * Two derivations can reach the same id inside a single hunt — a `coverage-drift`
 * record and an `unmappedConcept` for the same concept, for instance. That is one
 * sighting, not two, and counting it twice would inflate exactly the number this
 * module exists to get right. Attestation ids are unioned so the merge loses no
 * walk-back path; the first detail wins, because both sentences describe the same
 * finding and concatenating them would produce prose nobody wrote.
 */
function dedupe(observations: readonly GapObservation[]): readonly GapObservation[] {
  const byId = new Map<string, GapObservation>()

  for (const observation of observations) {
    const existing = byId.get(observation.id)
    if (existing === undefined) {
      byId.set(observation.id, observation)
      continue
    }
    byId.set(observation.id, {
      ...existing,
      attestationIds: [...new Set([...existing.attestationIds, ...observation.attestationIds])],
    })
  }

  return [...byId.values()]
}
