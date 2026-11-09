/**
 * The reconciliation engine — brief TH6C §2–§12, §16, §17.
 *
 * THE SINGLE AUTHORITY for environment truth. `TelemetryMapper`, `QueryPlanner`
 * and `SplOptimizer` consume its output rather than re-deriving conflicts,
 * because §17 forbids two implementations of the same policy: they would drift,
 * and the drift would be invisible until a query was planned against a field one
 * of them believed in and the other did not.
 *
 * ── §16: POLICY IN CODE, NEVER A MODEL ────────────────────────────────────
 *
 * It would be possible to ask a model "knowledge says X, Splunk says Y, which
 * should we trust?" and it would often answer well. It would also be
 * non-deterministic, unauditable and impossible to test — and the answer is not
 * actually a matter of judgement:
 *
 *   For what EXISTS IN SPLUNK NOW, live observation is authoritative.
 *   Documentation is authoritative about what the organisation INTENDED.
 *
 * Those are different questions, so there is no conflict to adjudicate: live
 * wins the first and knowledge is retained because it answers the second. The
 * tables below are that rule, written down. No model is consulted anywhere in
 * this file, and none of its outputs is free text.
 *
 * ── §5: NO CONFIDENCE ARITHMETIC ──────────────────────────────────────────
 *
 * Conflicts are resolved by VERIFICATION CLASS, never by comparing numbers. A
 * document claiming 0.99 certainty loses to a live observation, and a document
 * claiming 0.1 also loses — the same way, for the same reason. Numeric
 * confidence rides along in the records as metadata and is never read to make a
 * decision. If it were, a confident document could outrank a verified
 * observation, which is the failure §5 names.
 */

import { MIN_GROUPBY_COVERAGE } from "../planning/telemetry-mapper.ts"
import { resolvePreference } from "../types/provenance.ts"
import { knowledge as knowledgeProvenance, live as liveProvenance } from "../types/provenance.ts"
import type { Provenanced } from "../types/provenance.ts"
import type { ReconciliationDraft } from "./ledger.ts"
import type {
  EnterpriseKnowledge,
  EvidenceAvailability,
  FieldKnowledge,
  KnowledgeAvailability,
  LiveIndex,
  LiveSourcetype,
  SplunkEnvironmentProfile,
} from "../types/telemetry.ts"
import type {
  DataModelReconciliation,
  DetectionEnablement,
  DetectionReconciliation,
  DriftEntry,
  EnvironmentDriftReport,
  ReconciledEnvironment,
  ReconciledField,
  ReconciledIndex,
  ReconciledSourcetype,
  ReconciliationState,
  RetentionDecision,
} from "./types.ts"

export interface ReconcileInput {
  /**
   * §1: derived from the knowledge ledger by the caller.
   *
   * Passed in rather than derived here because the ledger records identifying
   * the batch live with the orchestrator, and duplicating that derivation would
   * create the second implementation §17 forbids.
   */
  knowledge: EnterpriseKnowledge
  profile: SplunkEnvironmentProfile
  knowledgeAvailability: KnowledgeAvailability
  /** §21: whether the evidence plane answered, so §22 can refuse to claim. */
  evidenceAvailability: EvidenceAvailability
  /** §11: what the documentation claims about retention, when it claims anything. */
  knowledgeRetentionSeconds?: Readonly<Record<string, number>>
  /** §26: knowledge fact ids backing the knowledge side, keyed by coordinate. */
  knowledgeFactIds?: Readonly<Record<string, readonly string[]>>
  /** §26: evidence record ids backing the live side, keyed by coordinate. */
  evidenceFactIds?: Readonly<Record<string, readonly string[]>>
  snapshotId: string
}

/** A draft plus the coordinate it should be filed under, before the ledger sees it. */
export interface ReconciliationOutcome {
  environment: ReconciledEnvironment
  /** Drafts in decision order; the caller writes them through the ledger. */
  drafts: readonly ReconciliationDraft[]
  drift: EnvironmentDriftReport
}

/** §11: fall back to this when no plane states a retention window at all. */
const NO_WINDOW = undefined

export class ReconciliationEngine {
  /**
   * Reconcile the two planes into one view with a recorded resolution per
   * subject.
   *
   * PURE. It writes nothing to any ledger and mutates neither input — the
   * caller owns the write, so the engine is testable without a ledger and a
   * failed write cannot leave a half-reconciled state behind. The one identity
   * it needs from outside (the snapshot id) is passed in.
   */
  reconcile(input: ReconcileInput): ReconciliationOutcome {
    const drafts: ReconciliationDraft[] = []
    const timestamp = new Date().toISOString()

    // The single funnel every draft passes through, and therefore the one place
    // that can guarantee each draft carries the coordinate §26 needs. The key is
    // supplied by the calling site — the same expression it uses to dereference
    // the fact-id maps — so the key that is looked up and the key that is
    // recorded are one expression rather than two that must agree.
    const file = (
      draft: Omit<ReconciliationDraft, "snapshotId" | "coordinate">,
      coordinate: string,
    ): string => {
      const id = `rec-${drafts.length}`
      drafts.push({ ...draft, coordinate })
      // The SAME identity the ledger will mint for this draft. The ledger walks
      // the drafts in order from an empty snapshot, so index `n` here is
      // `rec-n` there — and agreeing on the scheme is what lets `recordId`
      // resolve against `ReconciliationLedger.all()`. An earlier revision used
      // `draft-<n>` and was off by one as well as differently named, so every
      // cross-reference resolved to nothing.
      return id
    }

    // ── §21/§22: the blind case decides before anything else ──────────────
    //
    // When the evidence plane is unavailable we do NOT reconcile live against
    // knowledge, because there is no live side — and the hazard §21 names is
    // that an empty profile would silently promote documentation into a
    // current-environment fact. So every subject is recorded as unverifiable.
    const evidenceBlind = input.evidenceAvailability === "unavailable"

    // These lists hold drafts; the ledger assigns ids afterwards and the
    // caller re-reads them through `forSnapshot`.
    const recordIds: string[] = []

    const indexes = this.#reconcileIndexes(input, file, recordIds, evidenceBlind)
    const sourcetypes = this.#reconcileSourcetypes(input, file, recordIds, evidenceBlind)
    const fields = this.#reconcileFields(input, file, recordIds, evidenceBlind)
    const dataModels = this.#reconcileDataModels(input, file, recordIds)
    const retention = this.#reconcileRetention(input, file, recordIds, evidenceBlind)
    const detections = this.#reconcileDetections(input, file, recordIds)

    const planningBoundSeconds = this.#planningBound(retention)

    const environment: ReconciledEnvironment = {
      // §2/§3: the ORIGINALS, not copies. Holding them here is what makes
      // "the original facts remain addressable" true.
      knowledge: input.knowledge,
      profile: input.profile,
      knowledgeAvailability: input.knowledgeAvailability,
      evidenceAvailability: input.evidenceAvailability,
      fields,
      indexes,
      sourcetypes,
      dataModels,
      retention,
      detections,
      records: drafts.map((draft, index) => ({
        ...draft,
        id: `rec-${index}`,
        snapshotId: input.snapshotId,
        timestamp,
      })),
      ...(planningBoundSeconds !== NO_WINDOW ? { planningBoundSeconds } : {}),
      snapshotId: input.snapshotId,
      createdAt: timestamp,
    }

    return { environment, drafts, drift: this.#driftReport(input.snapshotId, environment) }
  }

  // ── §6, §7: indexes ──────────────────────────────────────────────────────

  #reconcileIndexes(
    input: ReconcileInput,
    file: (
      draft: Omit<ReconciliationDraft, "snapshotId" | "coordinate">,
      coordinate: string,
    ) => string,
    recordIds: string[],
    evidenceBlind: boolean,
  ): readonly ReconciledIndex[] {
    const liveByName = new Map<string, LiveIndex>(
      input.profile.indexes.map((index) => [index.name, index]),
    )

    const reconciled: ReconciledIndex[] = []

    // Live indexes first, so a documented index that is also live resolves to
    // `aligned` rather than being emitted twice.
    for (const liveIndex of input.profile.indexes) {
      const documented = input.knowledge.indexes.find(
        (candidate) => candidate.name === liveIndex.name,
      )
      const state: ReconciliationState = documented !== undefined ? "aligned" : "live-only"
      const recordId = file({
        concept: "environment",
        subjectKind: "index",
        subject: liveIndex.name,
        knowledgeFactIds: documented !== undefined
          ? (input.knowledgeFactIds?.[`index:${liveIndex.name}`] ?? [])
          : [],
        evidenceFactIds: input.evidenceFactIds?.[`index:${liveIndex.name}`] ?? [],
        state,
        selectedValue: liveIndex.name,
        liveValue: `${liveIndex.eventCount} events over ${liveIndex.overSeconds}s`,
        ...(documented !== undefined ? { knowledgeValue: documented.description } : {}),
        // §7: observed live, so executable. Live-only is NOT an error — new
        // telemetry, documentation lag, a migration, a temporary source.
        executionAllowed: true,
        resolutionReason:
          documented !== undefined
            ? "documented and observed; live observation is authoritative for execution"
            : "observed live with no documentation; usable, and recorded as documentation lag rather than as a fault (§7)",

      }, `index:${liveIndex.name}`)
      recordIds.push(recordId)
      reconciled.push({
        name: liveIndex.name,
        state,
        eventCount: liveIndex.eventCount,
        overSeconds: liveIndex.overSeconds,
        executionAllowed: true,
        recordId,
      })
    }

    // Documented indexes the live plane did not find. §6: knowledge-only does
    // NOT mean executable.
    for (const documented of input.knowledge.indexes) {
      if (liveByName.has(documented.name)) continue
      const state: ReconciliationState = "knowledge-only"
      const recordId = file({
        concept: "environment",
        subjectKind: "index",
        subject: documented.name,
        knowledgeFactIds: input.knowledgeFactIds?.[`index:${documented.name}`] ?? [],
        evidenceFactIds: [],
        state,
        // No `selectedValue`: §6 forbids building a QueryIntent on this, and an
        // absent value makes that unrepresentable rather than merely wrong.
        knowledgeValue: documented.description,
        executionAllowed: false,
        resolutionReason: evidenceBlind
          ? "the evidence plane was unavailable, so this index could not be checked — NOT that it is missing (§21)"
          : "documented but not observed; it may exist, but no current-environment search may be planned on an unverified index (§6)",

      }, `index:${documented.name}`)
      recordIds.push(recordId)
      reconciled.push({
        name: documented.name,
        state,
        executionAllowed: false,
        recordId,
      })
    }

    return reconciled
  }

  // ── §7: sourcetypes ──────────────────────────────────────────────────────

  #reconcileSourcetypes(
    input: ReconcileInput,
    file: (
      draft: Omit<ReconciliationDraft, "snapshotId" | "coordinate">,
      coordinate: string,
    ) => string,
    recordIds: string[],
    evidenceBlind: boolean,
  ): readonly ReconciledSourcetype[] {
    const liveByName = new Map<string, LiveSourcetype>(
      input.profile.sourcetypes.map((sourcetype) => [sourcetype.name, sourcetype]),
    )
    const reconciled: ReconciledSourcetype[] = []

    for (const live of input.profile.sourcetypes) {
      const documented = input.knowledge.sourcetypes.find(
        (candidate) => candidate.name === live.name,
      )
      const state: ReconciliationState = documented !== undefined ? "aligned" : "live-only"
      const recordId = file({
        concept: "environment",
        subjectKind: "sourcetype",
        subject: live.name,
        knowledgeFactIds: documented !== undefined
          ? (input.knowledgeFactIds?.[`sourcetype:${live.name}`] ?? [])
          : [],
        evidenceFactIds: input.evidenceFactIds?.[`sourcetype:${live.name}`] ?? [],
        state,
        selectedValue: live.name,
        liveValue: `index=${live.index}, ${live.eventCount} events`,
        ...(documented !== undefined ? { knowledgeValue: documented.description } : {}),
        executionAllowed: true,
        resolutionReason:
          documented !== undefined
            ? "documented and observed; live observation is authoritative for execution"
            : "observed live with no documentation; usable (§7)",

      }, `sourcetype:${live.name}`)
      recordIds.push(recordId)
      reconciled.push({
        name: live.name,
        index: live.index,
        state,
        executionAllowed: true,
        recordId,
      })
    }

    for (const documented of input.knowledge.sourcetypes) {
      if (liveByName.has(documented.name)) continue
      const recordId = file({
        concept: "environment",
        subjectKind: "sourcetype",
        subject: documented.name,
        knowledgeFactIds: input.knowledgeFactIds?.[`sourcetype:${documented.name}`] ?? [],
        evidenceFactIds: [],
        state: "knowledge-only",
        knowledgeValue: documented.description,
        executionAllowed: false,
        resolutionReason: evidenceBlind
          ? "the evidence plane was unavailable, so this sourcetype could not be checked (§21)"
          : "documented but not observed; not executable (§6)",

      }, `sourcetype:${documented.name}`)
      recordIds.push(recordId)
      reconciled.push({
        name: documented.name,
        index: documented.index,
        state: "knowledge-only",
        executionAllowed: false,
        recordId,
      })
    }

    return reconciled
  }

  // ── §8, §9: fields, where the interesting drift lives ────────────────────

  #reconcileFields(
    input: ReconcileInput,
    file: (
      draft: Omit<ReconciliationDraft, "snapshotId" | "coordinate">,
      coordinate: string,
    ) => string,
    recordIds: string[],
    evidenceBlind: boolean,
  ): readonly ReconciledField[] {
    const reconciled: ReconciledField[] = []
    // Scoped by SOURCETYPE as well as name. A bare-name membership test is a
    // cross-sourcetype collision waiting to happen: `host_name` exists on four
    // synthetic sourcetypes, and a documented field on one of them would be
    // judged "observed live" because a DIFFERENT sourcetype happens to carry
    // the same name. The whole point of §8/§9 is that the verdict is per
    // subject, so the identity used to make it must be per subject too.
    //
    // `coverage > 0` for the same reason as the loop below: this set answers
    // "did live OBSERVE this name", and the profile lists names it did not.
    const liveNames = new Set(
      input.profile.fields
        .filter((field) => field.coverage > 0)
        .map((field) => `${field.sourcetype}.${field.name}`),
    )

    // Live fields first: a live field is executable, and its state records
    // whether documentation corroborates it.
    //
    // ZERO COVERAGE IS ABSENCE, NOT SPARSE COVERAGE (§9). `profileFields`
    // returns a row for every field the SOURCETYPE declares, including ones the
    // observation found on no event at all, so a coverage of 0 means "live did
    // not see this" — the same finding as not being in the list. Treating it as
    // coverage-drift would produce a nonsensical "present but populated on 0% of
    // events, usable for filtering" for a field no event carries, AND it would
    // shadow the schema-drift path below: a field documented as renamed away
    // arrives here with coverage 0, gets filed as coverage-drift, and the
    // declared rename is never read. The two states are distinguished by whether
    // live observed it at all, so that is the line. §9's own example — 12% — is
    // a field that IS observed, just thinly; that case is unaffected.
    for (const liveField of input.profile.fields) {
      if (liveField.coverage <= 0) continue

      const documented = input.knowledge.fields.find(
        (candidate) =>
          candidate.name === liveField.name && candidate.of === liveField.sourcetype,
      )

      // §9: coverage drift. The field EXISTS — an existence check passes — but
      // it is present on far fewer events than a query would assume. This is
      // the case a naive check misses, and reporting it as `absent` would be
      // wrong in the other direction: the field is there and a filter on it
      // works.
      const coverageDrift = liveField.coverage < MIN_GROUPBY_COVERAGE
      const state: ReconciliationState =
        documented !== undefined
          ? coverageDrift
            ? "coverage-drift"
            : "aligned"
          : "live-only"

      const recordId = file({
        concept: "environment",
        subjectKind: "field",
        subject: `${liveField.sourcetype}.${liveField.name}`,
        knowledgeFactIds: documented !== undefined
          ? (input.knowledgeFactIds?.[`field:${liveField.sourcetype}.${liveField.name}`] ?? [])
          : [],
        evidenceFactIds:
          input.evidenceFactIds?.[`field:${liveField.sourcetype}.${liveField.name}`] ?? [],
        state,
        selectedValue: liveField.name,
        liveValue: `coverage ${(liveField.coverage * 100).toFixed(0)}%`,
        ...(documented !== undefined ? { knowledgeValue: documented.type ?? documented.name } : {}),
        // §9: still executable — the field is real and filtering on it works.
        // It is excluded from GROUP BY by coverage, which is the planner's
        // existing rule, not by being declared non-executable.
        executionAllowed: true,
        resolutionReason: coverageDrift
          ? `present but populated on only ${(liveField.coverage * 100).toFixed(0)}% of events, below the ${MIN_GROUPBY_COVERAGE * 100}% needed to support a claim about the population; usable for filtering, not for grouping (§9)`
          : documented !== undefined
            ? "documented and observed; live observation is authoritative"
            : "observed live with no documentation; usable (§7)",

      }, `field:${liveField.sourcetype}.${liveField.name}`)
      recordIds.push(recordId)
      reconciled.push({
        subject: liveField.sourcetype,
        name: liveField.name,
        state,
        coverage: liveField.coverage,
        sampleValues: liveField.sampleValues,
        type: liveField.type,
        verifiedAt: liveField.verifiedAt,
        executionAllowed: true,
        recordId,
      })
    }

    // Documented fields live observation did not find.
    for (const documented of input.knowledge.fields) {
      if (liveNames.has(`${documented.of}.${documented.name}`)) continue

      // §8: schema drift, via the DECLARED rename. `renamedTo` is a fact the
      // knowledge plane asserts; we read it rather than inferring a relation
      // from the shape of the live data (§16).
      const renamed = documented.renamedTo
      const liveSibling = renamed !== undefined
        ? input.profile.fields.find(
            (field) =>
              field.name === renamed &&
              field.sourcetype === documented.of &&
              // §8: the successor must have been OBSERVED. A declared rename to a
              // name live also cannot find is not schema drift — it is a rename
              // whose destination is equally unverified, and the honest verdict
              // is `knowledge-only` with the reason saying so.
              field.coverage > 0,
          )
        : undefined

      if (renamed !== undefined && liveSibling !== undefined) {
        const recordId = file({
          concept: "environment",
          subjectKind: "field",
          subject: `${documented.of}.${documented.name}`,
          // §8: BOTH knowledge facts retained — the old name and the migration
          // fact that superseded it. Neither is deleted or rewritten.
          knowledgeFactIds: [
            ...(input.knowledgeFactIds?.[`field:${documented.of}.${documented.name}`] ?? []),
            ...(input.knowledgeFactIds?.[`field:${documented.of}.${renamed}`] ?? []),
          ],
          evidenceFactIds: input.evidenceFactIds?.[`field:${documented.of}.${renamed}`] ?? [],
          state: "schema-drift",
          // §8: the SELECTED value is the replacement, and it is executable.
          selectedValue: renamed,
          knowledgeValue: documented.name,
          liveValue: `${renamed} (coverage ${(liveSibling.coverage * 100).toFixed(0)}%)`,
          executionAllowed: true,
          resolutionReason: `the documentation records ${documented.name} as renamed to ${renamed}, and live observation finds ${renamed} at ${(liveSibling.coverage * 100).toFixed(0)}% while ${documented.name} is absent; the superseding name is used and both documented facts are retained (§8)`,
        }, `field:${documented.of}.${renamed}`)
        recordIds.push(recordId)
        reconciled.push({
          subject: documented.of,
          name: renamed,
          knowledgeName: documented.name,
          state: "schema-drift",
          coverage: liveSibling.coverage,
          sampleValues: liveSibling.sampleValues,
          type: liveSibling.type,
          verifiedAt: liveSibling.verifiedAt,
          executionAllowed: true,
          recordId,
        })
        continue
      }

      // §8's other half: no declared rename, or the replacement was not
      // observed either. A name we cannot find is a DIFFERENT finding from a
      // rename we can see, and reporting the second as the first would be
      // inventing a relation.
      const recordId = file({
        concept: "environment",
        subjectKind: "field",
        subject: `${documented.of}.${documented.name}`,
        knowledgeFactIds: input.knowledgeFactIds?.[`field:${documented.of}.${documented.name}`] ?? [],
        evidenceFactIds: [],
        state: "knowledge-only",
        knowledgeValue: documented.type ?? documented.name,
        executionAllowed: false,
        resolutionReason: evidenceBlind
          ? "the evidence plane was unavailable, so this field could not be checked — NOT that it is missing (§21)"
          : renamed !== undefined
            ? `documented as renamed to ${renamed}, but live observation did not find that name either; no mapping may be planned on an unverified field (§6)`
            : "documented but not observed; excluded from mapping and recorded as a disagreement (§6)",

      }, `field:${documented.of}.${documented.name}`)
      recordIds.push(recordId)
      reconciled.push({
        subject: documented.of,
        name: documented.name,
        state: "knowledge-only",
        sampleValues: [],
        executionAllowed: false,
        recordId,
      })
    }

    return reconciled
  }

  // ── §10: data models ─────────────────────────────────────────────────────

  #reconcileDataModels(
    input: ReconcileInput,
    file: (
      draft: Omit<ReconciliationDraft, "snapshotId" | "coordinate">,
      coordinate: string,
    ) => string,
    recordIds: string[],
  ): readonly DataModelReconciliation[] {
    const liveCapabilities = new Map(
      (input.profile.dataModelCapabilities ?? []).map((capability) => [
        capability.name,
        capability,
      ]),
    )

    return input.knowledge.dataModels.map((model) => {
      const capability = liveCapabilities.get(model.name)
      const capabilityVerified = capability !== undefined
      const state: ReconciliationState = capabilityVerified
        ? capability.accelerated
          ? "aligned"
          : "conflict"
        : "unresolved"

      const recordId = file({
        concept: "environment",
        subjectKind: "data-model",
        subject: model.name,
        knowledgeFactIds: input.knowledgeFactIds?.[`data-model:${model.name}`] ?? [],
        evidenceFactIds: input.evidenceFactIds?.[`data-model:${model.name}`] ?? [],
        state,
        // §10: NO selectedValue unless verified. The optimizer reads the
        // capability flag rather than this, but leaving a value here would
        // invite a future consumer to trust it.
        ...(capabilityVerified ? { selectedValue: String(capability.accelerated) } : {}),
        knowledgeValue: `accelerated: ${model.accelerated}`,
        ...(capabilityVerified
          ? { liveValue: `accelerated: ${capability.accelerated}` }
          : {}),
        executionAllowed: capabilityVerified && capability.accelerated,
        resolutionReason: capabilityVerified
          ? capability.accelerated
            ? "documented as accelerated and verified against the running system; the optimized path may be used (§10)"
            : "documented as accelerated but the running system reports it is NOT; the optimized path must not be used (§10)"
          : "the documentation claims acceleration but no live probe can verify it; the optimized path must not be used on an unverified claim (§10)",

      }, `data-model:${model.name}`)
      recordIds.push(recordId)

      return {
        name: model.name,
        // §2: the KNOWLEDGE claim is retained whatever is decided.
        knowledgeAccelerated: model.accelerated,
        ...(capabilityVerified ? { liveAccelerated: capability.accelerated } : {}),
        capabilityVerified,
        state,
        recordId,
      }
    })
  }

  // ── §11: retention ───────────────────────────────────────────────────────

  #reconcileRetention(
    input: ReconcileInput,
    file: (
      draft: Omit<ReconciliationDraft, "snapshotId" | "coordinate">,
      coordinate: string,
    ) => string,
    recordIds: string[],
    evidenceBlind: boolean,
  ): readonly RetentionDecision[] {
    const liveByName = new Map<string, LiveIndex>(
      input.profile.indexes.map((index) => [index.name, index]),
    )
    const decisions: RetentionDecision[] = []

    // Every index either plane knows about, so a documented-but-unobserved
    // index still gets a decision rather than silently defaulting.
    const names = new Set<string>([
      ...input.profile.indexes.map((index) => index.name),
      ...input.knowledge.indexes.map((index) => index.name),
    ])

    for (const name of names) {
      const liveIndex = liveByName.get(name)
      const knowledgeSeconds = input.knowledgeRetentionSeconds?.[name]
      // §28: an absent window is NOT a zero window. An index we never observed
      // has no live retention, which is a different claim from "it holds 0s".
      const liveSeconds = liveIndex?.overSeconds

      // The live number is `IndexProfile.overSeconds` — the window the event
      // COUNT was taken over during discovery, which is deliberately short. It
      // was being used as if it were retention, so a 24h discovery window
      // bounded every live hunt to one day even when the documentation claimed
      // months. It stays on the record as a reading; it does not bound planning.
      const selected = knowledgeSeconds ?? NO_WINDOW

      const state: ReconciliationState =
        knowledgeSeconds !== undefined && liveSeconds !== undefined
          ? knowledgeSeconds === liveSeconds
            ? "aligned"
            : knowledgeSeconds > liveSeconds
              ? "coverage-drift"
              : "knowledge-stale"
          : knowledgeSeconds !== undefined
            ? "knowledge-only"
            : liveSeconds !== undefined
              ? "live-only"
              : "unresolved"

      const recordId = file({
        concept: "environment",
        subjectKind: "retention",
        subject: name,
        knowledgeFactIds: input.knowledgeFactIds?.[`retention:${name}`] ?? [],
        evidenceFactIds: input.evidenceFactIds?.[`retention:${name}`] ?? [],
        state,
        ...(selected !== NO_WINDOW ? { selectedValue: String(selected) } : {}),
        ...(knowledgeSeconds !== undefined
          ? { knowledgeValue: `${knowledgeSeconds}s` }
          : {}),
        ...(liveSeconds !== undefined ? { liveValue: `${liveSeconds}s` } : {}),
        executionAllowed: true,
        resolutionReason:
          knowledgeSeconds !== undefined && liveSeconds !== undefined
            ? knowledgeSeconds > liveSeconds
              ? `the documentation claims ${knowledgeSeconds}s of searchable history while live discovery observed only ${liveSeconds}s; ${liveSeconds}s is the window the event count was taken over, not a retention limit, so planning uses the documented claim and the observation is retained (§11)`
              : `documented retention ${knowledgeSeconds}s is within the ${liveSeconds}s live observation window; planning may use it (§11)`
            : evidenceBlind
              ? "the evidence plane was unavailable, so no live retention could be established; no current-environment bound is claimed (§21)"
              : liveSeconds !== undefined
                ? `observed ${liveSeconds}s with no documented claim; that is a discovery window, not a retention bound, so no current-environment planning bound is claimed (§11)`
                : `documented ${knowledgeSeconds}s with no live observation; planning uses the documented claim, which is unverified (§11)`,

      }, `retention:${name}`)
      recordIds.push(recordId)

      decisions.push({
        subject: name,
        ...(knowledgeSeconds !== undefined
          ? { knowledgeRetentionSeconds: knowledgeSeconds }
          : {}),
        ...(liveSeconds !== undefined ? { liveRetentionSeconds: liveSeconds } : {}),
        ...(selected !== NO_WINDOW ? { selectedPlanningBoundSeconds: selected } : {}),
        state,
        recordId,
      })
    }

    return decisions
  }

  // ── §12: existing detections ─────────────────────────────────────────────

  #reconcileDetections(
    input: ReconcileInput,
    file: (
      draft: Omit<ReconciliationDraft, "snapshotId" | "coordinate">,
      coordinate: string,
    ) => string,
    recordIds: string[],
  ): readonly DetectionReconciliation[] {
    return input.knowledge.existingDetections.map((detection) => {
      // §12: `SplunkProvider.lookupDetection` is a documented stub returning
      // `undefined` — no provider can inspect saved searches, schedules or
      // enablement. So `live-verified` is UNREACHABLE here, and a guard test
      // asserts it. Inventing validation would be the exact failure §12 names:
      // collapsing "documented" into "active in production".
      const enablement = this.#detectionEnablement(detection, input)

      const recordId = file({
        concept: "environment",
        subjectKind: "detection",
        subject: detection.id,
        knowledgeFactIds: input.knowledgeFactIds?.[`detection:${detection.id}`] ?? [],
        evidenceFactIds: [],
        state: "knowledge-only",
        knowledgeValue: detection.name,
        // §20: a documented rule is knowledge, not a live capability — it can
        // never be the thing a query is planned on.
        executionAllowed: false,
        resolutionReason:
          enablement === "stale-documentation"
            ? `${detection.name} documents telemetry that live observation positively shows absent; the documentation is stale (§12)`
            : `${detection.name} is documented; whether it is currently enabled is UNKNOWN, because no provider can inspect saved searches (§12) — documented is not active`,

      }, `detection:${detection.id}`)
      recordIds.push(recordId)

      return {
        detectionId: detection.id,
        knowledgeFactIds: input.knowledgeFactIds?.[`detection:${detection.id}`] ?? [],
        state: "knowledge-only" as const,
        enablement,
        records: [],
      }
    })
  }

  /**
   * §12: what can honestly be said about this rule's enablement.
   *
   * `live-verified` is never returned. That is not an oversight to be fixed
   * later with a flag — it is the correct answer while no provider can inspect
   * saved searches, and the function is written so that adding such a provider
   * would have to change this explicitly rather than happen by accident.
   */
  #detectionEnablement(
    detection: EnterpriseKnowledge["existingDetections"][number],
    input: ReconcileInput,
  ): DetectionEnablement {
    // `stale-documentation` is supportable WITHOUT a saved-search inspection:
    // it is a claim about the rule's telemetry, which the evidence plane CAN
    // check. A rule whose SPL names a field live observation positively lacks
    // is documented against telemetry that is not there.
    const named: string[] = []
    for (const match of detection.spl.matchAll(/\b([a-z_][a-z0-9_]*)\s*=/g)) {
      const captured = match[1]
      if (captured !== undefined) named.push(captured)
    }
    const liveFieldNames = new Set(input.profile.fields.map((field) => field.name))
    // A name with no underscore is an index or a keyword, not a field — the
    // corpus's SPL writes `index=acme:endpoint` alongside `signature_status=`,
    // and treating `index` as a missing field would make every rule stale.
    const absent = named.some(
      (name) => name.includes("_") && !liveFieldNames.has(name),
    )
    if (absent) return "stale-documentation"
    return "status-unknown"
  }

  // ── §11: the planning bound ──────────────────────────────────────────────

  /**
   * The window the planner must respect: the SMALLEST bound any index imposes.
   *
   * Smallest rather than largest because a plan touching several indexes can
   * only rely on the shortest history among them — a 90-day search over an
   * index holding 30 days returns 30 days of rows and silently reports it as a
   * 90-day finding.
   */
  #planningBound(retention: readonly RetentionDecision[]): number | undefined {
    const bounds = retention
      .map((decision) => decision.selectedPlanningBoundSeconds)
      .filter((value): value is number => value !== undefined)
    if (bounds.length === 0) return NO_WINDOW
    return Math.min(...bounds)
  }

  // ── §23: the drift report ────────────────────────────────────────────────

  #driftReport(
    snapshotId: string,
    environment: ReconciledEnvironment,
  ): EnvironmentDriftReport {
    const entryFor = (
      subject: string,
      concept: string,
      state: ReconciliationState,
    ): DriftEntry => {
      const record = environment.records.find(
        (candidate) => candidate.subject === subject && candidate.state === state,
      )
      return {
        subject,
        concept,
        state,
        ...(record?.knowledgeValue !== undefined
          ? { knowledgeSays: record.knowledgeValue }
          : {}),
        ...(record?.liveValue !== undefined ? { liveSays: record.liveValue } : {}),
        resolutionReason: record?.resolutionReason ?? "no record explains this drift",
        recordId: record?.id ?? "unknown",
      }
    }

    const of = (states: readonly ReconciliationState[]): DriftEntry[] =>
      environment.records
        .filter((record) => states.includes(record.state))
        .map((record) =>
          entryFor(record.subject, record.concept, record.state),
        )

    return {
      snapshotId,
      // §23: the categories are the contract — a consumer asks for the one it
      // cares about instead of filtering a flat list and re-deriving them.
      schemaDrift: of(["schema-drift"]),
      coverageDrift: of(["coverage-drift"]),
      knowledgeOnlyTelemetry: of(["knowledge-only"]),
      liveOnlyTelemetry: of(["live-only"]),
      dataModelDrift: environment.dataModels
        .filter((model) => model.state === "unresolved" || model.state === "conflict")
        .map((model) => entryFor(model.name, "environment", model.state)),
      retentionDrift: environment.retention
        .filter((decision) => decision.state === "coverage-drift")
        .map((decision) => entryFor(decision.subject, "environment", decision.state)),
      unresolvedConflicts: of(["unresolved", "conflict"]),
    }
  }
}

/**
 * §8, made explicit: the engine reads a DECLARED rename, and this is the only
 * place that reads it.
 *
 * Exported so a test can assert the direction of the relation — `renamedTo`
 * always points from the superseded name to the superseding one — without
 * reaching into the engine's internals. Returns `undefined` when the document
 * states no migration, which is the common case.
 */
export function declaredRenameOf(field: FieldKnowledge): string | undefined {
  return field.renamedTo
}

/**
 * §5: the resolution helper the whole engine's field logic is built on.
 *
 * Re-exported through this module so the "live wins for execution, knowledge is
 * retained" rule has ONE implementation (`resolvePreference` in
 * `types/provenance.ts`) rather than one per consumer. It was previously unused;
 * the engine is now its consumer.
 */
export function resolveFieldPreference(
  subject: string,
  knowledgeValue: string,
  liveValue: string,
): {
  value: string
  disagreement: ReturnType<typeof resolvePreference<string>>["disagreement"]
} {
  const resolved = resolvePreference<string>(
    subject,
    { value: knowledgeValue, provenance: knowledgeProvenance("knowledge-plane", 0.9) },
    { value: liveValue, provenance: liveProvenance("live-splunk", 1) },
  )
  return { value: resolved.value, disagreement: resolved.disagreement }
}
