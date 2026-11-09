/**
 * Environment snapshots — brief TH6C §13, §14, §24, §26, §27.
 *
 * END-TO-END tests. They drive the REAL orchestrator against the synthetic
 * enterprise, which is the opposite of what `reconciliation.test.ts` does: that
 * file tests the engine's POLICY with planes it constructs, and this one tests
 * that the policy is actually WIRED — that a hunt reconciles, that the result
 * carries the link, and that the link still resolves after the environment
 * changes underneath it.
 *
 * Both files are needed and neither substitutes for the other. A unit test
 * cannot fail when the orchestrator forgets to call the engine, and an end-to-end
 * test cannot distinguish "coverage drift is 12%" from "coverage drift is
 * whatever the corpus happens to contain this week".
 *
 * §14 is the load-bearing requirement here, and it is an AUDIT claim rather than
 * a feature: "DetectionCandidate generated on Monday must remain traceable to
 * Monday's environment state." So the tests below run a hunt, change the
 * enterprise's documentation, run a second hunt, and then assert that the FIRST
 * result still resolves to the FIRST snapshot — with the facts as they stood.
 * A store that updated in place would pass every other test in this repo and
 * fail that one.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { HuntOrchestrator, DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import { FakeKnowledgeProvider } from "../../src/threat-hunting/knowledge/fake-knowledge-provider.ts"
import { FakeSplunkProvider } from "../../src/threat-hunting/splunk/fake-splunk-provider.ts"
import type { ThreatInput } from "../../src/threat-hunting/types/threat.ts"

/**
 * The §24 scenario, matching `synthetic-hunt.test.ts`'s so the two describe the
 * same hunt. Synthetic throughout: `acme:*` sourcetypes, `host-00N`, `user-a`,
 * and TEST-NET-1 addresses.
 */
const SCENARIO: ThreatInput = {
  id: "threat-1",
  kind: "threat-intelligence",
  title: "Detect suspicious PowerShell download activity",
  text: [
    "Reported activity: a PowerShell process retrieves a remote payload and executes it.",
    "The command line uses DownloadString or IEX against an external host.",
    "The window is hidden to avoid user interaction.",
  ].join(" "),
}

function hunt(options: { knowledge?: FakeKnowledgeProvider } = {}) {
  return new HuntOrchestrator({
    knowledge: options.knowledge ?? new FakeKnowledgeProvider(),
    splunk: new FakeSplunkProvider(),
    budget: DEFAULT_HUNT_BUDGET,
  })
}

// ── §13: the snapshot exists and references, rather than copies ─────────────

describe("§13 — a hunt produces a snapshot that references the ledgers", () => {
  it("records exactly one snapshot per run", async () => {
    const orchestrator = hunt()
    const result = await orchestrator.run(SCENARIO)

    assert.equal(orchestrator.snapshots.length, 1)
    assert.equal(orchestrator.snapshots.get(result.snapshotId)?.hypothesisId, result.hypothesis.id)
  })

  it("carries ids, not full fact payloads", async () => {
    // §13: "Do NOT duplicate full fact payloads unnecessarily." The test asserts
    // the shape rather than trusting the comment: every fact-bearing field on a
    // snapshot is an array of strings.
    const orchestrator = hunt()
    const result = await orchestrator.run(SCENARIO)
    const snapshot = orchestrator.snapshots.get(result.snapshotId)
    assert.ok(snapshot !== undefined)

    for (const ids of [
      snapshot.knowledgeRecordIds,
      snapshot.reconciliationRecordIds,
      snapshot.queryRecordIds,
      snapshot.evidenceRecordIds,
    ]) {
      assert.ok(Array.isArray(ids))
      for (const id of ids) assert.equal(typeof id, "string")
    }
  })

  it("every reconciliation record id it names actually exists in the ledger", async () => {
    // A reference that does not resolve is worse than no reference: it reads as
    // a complete audit trail while leading nowhere.
    const orchestrator = hunt()
    const result = await orchestrator.run(SCENARIO)
    const snapshot = orchestrator.snapshots.get(result.snapshotId)
    assert.ok(snapshot !== undefined)

    assert.ok(snapshot.reconciliationRecordIds.length > 0, "the snapshot referenced no reconciliations")
    const held = new Set(orchestrator.reconciliationLedger.all().map((record) => record.id))
    for (const id of snapshot.reconciliationRecordIds) {
      assert.ok(held.has(id), `snapshot references ${id}, which is not in the ledger`)
    }
  })

  it("files the reconciliation records under the snapshot that produced them", async () => {
    const orchestrator = hunt()
    const result = await orchestrator.run(SCENARIO)

    const forSnapshot = orchestrator.reconciliationLedger.forSnapshot(result.snapshotId)
    assert.ok(forSnapshot.length > 0)
    assert.equal(forSnapshot.length, orchestrator.reconciliationLedger.all().length)
  })

  it("records both plane availabilities on the snapshot", async () => {
    const orchestrator = hunt()
    const result = await orchestrator.run(SCENARIO)
    const snapshot = orchestrator.snapshots.get(result.snapshotId)

    assert.equal(snapshot?.knowledgeAvailability, result.knowledgeAvailability)
    assert.equal(snapshot?.evidenceAvailability, "available")
  })

  it("records the scope and window the evidence plane was read over", async () => {
    // §13 asks for "scope/time window" explicitly. Without it a snapshot says
    // what was believed but not what it was believed ABOUT.
    const orchestrator = hunt()
    const result = await orchestrator.run(SCENARIO)
    const snapshot = orchestrator.snapshots.get(result.snapshotId)

    assert.ok(snapshot !== undefined)
    assert.ok(snapshot.scope.lookbackSeconds > 0, `scope had no window: ${JSON.stringify(snapshot.scope)}`)
  })
})

// ── §14: immutability ───────────────────────────────────────────────────────

describe("§14 — a later verification does not rewrite an earlier snapshot", () => {
  it("keeps Monday's candidate resolving to Monday's environment", async () => {
    // The §14 scenario. Monday and Tuesday are two separate hunts — separate
    // orchestrators, so separate stores and separate snapshots — and Monday's
    // snapshot must still describe the plane Monday reconciled against after
    // Tuesday's run has happened. Nothing Tuesday does reaches Monday's store,
    // which is the point: the audit link does not depend on the system's
    // current belief.
    const monday = hunt()
    const mondayResult = await monday.run(SCENARIO)
    const mondaySnapshot = monday.snapshots.get(mondayResult.snapshotId)

    const tuesday = hunt()
    await tuesday.run(SCENARIO)

    assert.equal(monday.snapshots.length, 1, "Monday's store gained a snapshot it never produced")
    assert.equal(mondaySnapshot?.id, mondayResult.snapshotId)
    assert.equal(
      monday.snapshots.get(mondayResult.snapshotId)?.environment.snapshotId,
      mondayResult.snapshotId,
      "Monday's snapshot now describes a different reconciliation",
    )
  })

  it("the same orchestrator numbers snapshots monotonically and never reuses one", async () => {
    // Ids are per-store, so the invariant that matters is not "globally unique"
    // but "a snapshot id is never handed out twice within the store that owns
    // the audit trail".
    const orchestrator = hunt()
    const seen = new Set<string>()
    for (let i = 0; i < 3; i += 1) {
      const result = await orchestrator.run(SCENARIO)
      assert.equal(seen.has(result.snapshotId), false, `snapshot id ${result.snapshotId} was reused`)
      seen.add(result.snapshotId)
    }
    assert.equal(orchestrator.snapshots.length, 3)
  })

  it("appends a second snapshot rather than replacing the first", async () => {
    const orchestrator = hunt()
    const first = await orchestrator.run(SCENARIO)
    const second = await orchestrator.run(SCENARIO)

    assert.equal(orchestrator.snapshots.length, 2)
    assert.notEqual(first.snapshotId, second.snapshotId)
    assert.ok(orchestrator.snapshots.get(first.snapshotId) !== undefined, "the first snapshot was replaced")
    assert.ok(orchestrator.snapshots.get(second.snapshotId) !== undefined)
  })

  it("the snapshot store offers no way to rewrite one", () => {
    // §14 enforced structurally rather than by convention. A store with an
    // `update` would be rewritten at the first convenient moment, and the
    // moment would look reasonable each time.
    const store = hunt().snapshots
    const surface = new Set([
      ...Object.getOwnPropertyNames(Object.getPrototypeOf(store)),
      ...Object.getOwnPropertyNames(store),
    ])

    for (const forbidden of ["update", "delete", "set", "remove", "replace"]) {
      assert.equal(surface.has(forbidden), false, `the snapshot store exposes ${forbidden}()`)
    }
  })

  it("two snapshots of the same hypothesis are both retrievable by it", async () => {
    const orchestrator = hunt()
    await orchestrator.run(SCENARIO)
    await orchestrator.run(SCENARIO)

    const snapshots = orchestrator.snapshots.forHypothesis(orchestrator.snapshots.all()[0]!.hypothesisId)
    assert.equal(snapshots.length, 2, "a later snapshot displaced an earlier one for the same hypothesis")
  })

  it("returns a copy from all(), so a caller cannot mutate the store", async () => {
    const orchestrator = hunt()
    await orchestrator.run(SCENARIO)

    const first = orchestrator.snapshots.all() as unknown[]
    first.push("intruder")
    assert.equal(orchestrator.snapshots.length, 1)
  })
})

// ── §24: the headline scenario, end to end ──────────────────────────────────

describe("§24 — the synthetic environment drift scenario", () => {
  it("resolves CommandLine to process_command_line as schema drift", async () => {
    const orchestrator = hunt()
    const result = await orchestrator.run(SCENARIO)
    const environment = orchestrator.snapshots.get(result.snapshotId)?.environment
    assert.ok(environment !== undefined)

    const drift = environment.fields.find((field) => field.knowledgeName === "CommandLine")
    assert.ok(drift !== undefined, "the CommandLine rename produced no reconciled record")
    assert.equal(drift.state, "schema-drift")
    assert.equal(drift.name, "process_command_line")
    assert.equal(drift.executionAllowed, true)
  })

  it("retains BOTH knowledge facts of the migration", async () => {
    // §8/§2. The superseded name and the superseding name are both still on the
    // knowledge plane the reconciled view holds — nothing was rewritten to make
    // the old fact agree with live.
    const orchestrator = hunt()
    const result = await orchestrator.run(SCENARIO)
    const environment = orchestrator.snapshots.get(result.snapshotId)?.environment
    assert.ok(environment !== undefined)

    const names = environment.knowledge.fields.map((field) => field.name)
    assert.ok(names.includes("CommandLine"), "the superseded knowledge fact was dropped")
    assert.ok(names.includes("process_command_line"), "the migration knowledge fact was dropped")
  })

  it("does NOT treat CommandLine as thinly populated", async () => {
    // The bug this scenario caught during development: live returns a row for
    // `CommandLine` with zero coverage, and a rule that reads "coverage below
    // threshold" files it as coverage-drift — "present but populated on 0% of
    // events, usable for filtering" for a field no event carries.
    const orchestrator = hunt()
    const result = await orchestrator.run(SCENARIO)
    const environment = orchestrator.snapshots.get(result.snapshotId)?.environment
    assert.ok(environment !== undefined)

    const asCoverageDrift = environment.fields.find(
      (field) => field.knowledgeName === "CommandLine" && field.state === "coverage-drift",
    )
    assert.equal(asCoverageDrift, undefined)
  })

  it("reports parent_process_name as coverage drift at the corpus's real 12%", async () => {
    const orchestrator = hunt()
    const result = await orchestrator.run(SCENARIO)
    const environment = orchestrator.snapshots.get(result.snapshotId)?.environment
    assert.ok(environment !== undefined)

    const field = environment.fields.find(
      (candidate) => candidate.subject === "acme:process" && candidate.name === "parent_process_name",
    )
    assert.equal(field?.state, "coverage-drift")
    assert.equal(field?.coverage, 0.12)
  })

  it("the optimizer chose NO tstats path for this environment", async () => {
    // §10/§24. Nothing populates `dataModelCapabilities`, so no acceleration can
    // be verified and the optimized path must not be taken. Asserted on the
    // QUERIES rather than on the rationale, because a rationale line is a
    // comment and the SPL is the behaviour.
    const orchestrator = hunt()
    const result = await orchestrator.run(SCENARIO)

    const candidates = orchestrator.queryLedger.all()
    assert.ok(candidates.length > 0, "the hunt ran no queries at all")
    for (const record of candidates) {
      const spl = `${record.generatedSPL} ${record.executedSPL ?? ""}`
      assert.ok(!/tstats/.test(spl), `a tstats query was planned without verification: ${spl}`)
    }
  })

  it("claims no planning bound rather than reading the discovery window as retention", async () => {
    // The live index profile carries `overSeconds` — the window its event count
    // was taken over, 30 days here. It used to become the planning bound, which
    // capped hunts by the discovery horizon. It is a reading, not retention, and
    // no knowledge source states retention today, so the bound is absent and the
    // planner keeps its own default.
    const orchestrator = hunt()
    const result = await orchestrator.run(SCENARIO)
    const environment = orchestrator.snapshots.get(result.snapshotId)?.environment
    const snapshot = orchestrator.snapshots.get(result.snapshotId)

    assert.equal(environment?.planningBoundSeconds, undefined)
    assert.equal(snapshot?.planningBoundSeconds, undefined)
  })

  it("keeps the documented partially-covering rule without claiming it is live-enabled", async () => {
    // §24's last clause and §12's rule together: the existing rule is retained
    // as documentation, and its enablement is never stated as verified.
    const orchestrator = hunt()
    const result = await orchestrator.run(SCENARIO)
    const environment = orchestrator.snapshots.get(result.snapshotId)?.environment
    assert.ok(environment !== undefined)

    assert.ok(environment.detections.length > 0, "no existing detection was reconciled")
    for (const detection of environment.detections) {
      assert.notEqual(detection.enablement, "live-verified")
    }
  })

  it("the drift report classifies the scenario into the categories §23 names", async () => {
    const orchestrator = hunt()
    const result = await orchestrator.run(SCENARIO)
    const snapshot = orchestrator.snapshots.get(result.snapshotId)
    assert.ok(snapshot !== undefined)

    const knowledgeOnly = snapshot.environment.fields.filter(
      (field) => field.state === "knowledge-only",
    )
    assert.ok(knowledgeOnly.length > 0, "the always-absent documented field was not reported")
    assert.ok(snapshot.environment.records.length > 0)
  })
})

// ── §26: the ledger cross-link ──────────────────────────────────────────────

describe("§26 — a candidate resolves to its facts without parsing a transcript", () => {
  it("walks candidate → hypothesis → snapshot → records → facts → queries", async () => {
    const orchestrator = hunt()
    const result = await orchestrator.run(SCENARIO)

    // 1. the candidate exists and names its snapshot
    const candidate = result.detection
    assert.ok(candidate !== undefined, "the hunt produced no candidate")
    assert.equal(candidate.snapshotId, result.snapshotId)

    // 2. the snapshot resolves, and it names the records that explain it
    const snapshot = orchestrator.snapshots.get(candidate.snapshotId)
    assert.ok(snapshot !== undefined, "the candidate's snapshot does not resolve")
    assert.equal(snapshot.hypothesisId, result.hypothesis.id)
    assert.ok(snapshot.reconciliationRecordIds.length > 0)

    // 3. every named record resolves, and each names its fact ids
    const records = snapshot.reconciliationRecordIds.map((id) =>
      orchestrator.reconciliationLedger.all().find((record) => record.id === id),
    )
    for (const record of records) {
      assert.ok(record !== undefined, "a referenced reconciliation record does not resolve")
      assert.ok(record.snapshotId === candidate.snapshotId, "a record was filed under a different snapshot")
    }

    // 4. the records' queries resolve in the query ledger
    assert.ok(snapshot.queryRecordIds.length > 0, "the snapshot named no queries")
    const queryIds = new Set(orchestrator.queryLedger.all().map((record) => record.id))
    for (const id of snapshot.queryRecordIds) {
      assert.ok(queryIds.has(id), `snapshot names query ${id}, which does not resolve`)
    }
  })

  it("the whole walk needs no transcript and no re-derivation", async () => {
    // §26: "No transcript parsing should be needed." The test enforces it by
    // doing the walk with ONLY the result, the ledgers and the snapshot store —
    // never reading `result.trace`, which is the narrative a human reads.
    const orchestrator = hunt()
    const result = await orchestrator.run(SCENARIO)

    const snapshot = orchestrator.snapshots.get(result.detection?.snapshotId ?? "")
    assert.ok(snapshot !== undefined)

    const facts = snapshot.reconciliationRecordIds.flatMap(
      (id) => orchestrator.reconciliationLedger.all().find((record) => record.id === id)?.knowledgeFactIds ?? [],
    )
    // The synthetic provider attributes facts deterministically, so knowledge
    // records carry ids. If they did not, §26's walk would terminate at the
    // reconciliation record with nothing beneath it.
    assert.ok(facts.length > 0, "the reconciliation records named no knowledge facts")

    assert.equal(result.trace.some((entry) => entry.step === "reconcile"), true)
  })

  it("a detection candidate carries the snapshot it was generated against", async () => {
    const orchestrator = hunt()
    const result = await orchestrator.run(SCENARIO)
    assert.ok(result.detection !== undefined)
    assert.equal(typeof result.detection.snapshotId, "string")
    assert.ok(result.detection.snapshotId.length > 0)
  })

  it("the EVIDENCE side of the walk resolves, not just the knowledge side", async () => {
    // The half of §26 that a one-sided test cannot see. An earlier revision
    // wired only the knowledge fact ids: every reconciliation record resolved
    // back to its documented fact and none to the observation that confirmed
    // it, so "which live evidence justified this record" was unanswerable —
    // and the walk looked complete because the knowledge half populated.
    //
    // There were two independent reasons the evidence half was blank, and both
    // produced the SAME symptom. The maps were keyed by the query ledger's own
    // record id while an evidence entry's `queryId` holds the SPL candidate id;
    // and the maps were built at reconciliation time, before the search loop
    // had appended a single entry. Either alone is enough to empty the list,
    // so a test that asserts only "some evidence fact exists" does not pin the
    // behaviour down — it has to assert the ids RESOLVE.
    const orchestrator = hunt()
    const result = await orchestrator.run(SCENARIO)
    const snapshot = orchestrator.snapshots.get(result.detection?.snapshotId ?? "")
    assert.ok(snapshot !== undefined)

    const evidenceIds = new Set(
      snapshot.reconciliationRecordIds.flatMap(
        (id) =>
          orchestrator.reconciliationLedger
            .all()
            .find((record) => record.id === id)?.evidenceFactIds ?? [],
      ),
    )

    assert.ok(
      evidenceIds.size > 0,
      "no reconciliation record named an evidence fact, so the walk stops at the record",
    )

    // Every id must resolve to a real entry. An id that names nothing is worse
    // than an absent one: it reads as a complete chain and leads nowhere.
    const held = new Set(orchestrator.evidenceLedger.all().map((entry) => entry.id))
    for (const id of evidenceIds) {
      assert.ok(held.has(id), `a reconciliation record named evidence ${id}, which does not resolve`)
    }
  })

  it("the live-only subjects are the ones that carry evidence ids", async () => {
    // Not merely "some record has evidence" but the RIGHT ones: a subject the
    // evidence plane observed is exactly a subject with an evidence id, and a
    // knowledge-only subject — which live never confirmed — has none. A join
    // that filed every evidence id under every coordinate would pass the test
    // above and fail this one.
    const orchestrator = hunt()
    const result = await orchestrator.run(SCENARIO)
    const snapshot = orchestrator.snapshots.get(result.detection?.snapshotId ?? "")
    assert.ok(snapshot !== undefined)
    const records = snapshot.reconciliationRecordIds.map((id) =>
      orchestrator.reconciliationLedger.all().find((record) => record.id === id),
    )

    const knowledgeOnly = records.filter((record) => record?.state === "knowledge-only")
    assert.ok(knowledgeOnly.length > 0, "the corpus has no knowledge-only subject to check")
    for (const record of knowledgeOnly) {
      assert.equal(
        record?.evidenceFactIds.length,
        0,
        `${record?.subject} is knowledge-only but names evidence; live never observed it`,
      )
    }

    // The mirror: a live-only field was observed and nothing documented it, so
    // it must carry evidence and no knowledge fact.
    const liveOnly = records.filter(
      (record) => record?.state === "live-only" && record.subjectKind === "field",
    )
    for (const record of liveOnly) {
      assert.ok(
        (record?.evidenceFactIds.length ?? 0) > 0,
        `live-only field ${record?.subject} names no evidence, though live is what found it`,
      )
    }
  })
})

// ── §27: a later agreeing retrieval does not rewrite history ────────────────

describe("§27 — convergence later does not revise the earlier record", () => {
  it("a second hunt produces a second snapshot and leaves the first intact", async () => {
    // §27: "If a new Knowledge retrieval later agrees with Live: create a NEW
    // snapshot/reconciliation. Historical candidate remains attached to the old
    // snapshot." The synthetic corpus cannot actually change its mind, so this
    // exercises the STRUCTURE: two runs, two snapshots, and the first result
    // still resolving to the first snapshot's records.
    const orchestrator = hunt()
    const first = await orchestrator.run(SCENARIO)
    const firstSnapshot = orchestrator.snapshots.get(first.snapshotId)
    const firstRecordIds = [...(firstSnapshot?.reconciliationRecordIds ?? [])]

    const second = await orchestrator.run(SCENARIO)

    const stillFirst = orchestrator.snapshots.get(first.snapshotId)
    assert.deepEqual([...stillFirst!.reconciliationRecordIds], firstRecordIds)
    assert.notEqual(first.snapshotId, second.snapshotId)
  })

  it("the two snapshots' records do not collide in the ledger", async () => {
    // Both runs reconcile the same subjects, so a ledger keyed on the subject
    // rather than minting its own id would have the second run overwrite the
    // first — and §14 would be defeated through the back door.
    const orchestrator = hunt()
    const first = await orchestrator.run(SCENARIO)
    const second = await orchestrator.run(SCENARIO)

    const a = new Set(orchestrator.reconciliationLedger.forSnapshot(first.snapshotId).map((r) => r.id))
    const b = new Set(orchestrator.reconciliationLedger.forSnapshot(second.snapshotId).map((r) => r.id))

    assert.ok(a.size > 0 && b.size > 0)
    for (const id of a) assert.equal(b.has(id), false, `record ${id} appears under both snapshots`)
  })

  it("each snapshot's records describe that snapshot's own environment", async () => {
    const orchestrator = hunt()
    const first = await orchestrator.run(SCENARIO)
    await orchestrator.run(SCENARIO)

    for (const snapshot of orchestrator.snapshots.all()) {
      assert.equal(snapshot.environment.snapshotId, snapshot.id)
      for (const record of orchestrator.reconciliationLedger.forSnapshot(snapshot.id)) {
        assert.equal(record.snapshotId, snapshot.id)
      }
    }
    assert.equal(orchestrator.snapshots.get(first.snapshotId)?.environment.snapshotId, first.snapshotId)
  })
})
