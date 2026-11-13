/**
 * Lab runs: every replay of an approved set, with a correlation id made
 * before the person runs anything, the reproduction's state read by code from
 * what they report, and what migration 9 kept as one result carried over.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { openStore } from "../src/storage/database.ts"
import { MIGRATIONS } from "../src/storage/migrations.ts"
import { labMarker, validationOf } from "../src/threat-hunting/analysis/lab-coverage.ts"
import { PostgresLabRunStore } from "../src/threat-hunting/runtime/lab-run-store.ts"
import { ObservableSetError, PostgresObservableStore } from "../src/threat-hunting/runtime/observable-store.ts"
import { NEEDS_DATABASE, withTestSchema, withTestStore } from "./support/test-database.ts"

const NOW = () => new Date("2026-09-01T00:00:00.000Z")
const MARKER = labMarker("run-1")

describe("what a report says about the reproduction", () => {
  const report = (input: Partial<Parameters<typeof validationOf>[0]>) => validationOf({ marker: MARKER, started: false, current: "not-tested", ...input })

  it("is verified only when the target showed the run's own marker", () => {
    assert.equal(report({ proofText: `uid=33 ${MARKER}` }), "verified")
    assert.equal(report({ proofText: "HTTP/1.1 200 OK" }), "inconclusive")
    assert.equal(report({ proofText: labMarker("another-run") }), "inconclusive")
  })

  it("is attempted when the run was made and nothing was shown", () => {
    assert.equal(report({ started: true }), "attempted")
  })

  it("is failed when the person says so, whatever was pasted", () => {
    assert.equal(report({ outcome: "failed", proofText: MARKER }), "failed")
  })

  it("leaves a state already read alone when a report adds nothing to it", () => {
    assert.equal(report({ started: true, current: "verified" }), undefined)
    assert.equal(report({}), undefined)
  })
})

describe("lab runs in the store", { skip: NEEDS_DATABASE }, () => {
  async function approvedSet(sets: PostgresObservableStore): Promise<string> {
    const set = await sets.create({
      title: "t", sourceKind: "writeup", sourceDigest: "d", maskedSource: "s", cveIds: [], summary: "", model: "m", createdBy: "ana",
      observables: [{ stage: "attack", kind: "uri-path", value: "/x.php", quote: "to /x.php" }],
    })
    await sets.decide(set.id, { decision: "approved", by: "ana" })
    return set.id
  }

  it("makes a run only for an approved set, with an id of its own", () =>
    withTestStore(async (store) => {
      const sets = new PostgresObservableStore(async () => store, { now: NOW })
      let next = 0
      const runs = new PostgresLabRunStore(async () => store, { now: NOW, newId: () => `run-${++next}` })
      const proposed = await sets.create({ title: "p", sourceKind: "poc", sourceDigest: "p", maskedSource: "s", cveIds: [], summary: "", model: "m", createdBy: "ana", observables: [] })
      await assert.rejects(runs.create(proposed.id, { by: "ana" }), (error: unknown) => error instanceof ObservableSetError && error.status === 409)
      await assert.rejects(runs.create("999", { by: "ana" }), (error: unknown) => error instanceof ObservableSetError && error.status === 404)

      const setId = await approvedSet(sets)
      const run = await runs.create(setId, { by: "ana", note: "apache lab" })
      assert.deepEqual(
        [run.correlationId, run.marker, run.validation, run.telemetry, run.detection, run.note],
        ["run-1", "splunkth-lab-run-1", "not-tested", "not-checked", "not-tested", "apache lab"],
      )
      assert.equal((await runs.create(setId, { by: "ana" })).correlationId, "run-2")
      assert.deepEqual((await runs.list(setId)).map((entry) => entry.correlationId).sort(), ["run-1", "run-2"])
    }))

  it("reads the reproduction from the report, and keeps a person's reading of a hunt beside it", () =>
    withTestStore(async (store) => {
      const sets = new PostgresObservableStore(async () => store, { now: NOW })
      const runs = new PostgresLabRunStore(async () => store, { now: NOW, newId: () => "run-1" })
      const setId = await approvedSet(sets)
      const run = await runs.create(setId, { by: "ana" })

      const ran = await runs.report(setId, run.id, { by: "ana", startedAt: "2026-08-31T10:00:00.000Z", endedAt: "2026-08-31T10:05:00.000Z" })
      assert.deepEqual([ran.validation, ran.startedAt, ran.endedAt], ["attempted", "2026-08-31T10:00:00.000Z", "2026-08-31T10:05:00.000Z"])

      const shown = await runs.report(setId, run.id, { by: "ana", proofText: `created /tmp/${MARKER}` })
      assert.equal(shown.validation, "verified")
      assert.deepEqual(shown.evidence.map((entry) => [entry.source, entry.result]), [["target-proof", "marker-seen"]])
      // A later report of something else leaves what the target showed in place.
      const judged = await runs.report(setId, run.id, { by: "bo", result: "missed", huntRunId: "hunt-7" })
      assert.equal(judged.validation, "verified")
      assert.deepEqual(judged.analystResult, { result: "missed", huntRunId: "hunt-7", by: "bo", at: "2026-09-01T00:00:00.000Z" })
      assert.equal(judged.startedAt, "2026-08-31T10:00:00.000Z")

      await assert.rejects(runs.report(setId, run.id, { by: "ana", endedAt: "2026-08-30T00:00:00.000Z" }), (error: unknown) => error instanceof ObservableSetError && error.status === 409)
      await assert.rejects(runs.report(setId, "999", { by: "ana" }), (error: unknown) => error instanceof ObservableSetError && error.status === 404)
    }))

  it("replaces the check before it with what the newest check's searches saw", () =>
    withTestStore(async (store) => {
      const sets = new PostgresObservableStore(async () => store, { now: NOW })
      const runs = new PostgresLabRunStore(async () => store, { now: NOW, newId: () => "run-1" })
      const setId = await approvedSet(sets)
      const run = await runs.create(setId, { by: "ana" })
      await runs.report(setId, run.id, { by: "ana", proofText: MARKER })
      await runs.recordCheck(setId, run.id, { by: "ana", telemetry: "inconclusive", detection: "inconclusive", evidence: [{ source: "lab-check", result: "unknown", detail: {} }] })
      const checked = await runs.recordCheck(setId, run.id, {
        by: "bo", telemetry: "observed", detection: "matched",
        evidence: [{ source: "lab-check", result: "observed", detail: { events: 4 } }, { source: "lab-check", position: 0, result: "matched", detail: { events: 2 } }],
      })
      assert.deepEqual([checked.telemetry, checked.detection, checked.checkedBy], ["observed", "matched", "bo"])
      assert.deepEqual(checked.evidence.map((entry) => [entry.source, entry.position, entry.result]), [
        ["target-proof", undefined, "marker-seen"],
        ["lab-check", undefined, "observed"],
        ["lab-check", 0, "matched"],
      ])
    }))

  it("carries the one lab result migration 9 kept over as a run", () =>
    withTestSchema(async (url) => {
      const before = await openStore(url, MIGRATIONS.filter((migration) => migration.id <= 9))
      await before.query(
        `INSERT INTO observable_sets (title, source_kind, source_digest, source_text, cve_ids, summary, model, state, created_by, created_at, lab_result, lab_run_id, lab_by, lab_at, lab_note)
         VALUES ('t', 'poc', 'd', 's', '[]', '', 'm', 'approved', 'ana', '2026-08-01T00:00:00.000Z', 'caught', 'hunt-3', 'bo', '2026-08-02T00:00:00.000Z', 'replayed')`,
      )
      await before.query(
        `INSERT INTO observable_sets (title, source_kind, source_digest, source_text, cve_ids, summary, model, state, created_by, created_at)
         VALUES ('u', 'poc', 'e', 's', '[]', '', 'm', 'approved', 'ana', '2026-08-01T00:00:00.000Z')`,
      )
      await before.close()
      const store = await openStore(url, MIGRATIONS)
      try {
        const [run, ...others] = await new PostgresLabRunStore(async () => store).all()
        assert.equal(others.length, 0)
        assert.deepEqual(
          [run?.correlationId, run?.validation, run?.note, run?.createdBy, run?.createdAt],
          ["legacy-1", "attempted", "replayed", "bo", "2026-08-02T00:00:00.000Z"],
        )
        assert.deepEqual(run?.analystResult, { result: "caught", huntRunId: "hunt-3", by: "bo", at: "2026-08-02T00:00:00.000Z" })
      } finally {
        await store.close()
      }
    }))
})
