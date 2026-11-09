/**
 * The controller's reconciliation records actually exist.
 *
 * `HuntOutcome.reconciliationRecordIds` and the snapshot's
 * `reconciliationRecordIds` are the two places a reader is told "this is the
 * state the hunt reconciled against, and here is why". A list that is always
 * empty is worse than an absent one: it looks like a reading, and §26's walk
 * from a candidate back to the two planes stops at a record that is not there.
 *
 * These tests drive the REAL controller with the canonical script. A
 * hand-constructed `ReconciliationDraft` would prove the ledger can store a
 * record; it would not prove the run produces one.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { HuntController } from "../../src/threat-hunting/autonomy/hunt-controller.ts"
import { FakeHuntPlanner, canonicalHuntScript } from "../../src/threat-hunting/autonomy/planner.ts"
import { DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/autonomy/budget.ts"
import { FakeKnowledgeProvider } from "../../src/threat-hunting/knowledge/fake-knowledge-provider.ts"
import { FakeSplunkProvider } from "../../src/threat-hunting/splunk/fake-splunk-provider.ts"
import { DEFAULT_HUNT_BUDGET as DEFAULT_QUERY_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import type { ThreatInput } from "../../src/threat-hunting/types/threat.ts"

const HYPOTHESIS_ID = "hypothesis-behavior-threat-1"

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

function controller(): HuntController {
  return new HuntController({
    knowledge: new FakeKnowledgeProvider(),
    splunk: new FakeSplunkProvider(),
    planner: new FakeHuntPlanner(canonicalHuntScript(HYPOTHESIS_ID)),
    huntBudget: DEFAULT_HUNT_BUDGET,
    queryBudget: DEFAULT_QUERY_BUDGET,
  })
}

describe("the controller files the reconciliations it performed", () => {
  it("returns record ids, and files them under the snapshot it reports", async () => {
    const hunt = controller()
    const outcome = await hunt.run(SCENARIO)

    assert.ok(
      outcome.reconciliationRecordIds.length > 0,
      "the controller reconciled the two planes, so it must have records to name",
    )

    const snapshot = hunt.snapshots.get(outcome.snapshotId)
    assert.ok(snapshot !== undefined, `no snapshot was stored as ${outcome.snapshotId}`)
    assert.deepEqual(
      snapshot.reconciliationRecordIds,
      outcome.reconciliationRecordIds,
      "the snapshot and the outcome must name the same records",
    )

    const filed = hunt.reconciliationLedger.forSnapshot(outcome.snapshotId)
    assert.ok(filed.length > 0, "the records are in the ledger, not just in a list")
    assert.deepEqual(
      filed.map((record) => record.id),
      [...outcome.reconciliationRecordIds],
      "every named id resolves through the snapshot's own shard of the ledger",
    )
  })

  it("gives a second run its own records, filed under its own snapshot", async () => {
    const hunt = controller()
    const first = await hunt.run(SCENARIO)
    const second = await hunt.run(SCENARIO)

    assert.notEqual(
      first.snapshotId,
      second.snapshotId,
      "two runs are two environments and must not share an identity",
    )

    const firstIds = new Set(first.reconciliationRecordIds)
    assert.ok(firstIds.size > 0)
    assert.equal(
      second.reconciliationRecordIds.filter((id) => firstIds.has(id)).length,
      0,
      "the second run must not reuse the first run's record ids",
    )

    // Both directions matter: the second run's ids resolve under the SECOND
    // snapshot, and the first run's ids still resolve under the first. A ledger
    // that minted unique ids but filed them under one shard would pass an
    // id-uniqueness check and still break §14.
    const secondFiled = new Set(
      hunt.reconciliationLedger.forSnapshot(second.snapshotId).map((record) => record.id),
    )
    for (const id of second.reconciliationRecordIds) {
      assert.ok(secondFiled.has(id), `${id} is not filed under ${second.snapshotId}`)
    }
    const firstFiled = new Set(
      hunt.reconciliationLedger.forSnapshot(first.snapshotId).map((record) => record.id),
    )
    for (const id of first.reconciliationRecordIds) {
      assert.ok(firstFiled.has(id), `${id} is not filed under ${first.snapshotId}`)
    }
  })
})
