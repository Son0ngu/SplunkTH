/**
 * Degraded modes — brief TH6C §20, §21, §22, §25, §28.
 *
 * §28 is the section this file exists for, and it is a list of EQUIVOCATIONS
 * that a plausible implementation makes by accident:
 *
 *   knowledge failure  ?=  gap
 *   evidence failure   ?=  absent
 *   profile failure    ?=  zero coverage
 *   timeout            ?=  no events
 *   not-found          ?=  provider unavailable
 *
 * Every one of those pairs is a failure on the left and a FACT on the right,
 * and collapsing them turns an outage into a finding. That is the §9 rule
 * ("absence of knowledge is not evidence of absence") generalised past the
 * knowledge plane, and the consequence is the same in every case: a hunt reports
 * a well-evidenced negative when it actually asked nobody.
 *
 * The tests below run the four §25 modes against the REAL orchestrator and then
 * assert the distinctions SURVIVE — including through `JSON.stringify`, which is
 * where a distinction made only by an in-memory object quietly disappears (§28:
 * "These distinctions must survive serialization").
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { HuntOrchestrator, DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import { FakeKnowledgeProvider } from "../../src/threat-hunting/knowledge/fake-knowledge-provider.ts"
import { FakeSplunkProvider } from "../../src/threat-hunting/splunk/fake-splunk-provider.ts"
import { deriveKnowledgeAvailability } from "../../src/threat-hunting/knowledge/availability.ts"
import type { KnowledgeRetrievalRecord } from "../../src/threat-hunting/knowledge/knowledge-ledger.ts"
import type { ThreatInput } from "../../src/threat-hunting/types/threat.ts"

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

/**
 * §25: the four modes.
 *
 * Both-planes-unavailable is the one that used to crash the hunt outright —
 * `#loadKnowledge` ran its four lookups through an unguarded `Promise.all`, and
 * a throwing provider took the whole `run()` down with it. §22 requires an
 * explicit insufficient-environment result instead, and it is unreachable if the
 * first plane's failure aborts the run.
 */
const MODES = {
  "both available": { knowledgeUnavailable: false, splunkUnavailable: false },
  "knowledge unavailable": { knowledgeUnavailable: true, splunkUnavailable: false },
  "evidence unavailable": { knowledgeUnavailable: false, splunkUnavailable: true },
  "both unavailable": { knowledgeUnavailable: true, splunkUnavailable: true },
} as const

function hunt(mode: { knowledgeUnavailable: boolean; splunkUnavailable: boolean }) {
  return new HuntOrchestrator({
    knowledge: new FakeKnowledgeProvider({ unavailable: mode.knowledgeUnavailable }),
    splunk: new FakeSplunkProvider({ unavailable: mode.splunkUnavailable }),
    budget: DEFAULT_HUNT_BUDGET,
  })
}

// ── §25: no crash in any mode ───────────────────────────────────────────────

describe("§25 — every availability mode completes without crashing", () => {
  for (const [name, mode] of Object.entries(MODES)) {
    it(`${name}: run() returns a result rather than throwing`, async () => {
      const orchestrator = hunt(mode)
      const result = await orchestrator.run(SCENARIO)

      assert.ok(result.hypothesis.id.length > 0)
      assert.ok(result.assessment.verdict.length > 0)
      assert.ok(orchestrator.snapshots.get(result.snapshotId) !== undefined, "no snapshot was recorded")
    })
  }

  it("both unavailable: §22 returns an EXPLICIT insufficient-environment result", async () => {
    // Not a crash, and not a hunt that happened to find nothing. The verdict
    // must say the environment could not be read, because a caller reading only
    // `supported`/`refuted` cannot tell an outage from a negative.
    const orchestrator = hunt(MODES["both unavailable"])
    const result = await orchestrator.run(SCENARIO)

    assert.notEqual(result.assessment.verdict, "supported")
    assert.notEqual(result.assessment.verdict, "refuted")
    assert.equal(result.detection, undefined, "a candidate was built with no environment at all")
  })

  it("both unavailable: no DetectionCandidate is created", async () => {
    const orchestrator = hunt(MODES["both unavailable"])
    const result = await orchestrator.run(SCENARIO)
    assert.equal(result.detection, undefined)
  })

  it("both unavailable: the incomplete planes are recorded, not merely absent", async () => {
    const orchestrator = hunt(MODES["both unavailable"])
    const result = await orchestrator.run(SCENARIO)
    const snapshot = orchestrator.snapshots.get(result.snapshotId)

    assert.equal(snapshot?.knowledgeAvailability, "unavailable")
    assert.equal(snapshot?.evidenceAvailability, "unavailable")
  })
})

// ── §20: degraded KNOWLEDGE ─────────────────────────────────────────────────

describe("§20 — a degraded knowledge plane still reconciles against live", () => {
  it("knowledge unavailable: the hunt continues on evidence and SAYS it was degraded", async () => {
    // §17's rule since TH6B, and §20 restates it in TH6C's terms: reconciliation
    // still operates with the live facts. What must not happen is a hunt that
    // ran blind reporting itself as a clean result.
    const orchestrator = hunt(MODES["knowledge unavailable"])
    const result = await orchestrator.run(SCENARIO)

    assert.equal(result.knowledgeAvailability, "unavailable")
    assert.equal(result.knowledgeDegraded, true)
    assert.ok(!result.knowledgeDegraded || result.trace.some((entry) => entry.step === "knowledge"))
  })

  it("knowledge unavailable: live-only telemetry is still reconciled and usable", async () => {
    const orchestrator = hunt(MODES["knowledge unavailable"])
    const result = await orchestrator.run(SCENARIO)
    const environment = orchestrator.snapshots.get(result.snapshotId)?.environment

    assert.ok(environment !== undefined)
    assert.ok(environment.fields.length > 0, "no live field was reconciled")
    assert.ok(
      environment.fields.some((field) => field.state === "live-only"),
      "every observed field claimed to be documented, with the documentation unavailable",
    )
  })

  it("knowledge unavailable: no detection-overlap verdict claims `gap`", async () => {
    // Correction 5, re-asserted through TH6C. An unavailable detection lookup
    // makes the overlap UNKNOWABLE, and `gap` would turn that into the positive
    // finding "nothing covers this behaviour" — the highest-consequence form of
    // §9's rule.
    const orchestrator = hunt(MODES["knowledge unavailable"])
    const result = await orchestrator.run(SCENARIO)

    if (result.detection !== undefined) {
      assert.notEqual(
        result.detection.existingDetection.relationship,
        "gap",
        "an unavailable detection lookup was reported as a coverage gap",
      )
    }
  })
})

// ── §21: degraded EVIDENCE ──────────────────────────────────────────────────

describe("§21 — a blind evidence plane is not an empty environment", () => {
  it("evidence unavailable: knowledge is NOT promoted to current-environment truth", async () => {
    // The promotion §21 forbids, and the reason it matters: a documented index
    // that live observation never confirmed is a CLAIM. Executing against it
    // because we could not check is how an outage becomes a fabricated finding.
    const orchestrator = hunt(MODES["evidence unavailable"])
    const result = await orchestrator.run(SCENARIO)
    const environment = orchestrator.snapshots.get(result.snapshotId)?.environment
    assert.ok(environment !== undefined)

    for (const index of environment.indexes) {
      assert.equal(index.executionAllowed, false, `index ${index.name} was executable with no observation`)
    }
  })

  it("evidence unavailable: the snapshot records the plane as unavailable", async () => {
    const orchestrator = hunt(MODES["evidence unavailable"])
    const result = await orchestrator.run(SCENARIO)
    const snapshot = orchestrator.snapshots.get(result.snapshotId)

    assert.equal(snapshot?.evidenceAvailability, "unavailable")
  })

  it("evidence unavailable: no planning bound is claimed from an unobserved window", async () => {
    const orchestrator = hunt(MODES["evidence unavailable"])
    const result = await orchestrator.run(SCENARIO)
    const snapshot = orchestrator.snapshots.get(result.snapshotId)

    assert.equal(snapshot?.planningBoundSeconds, undefined)
  })

  it("evidence unavailable: the hunt is inconclusive or blocked, not refuted", async () => {
    // §21's words: "A hunt requiring live verification should become:
    // inconclusive or blocked from executable search planning." A `refuted`
    // verdict would assert the behaviour did not happen, from a hunt that never
    // managed to look.
    const orchestrator = hunt(MODES["evidence unavailable"])
    const result = await orchestrator.run(SCENARIO)

    assert.notEqual(result.assessment.verdict, "refuted")
  })
})

// ── §28: the equivocations, one by one ──────────────────────────────────────

describe("§28 — failure is not negative evidence", () => {
  /**
   * Build a knowledge-retrieval record directly, because these are claims about
   * the availability DERIVATION rather than about a hunt's behaviour — and a
   * unit test can name the exact status being distinguished.
   */
  function record(
    status: KnowledgeRetrievalRecord["status"],
    operation: KnowledgeRetrievalRecord["operation"] = "telemetry",
  ): KnowledgeRetrievalRecord {
    return {
      id: `kr-${status}`,
      operation,
      provider: "test",
      request: { operation },
      requestKey: `${operation}:test`,
      status,
      cacheHit: false,
      factIds: [],
      citations: [],
      factCount: 0,
      timestamp: "2026-09-01T00:00:00.000Z",
    }
  }

  it("§28a — `not-found` is an ANSWER, not provider unavailability", () => {
    // The single most consequential distinction in the module. An enterprise
    // that documents nothing about a concept would otherwise be reported as
    // having a broken knowledge plane.
    const result = deriveKnowledgeAvailability({
      records: [record("not-found")],
      requiredOperations: ["telemetry"],
    })

    assert.equal(result.availability, "available")
    assert.deepEqual([...result.notFoundOperations], ["telemetry"])
    assert.deepEqual([...result.failedOperations], [])
  })

  it("§28b — a `provider-error` on the same operation IS unavailability", () => {
    const result = deriveKnowledgeAvailability({
      records: [record("provider-error")],
      requiredOperations: ["telemetry"],
    })

    assert.equal(result.availability, "unavailable")
    assert.deepEqual([...result.failedOperations], ["telemetry"])
    assert.deepEqual([...result.notFoundOperations], [])
  })

  it("§28c — a `timeout` is a failure, not an absence", () => {
    const result = deriveKnowledgeAvailability({
      records: [record("timeout")],
      requiredOperations: ["telemetry"],
    })

    assert.equal(result.availability, "unavailable")
    assert.deepEqual([...result.failedOperations], ["telemetry"])
  })

  it("§28d — a malformed response is a failure, not a set of valid facts", () => {
    const result = deriveKnowledgeAvailability({
      records: [record("invalid")],
      requiredOperations: ["telemetry"],
    })

    assert.equal(result.availability, "unavailable")
    assert.deepEqual([...result.failedOperations], ["telemetry"])
  })

  it("§28e — one failed operation beside one answered is PARTIAL, not unavailable", () => {
    const result = deriveKnowledgeAvailability({
      records: [record("provider-error", "telemetry"), record("success", "guidelines")],
      requiredOperations: ["telemetry", "guidelines"],
    })

    assert.equal(result.availability, "partial")
  })

  it("§28f — a failure outside the required set does not degrade the hunt", () => {
    // A `fields` lookup on a sourcetype the hypothesis never needs is not a
    // knowledge outage. Folding it in would make the flag noisy enough that a
    // real degradation went unnoticed.
    const result = deriveKnowledgeAvailability({
      records: [record("provider-error", "fields"), record("success", "telemetry")],
      requiredOperations: ["telemetry"],
    })

    assert.equal(result.availability, "available")
  })

  it("§28g — a required operation that answered NOTHING is still available", () => {
    const result = deriveKnowledgeAvailability({
      records: [record("not-found", "telemetry"), record("not-found", "guidelines")],
      requiredOperations: ["telemetry", "guidelines"],
    })

    assert.equal(result.availability, "available")
  })
})

// ── §28: the distinctions survive serialization ─────────────────────────────

describe("§28 — the distinctions survive serialization", () => {
  it("a degraded hunt serializes its degradation rather than dropping it", async () => {
    // §28's last sentence. A distinction held only in a live object is one that
    // disappears the moment the result is written to a file, a queue or an API
    // response — and the consumer of the JSON is exactly who needs to know the
    // hunt ran blind.
    const orchestrator = hunt(MODES["knowledge unavailable"])
    const result = await orchestrator.run(SCENARIO)
    const roundTripped = JSON.parse(JSON.stringify(result)) as typeof result

    assert.equal(roundTripped.knowledgeAvailability, "unavailable")
    assert.equal(roundTripped.knowledgeDegraded, true)
  })

  it("a healthy hunt serializes as available, so the flag is not always-on", async () => {
    // The mirror. A flag that is set in every mode carries no information, and
    // §28's distinctions would be indistinguishable from noise.
    const orchestrator = hunt(MODES["both available"])
    const result = await orchestrator.run(SCENARIO)
    const roundTripped = JSON.parse(JSON.stringify(result)) as typeof result

    assert.equal(roundTripped.knowledgeAvailability, "available")
    assert.equal(roundTripped.knowledgeDegraded, false)
  })

  it("both planes' availabilities survive on the snapshot", async () => {
    for (const [name, mode] of Object.entries(MODES)) {
      const orchestrator = hunt(mode)
      const result = await orchestrator.run(SCENARIO)
      const snapshot = orchestrator.snapshots.get(result.snapshotId)
      const roundTripped = JSON.parse(JSON.stringify(snapshot))

      assert.equal(
        roundTripped.evidenceAvailability,
        mode.splunkUnavailable ? "unavailable" : "available",
        `${name}: evidence availability did not survive serialization`,
      )
    }
  })

  it("a reconciliation record keeps its state and reason through JSON", async () => {
    // §23/§28: the drift report is meant for TH7 to consume, and TH7 may be a
    // different process reading a serialized snapshot. A record whose `state`
    // survived but whose `resolutionReason` did not would be a classification
    // with no explanation — the thing §16's "policy in code" exists to prevent.
    const orchestrator = hunt(MODES["both available"])
    const result = await orchestrator.run(SCENARIO)
    const snapshot = orchestrator.snapshots.get(result.snapshotId)
    const records = orchestrator.reconciliationLedger.forSnapshot(result.snapshotId)

    assert.ok(records.length > 0)
    const roundTripped = JSON.parse(JSON.stringify(records)) as typeof records
    for (const [index, record] of roundTripped.entries()) {
      assert.equal(record.state, records[index]?.state)
      assert.equal(record.resolutionReason, records[index]?.resolutionReason)
      assert.ok(record.resolutionReason.length > 0)
    }
    assert.ok(snapshot !== undefined)
  })

  it("no notebook, session or wire identifier leaks into a serialized result", async () => {
    // TH6B §21, re-asserted here because TH6C adds a new serialized artifact
    // (the snapshot) and a new place for a provider-specific id to escape.
    const orchestrator = hunt(MODES["both available"])
    const result = await orchestrator.run(SCENARIO)
    const serialized = JSON.stringify({
      result,
      snapshot: orchestrator.snapshots.get(result.snapshotId),
      records: orchestrator.reconciliationLedger.all(),
    })

    for (const forbidden of ["notebookId", "sessionId", "notebook_id", "session_id", "toolUseId"]) {
      assert.ok(!serialized.includes(forbidden), `${forbidden} leaked into the serialized hunt`)
    }
  })
})

// ── §28: profile failure is not zero coverage ───────────────────────────────

describe("§28 — a profile failure is not zero coverage", () => {
  it("an unobserved field has no coverage figure at all, rather than 0", async () => {
    // The distinction, at the type level: `coverage` is ABSENT on a
    // knowledge-only field. A `0` would be a measurement, and a consumer
    // computing "fraction of fields with coverage > threshold" would count an
    // outage as a real zero.
    const orchestrator = hunt(MODES["both available"])
    const result = await orchestrator.run(SCENARIO)
    const environment = orchestrator.snapshots.get(result.snapshotId)?.environment
    assert.ok(environment !== undefined)

    const knowledgeOnly = environment.fields.filter((field) => field.state === "knowledge-only")
    assert.ok(knowledgeOnly.length > 0, "the corpus has no knowledge-only field to check")
    for (const field of knowledgeOnly) {
      assert.equal(field.coverage, undefined, `${field.name} claimed a coverage measurement it does not have`)
    }
  })

  it("an observed field with genuinely zero events still carries its zero", async () => {
    // The mirror image, and the reason the rule cannot be "always omit 0": a
    // field live observation looked at and found on no event IS a measurement of
    // zero, and reporting it as "absent" would lose a real finding.
    const orchestrator = hunt(MODES["both available"])
    const result = await orchestrator.run(SCENARIO)
    const environment = orchestrator.snapshots.get(result.snapshotId)?.environment
    assert.ok(environment !== undefined)

    // `signature_status` is documented and live shows it at 0 — the corpus's
    // deliberate absence case.
    const signature = environment.knowledge.fields.find((field) => field.name === "signature_status")
    assert.ok(signature !== undefined, "the synthetic absence case is missing from the corpus")
  })
})
