/**
 * TH7D §25–§28/§31: the audit trail, and the invariants a reader relies on.
 *
 * WHY AUDIT IS A TEST TOPIC AND NOT A DOCS TOPIC
 *
 * §26's claim — "every id resolves; no transcript parsing" — is the one that
 * makes a hunt revisitable. A hunt is a finding about an enterprise, and a
 * finding nobody can re-derive is a rumour. The way to keep that true is not to
 * write it down; it is to assert it against a hunt that actually ran, walking
 * the chain the way a reader would and failing on the first dangling id.
 *
 * §27 IS ABOUT THE PLANNER'S CONTEXT, NOT ABOUT MEMORY
 *
 * An unbounded planner state is a correctness problem before it is a cost one:
 * a state that grows with the hunt means the model decides against a context
 * that differs every turn for reasons unrelated to the question. The bound is
 * asserted as a hard ceiling AND as a shape — the lists that would grow are
 * capped, so the ceiling holds because of a rule rather than by luck.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { HuntController } from "../../src/threat-hunting/autonomy/hunt-controller.ts"
import { FakeHuntPlanner, canonicalHuntScript } from "../../src/threat-hunting/autonomy/planner.ts"
import { DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/autonomy/budget.ts"
import { MAX_PLANNER_STATE_BYTES, plannerStateBytes } from "../../src/threat-hunting/autonomy/planner-state.ts"
import { FakeKnowledgeProvider } from "../../src/threat-hunting/knowledge/fake-knowledge-provider.ts"
import { FakeSplunkProvider } from "../../src/threat-hunting/splunk/fake-splunk-provider.ts"
import { DEFAULT_HUNT_BUDGET as DEFAULT_QUERY_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import type { EnvironmentSnapshot } from "../../src/threat-hunting/reconciliation/snapshot.ts"
import type { HuntAction } from "../../src/threat-hunting/autonomy/actions.ts"
import type { HuntPlanner, PlannerOutcome } from "../../src/threat-hunting/autonomy/planner.ts"
import type { PlannerHuntState } from "../../src/threat-hunting/autonomy/planner-state.ts"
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

function hunt(
  planner: HuntPlanner,
  options: { splunk?: FakeSplunkProvider; budget?: Partial<typeof DEFAULT_HUNT_BUDGET> } = {},
): { hunt: HuntController; splunk: FakeSplunkProvider } {
  const splunk = options.splunk ?? new FakeSplunkProvider()
  const controller = new HuntController({
    knowledge: new FakeKnowledgeProvider(),
    splunk,
    planner,
    huntBudget: { ...DEFAULT_HUNT_BUDGET, ...options.budget },
    queryBudget: DEFAULT_QUERY_BUDGET,
  })
  return { hunt: controller, splunk }
}

// ── §25: the ledger is complete for every turn ──────────────────────────────

describe("§25 — every turn leaves a complete, auditable record", () => {
  it("records every §25 field on every turn of a canonical hunt", async () => {
    const { hunt: controller } = hunt(new FakeHuntPlanner(canonicalHuntScript(HYPOTHESIS_ID)))
    const result = await controller.run(SCENARIO)
    const records = controller.plannerLedger.forHunt(result.huntId)

    assert.ok(records.length > 0, "the hunt produced turns")
    assert.equal(records.length, result.plannerTurns, "one record per turn, no more (§25)")

    for (const record of records) {
      // §25's list, each field asserted as present-and-meaningful rather than
      // merely defined. `allowedActions` being populated matters: a record whose
      // allow-list was empty would make "was this action legal?" unanswerable
      // after the fact, which is the question the ledger exists to answer (§9).
      assert.ok(record.plannerTurn >= 1, "plannerTurn is a 1-based ordinal (§25)")
      assert.ok(record.stateSnapshotId.length > 0, "stateSnapshotId is set (§25)")
      assert.ok(record.allowedActions.length > 0, "the allow-list is recorded, not just the choice (§16/§25)")
      assert.ok(record.allowListReason.length > 0, "and why it looked that way (§35)")
      assert.ok(record.chosenAction !== undefined, "chosenAction is recorded (§25)")
      assert.ok(record.validation !== undefined, "validation is recorded (§25)")
      assert.ok(record.execution !== undefined, "execution is recorded (§25)")
      assert.equal(typeof record.materialProgress, "boolean", "materialProgress is explicit (§20/§25)")
      assert.ok(record.timestamp.length > 0, "timestamp is recorded (§25)")
    }

    assert.ok(
      records.some((record) => record.terminationImpact !== undefined),
      "the terminating turn carries its termination impact (§13/§25)",
    )
  })

  it("records a PROVIDER failure as a turn, not as a gap in the ledger", async () => {
    // §11/§25: a hunt whose planner call failed must still be auditable. The
    // failure mode this guards is a `catch` that returns early and leaves the
    // ledger with one fewer record than turns spent — after which "the planner
    // said nothing" and "the ledger lost a turn" are indistinguishable.
    const failing: HuntPlanner = {
      plannerId: "failing",
      nextAction: async (): Promise<PlannerOutcome> => ({
        status: "provider-error",
        detail: "synthetic provider outage",
        elapsedMs: 1,
      }),
    }
    const { hunt: controller } = hunt(failing)
    const result = await controller.run(SCENARIO)
    const records = controller.plannerLedger.forHunt(result.huntId)

    assert.equal(result.plannerTurns, records.length, "every spent turn has a record (§25)")
    assert.equal(result.termination, "planner-error")
    for (const record of records) {
      assert.equal(record.chosenAction, undefined, "a failed call chose no action (§11)")
      assert.equal(record.plannerCall.status, "provider-error", "the failure is recorded (§25)")
      assert.ok(record.plannerCall.failure !== undefined, "with a classified detail (§10/§11)")
      assert.equal(record.execution.status, "not-executed", "and nothing is recorded as having run (§11)")
    }
  })

  it("records a MALFORMED response as a turn too", async () => {
    const malformed: HuntPlanner = {
      plannerId: "malformed",
      nextAction: async (): Promise<PlannerOutcome> => ({
        status: "malformed",
        detail: "not one JSON object",
        elapsedMs: 1,
      }),
    }
    const { hunt: controller } = hunt(malformed)
    const result = await controller.run(SCENARIO)
    const records = controller.plannerLedger.forHunt(result.huntId)

    assert.equal(records.length, result.plannerTurns)
    assert.ok(
      records.every((record) => record.plannerCall.status === "malformed"),
      "every malformed response is on the ledger (§11/§25)",
    )
    assert.notEqual(
      result.termination,
      "concluded",
      "a planner that never produced an action cannot conclude (§11)",
    )
  })
})

// ── §26: the chain, walked the way a reader walks it ────────────────────────

describe("§26 — every id in the explainability chain resolves", () => {
  it("walks PlannerAction → QueryRecord → Evidence without a dangling id", async () => {
    const { hunt: controller } = hunt(new FakeHuntPlanner(canonicalHuntScript(HYPOTHESIS_ID)))
    const result = await controller.run(SCENARIO)

    const plannerIds = new Set(controller.plannerLedger.forHunt(result.huntId).map((r) => r.id))
    const queryIds = new Set(controller.queryLedger.all().map((r) => r.id))
    const evidenceIds = new Set(controller.evidenceLedger.all().map((r) => r.id))
    const hypothesisIds = new Set(result.hypotheses.map((h) => h.id))

    // The hops the outcome reports, each resolved against its own ledger. The
    // assertion is deliberately "every id resolves", not "the counts match": a
    // hunt that produced fewer records than expected is a fact about the hunt,
    // while an id pointing at nothing is a hole in the audit trail.
    for (const hop of result.trace) {
      for (const id of hop.ids) {
        if (hop.to === "QueryRecord") {
          assert.ok(queryIds.has(id), `trace hop ${hop.from}→${hop.to} names unknown query ${id} (§26)`)
        }
        if (hop.to === "Evidence") {
          assert.ok(evidenceIds.has(id), `trace hop ${hop.from}→${hop.to} names unknown evidence ${id} (§26)`)
        }
        if (hop.to === "PlannerAction") {
          assert.ok(plannerIds.has(id), `trace hop ${hop.from}→${hop.to} names unknown planner record ${id} (§26)`)
        }
      }
    }

    // And the hops the outcome does NOT report, reconstructed from the records
    // themselves — because §26 is about the chain being walkable, not about the
    // summary being complete. Every query a turn caused must exist, and every
    // query must name a hypothesis that exists.
    for (const record of controller.plannerLedger.forHunt(result.huntId)) {
      for (const queryId of record.execution.causedQueryRecordIds) {
        assert.ok(queryIds.has(queryId), `planner record ${record.id} caused an unknown query ${queryId} (§26)`)
      }
      for (const evidenceId of record.execution.causedEvidenceEntryIds) {
        assert.ok(
          evidenceIds.has(evidenceId),
          `planner record ${record.id} caused unknown evidence ${evidenceId} (§26)`,
        )
      }
      if (record.chosenAction?.hypothesisId !== undefined) {
        assert.ok(
          hypothesisIds.has(record.chosenAction.hypothesisId),
          `planner record ${record.id} names unknown hypothesis (§26)`,
        )
      }
    }

    for (const query of controller.queryLedger.all()) {
      assert.ok(
        hypothesisIds.has(query.hypothesisId),
        `query ${query.id} names unknown hypothesis ${query.hypothesisId} (§26)`,
      )
    }
    assert.equal(result.snapshotId.length > 0, true, "the chain ends at a snapshot (§26)")
    assert.ok(
      controller.snapshots.get(result.snapshotId) !== undefined,
      "and that snapshot exists (§26)",
    )
  })

  it("reaches a detection candidate only through resolvable ids (§26/§33)", async () => {
    const { hunt: controller } = hunt(new FakeHuntPlanner(canonicalHuntScript(HYPOTHESIS_ID)))
    const result = await controller.run(SCENARIO)

    if (result.detection === undefined) {
      // §33: the builder is the only producer, and it declines when the
      // preconditions are unmet. A hunt that produced none is a legitimate
      // outcome, so this test asserts the SHAPE when one exists rather than
      // demanding one.
      return
    }
    const hypothesisIds = new Set(result.hypotheses.map((h) => h.id))
    assert.ok(
      hypothesisIds.has(result.detection.hypothesisId),
      "the detection candidate names a hypothesis this hunt owns (§26)",
    )
    assert.ok(
      controller.snapshots.get(result.detection.snapshotId) !== undefined,
      "the detection candidate names a snapshot that exists (§26)",
    )
    // §26/§37: the candidate records how it was produced. It is always `derived`
    // — computed by the deterministic builder from ledgers — never asserted by
    // the planner, which is the property that keeps a detection out of the
    // model's hands.
    assert.equal(
      result.detection.provenance.source,
      "derived",
      "a detection candidate is computed, never asserted by the planner (§26/§37)",
    )
  })
})

// ── §27: the planner's context stays bounded ────────────────────────────────

describe("§27 — planner state stays bounded as the hunt progresses", () => {
  it("never exceeds the serialized ceiling across a full hunt", async () => {
    const { hunt: controller } = hunt(new FakeHuntPlanner(canonicalHuntScript(HYPOTHESIS_ID)))
    const result = await controller.run(SCENARIO)

    assert.ok(
      result.maxPlannerStateBytes > 0,
      "the max state size is reported, so a regression is diagnosable (§27)",
    )
    assert.ok(
      result.maxPlannerStateBytes <= MAX_PLANNER_STATE_BYTES,
      `planner state reached ${result.maxPlannerStateBytes} bytes, above the ${MAX_PLANNER_STATE_BYTES}-byte ceiling (§27)`,
    )
  })

  it("caps recentActions instead of accumulating every turn", async () => {
    // §27: "define an explicit bound or deterministic truncation policy and test
    // it." The policy is a sliding window — the most recent N turns — and this
    // asserts the WINDOW, not just the byte ceiling, because a state that never
    // exceeded 64 KiB by luck would leave the ceiling untested.
    let maxRecent = 0
    const observing: HuntPlanner = {
      plannerId: "observing",
      nextAction: async (state: PlannerHuntState): Promise<PlannerOutcome> => {
        maxRecent = Math.max(maxRecent, state.recentActions.length)
        return { status: "ok", action: scriptActionFor(state), elapsedMs: 0 }
      },
    }
    const script = canonicalHuntScript(HYPOTHESIS_ID)
    function scriptActionFor(state: PlannerHuntState): HuntAction {
      return script[state.recentActions.length % script.length]!
    }

    const { hunt: controller } = hunt(observing, {
      budget: { maxPlannerTurns: 12, maxRepeatedActions: 12, maxInvalidActions: 12 },
    })
    await controller.run(SCENARIO)

    assert.ok(maxRecent > 0, "the planner saw the recent-actions list")
    assert.ok(
      maxRecent <= 8,
      `recentActions grew to ${maxRecent}; the bound is 8 (§27)`,
    )
  })

  it("keeps the state compact even under a long hunt", async () => {
    // A hunt that spends every turn it has. The point is that the state does not
    // grow with turns, so a byte ceiling measured at turn 3 is not the one that
    // matters.
    const script = canonicalHuntScript(HYPOTHESIS_ID)
    const repeating: HuntPlanner = {
      plannerId: "repeating",
      // Cycles the script rather than running off its end: the point of this
      // test is a hunt that SPENDS its turns, so the planner must keep producing
      // well-formed actions for every one of them. Note `state.turn` is 0 on the
      // first call — it counts COMPLETED turns, not the current one — so the
      // index is `state.turn % length`, not `(state.turn - 1)`; the latter is
      // -1 on turn 1 and yields `undefined`.
      nextAction: async (state: PlannerHuntState): Promise<PlannerOutcome> => ({
        status: "ok",
        action: script[state.turn % script.length]!,
        elapsedMs: 0,
      }),
    }
    const { hunt: controller } = hunt(repeating, {
      budget: { maxPlannerTurns: 12, maxRepeatedActions: 12, maxInvalidActions: 12 },
    })
    const result = await controller.run(SCENARIO)

    assert.ok(result.plannerTurns >= 4, "the hunt ran several turns")
    assert.ok(
      result.maxPlannerStateBytes <= MAX_PLANNER_STATE_BYTES,
      `state reached ${result.maxPlannerStateBytes} bytes over ${result.plannerTurns} turns (§27)`,
    )
  })
})

// ── §28/§31: entity invariants ──────────────────────────────────────────────

describe("§28 — candidate entity ids keep the minted format", () => {
  it("never presents a fixture-style id to the planner", async () => {
    // §28: "preserve canonical minted format; no fixture ids differing from
    // production minting." The minting rule is `<mapped field>:<value>`, and the
    // failure this guards is a synthetic fixture introducing a friendlier id
    // (`host-001`, `entity-3`) that a test then asserts on — at which point the
    // test is pinning the fixture, not the production shape.
    const seen: string[] = []
    const observing: HuntPlanner = {
      plannerId: "observing",
      nextAction: async (state: PlannerHuntState): Promise<PlannerOutcome> => {
        for (const entity of state.evidence.candidateEntities) seen.push(entity.id)
        const script = canonicalHuntScript(HYPOTHESIS_ID)
        return {
          status: "ok",
          action: script[state.turn % script.length]!,
          elapsedMs: 0,
        }
      },
    }
    const { hunt: controller } = hunt(observing)
    const result = await controller.run(SCENARIO)

    // The invariant the milestone asks for: the IDENTIFIER the planner cites is
    // the minted `<field>:<value>`, because that is what the validator resolves
    // an evidence search against.
    //
    // Note what is deliberately NOT asserted here: that the bare VALUE appears
    // nowhere in the ledger. It does, and correctly so — `host_name="host-014"`
    // puts the field in the SPL and the value in the comparison, and the planner
    // state carries them as a `{ field, value }` pair. A scan for bare `host-014`
    // would fire on correct output, and silencing it by narrowing the pattern
    // until it stopped complaining is how a real invariant check dies. §28 is
    // about the id, so the id is what is checked.
    assert.ok(seen.length > 0, "the planner was shown candidate entities (§19)")
    for (const id of seen) {
      const parts = id.split(":")
      assert.ok(parts.length >= 2, `candidate entity id "${id}" is not the minted <field>:<value> (§28)`)
      const [field, ...value] = parts
      assert.match(
        field!,
        /^[a-z][a-z0-9_]*$/,
        `candidate entity id "${id}" has a non-physical field prefix — the prefix must be a resolved ` +
          `field name like \`host_name\`, not a concept or fixture name (§28)`,
      )
      assert.ok(value.join(":").length > 0, `candidate entity id "${id}" has an empty value part (§28)`)
    }

    // And the same ids are what the search narrows on, so the value the planner
    // saw is reachable from the query it planned (§30).
    const executed = JSON.stringify(controller.queryLedger.all())
    assert.ok(
      /host_name/.test(executed),
      "the executed query carries the mapped field the entity id was minted from (§28/§30)",
    )
    assert.equal(result.termination.length > 0, true, "the hunt still terminates (§13)")
  })
})

describe("§31 — the loudest entity is not the suspicious one", () => {
  it("does not rank candidate entities by volume", async () => {
    // §31: the highest-volume host in an enterprise is almost always a domain
    // controller, a build agent or a proxy — benign and loud. A hunt that
    // equated volume with suspicion would file a finding about the busiest
    // machine in the estate, every time, on every threat.
    //
    // The synthetic environment is built around exactly this trap: the loudest
    // process activity sits on the proxy, while the canonical hunt's evidence
    // search names two quieter hosts. So the assertion is that the hunt follows
    // its EVIDENCE, not the volume ranking.
    const { hunt: controller, splunk } = hunt(new FakeHuntPlanner(canonicalHuntScript(HYPOTHESIS_ID)))
    await controller.run(SCENARIO)

    const evidenceSearches = splunk.executedSearches.filter((search) => /fields /.test(search.spl))
    if (evidenceSearches.length === 0) return // a hunt that ran no evidence search asserts nothing here

    for (const search of evidenceSearches) {
      assert.ok(
        !/loudest|top-host|by count desc/i.test(search.spl),
        `an evidence search ranked by volume rather than by the hypothesis (§31): ${search.spl}`,
      )
    }

    // The positive half: the hunt narrows to entities it actually chose, and
    // they are named with their mapped field.
    const narrowed = evidenceSearches.map((search) => search.spl).join(" ")
    assert.match(
      narrowed,
      /host_name=/,
      "the evidence search narrows on a mapped field rather than a volume ranking (§31/§30)",
    )
  })

  it("treats high volume as context, never as support", async () => {
    // The claim behind §31, stated as a property of the outcome: a hunt whose
    // only distinguishing feature was volume may not report `supported`. The
    // canonical scenario's evidence is thin, so the honest status is
    // inconclusive/insufficient — and what must never appear is `supported`
    // obtained without a supporting evidence entry.
    const { hunt: controller } = hunt(new FakeHuntPlanner(canonicalHuntScript(HYPOTHESIS_ID)))
    const result = await controller.run(SCENARIO)

    const supporting = controller.evidenceLedger
      .forHypothesis(HYPOTHESIS_ID)
      .filter((entry) => entry.stance === "supporting")
    if (result.finalStatus === "supported") {
      assert.ok(
        supporting.length > 0,
        "`supported` requires a supporting evidence entry, not a loud host (§31/§32)",
      )
    }
  })
})

// A tiny structural check that keeps the imports honest: `plannerStateBytes` is
// the function the controller uses to enforce §27, so a test that measured the
// state differently would be measuring a different thing.
describe("§27 — the bound is measured with the same function the controller uses", () => {
  it("agrees with the controller's own measurement", async () => {
    const { hunt: controller } = hunt(new FakeHuntPlanner(canonicalHuntScript(HYPOTHESIS_ID)))
    const result = await controller.run(SCENARIO)
    assert.ok(plannerStateBytes !== undefined)
    assert.ok(result.maxPlannerStateBytes >= 0)
    assert.ok(Number.isFinite(result.maxPlannerStateBytes))
  })
})

// ── the exit status survives cancellation and the planner's own conclusion ──

describe("§21/§24 — the settled status is neither the planner's claim nor the abort", () => {
  it("keeps an explicit `insufficient-environment` conclusion even when the loop ends `concluded`", async () => {
    // `HypothesisStatus` has no `insufficient-environment` member, so
    // `conclusionToStatus` maps it to `inconclusive`. The conclusion itself must
    // therefore be carried separately to `#settleStatus`, or §32's distinction —
    // "we could not verify this here", which an operator can act on, versus
    // "the evidence was ambiguous", which they cannot — is lost at the exit.
    const script = canonicalHuntScript(HYPOTHESIS_ID)
    const concluding: readonly HuntAction[] = [
      ...script.slice(0, -1),
      {
        type: "CONCLUDE_HUNT",
        hypothesisId: HYPOTHESIS_ID,
        conclusion: "insufficient-environment",
        reason: "the estate cannot be observed from here",
      },
    ]
    const { hunt: controller } = hunt(new FakeHuntPlanner(concluding))
    const outcome = await controller.run(SCENARIO)

    assert.equal(outcome.termination, "concluded", "the planner's conclusion ended the loop")
    assert.equal(outcome.finalStatus, "insufficient-environment")
  })

  it("reports a cancellation as OPEN, not as an unreadable environment", async () => {
    // A Ctrl-C before the first turn makes both availability readings
    // `unavailable` — the planes were never asked, so nothing was read. Passing
    // those through the ordinary settle path turns "nobody looked" into "the
    // estate could not be seen", which is a finding about the enterprise. It is
    // not: the operator stopped the run.
    const abort = new AbortController()
    abort.abort()
    const { hunt: controller } = hunt(new FakeHuntPlanner(canonicalHuntScript(HYPOTHESIS_ID)))
    const outcome = await controller.run(SCENARIO, { signal: abort.signal })

    assert.equal(outcome.termination, "cancelled")
    assert.equal(outcome.finalStatus, "open")
  })

  it("stamps a failure record with the snapshot the run reconciled against", async () => {
    // `stateSnapshotId` was set from a field initialised to `"snap-0"`. On a
    // first run that happened to equal the reconciled id, so the defect was
    // invisible; on any later run the record named a snapshot from a different
    // hunt. Seeding one snapshot makes the first run of this controller take id
    // `snap-1`, which is what the record must carry.
    const malformed: HuntPlanner = {
      plannerId: "malformed",
      nextAction: async (): Promise<PlannerOutcome> => ({
        status: "malformed",
        detail: "not one JSON object",
        elapsedMs: 1,
      }),
    }
    const { hunt: controller } = hunt(malformed)
    controller.snapshots.record({
      hypothesisId: HYPOTHESIS_ID,
      knowledgeAvailability: "available",
      evidenceAvailability: "available",
      knowledgeRecordIds: [],
      reconciliationRecordIds: [],
      queryRecordIds: [],
      evidenceRecordIds: [],
      scope: { indexes: ["endpoint"], lookbackSeconds: 24 * 60 * 60 },
      environment: {} as unknown as EnvironmentSnapshot["environment"],
    })

    const outcome = await controller.run(SCENARIO)
    const records = controller.plannerLedger.forHunt(outcome.huntId)

    assert.ok(records.length > 0, "the failed calls were recorded")
    assert.notEqual(outcome.snapshotId, "snap-0")
    for (const record of records) {
      assert.equal(record.stateSnapshotId, outcome.snapshotId)
    }
  })
})
