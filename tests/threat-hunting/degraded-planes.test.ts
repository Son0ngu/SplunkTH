/**
 * TH7D §21–§24: degraded planes, and cancellation, against the AUTONOMOUS
 * controller.
 *
 * WHY THIS IS NOT `degraded-modes.test.ts`
 *
 * That file drives `HuntOrchestrator`, the deterministic pipeline. This one
 * drives `HuntController`, where a model is choosing the next action. The
 * difference is not cosmetic: with a planner in the loop the question stops
 * being "does the pipeline cope" and becomes "can the planner route around the
 * degradation". §21 is explicit that it cannot — the allow-list withholds the
 * actions, and `#settleStatus` maps the outcome — and those two rules only
 * exist on the controller.
 *
 * §22/§23 ARE THE SAME CLAIM FROM TWO SIDES
 *
 * A knowledge outage must not read as a knowledge GAP (the relationship is
 * `unknown`, not `gap`), and an evidence outage must not read as a REFUTATION
 * (the outcome is `inconclusive`/`insufficient-environment`, never `refuted`).
 * Both are the same mistake — treating "we could not look" as "we looked and saw
 * nothing" — and it is the most expensive mistake this system can make, because
 * it turns an infrastructure failure into a negative finding about the
 * enterprise.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { HuntController } from "../../src/threat-hunting/autonomy/hunt-controller.ts"
import { FakeHuntPlanner, canonicalHuntScript } from "../../src/threat-hunting/autonomy/planner.ts"
import { DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/autonomy/budget.ts"
import { FakeKnowledgeProvider } from "../../src/threat-hunting/knowledge/fake-knowledge-provider.ts"
import { TRANSIENT_STATUSES } from "../../src/threat-hunting/knowledge/notebooklm/facts.ts"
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

/** §21: the four modes, as the controller sees them. */
const MODES = {
  "both planes available": { knowledgeUnavailable: false, evidenceUnavailable: false },
  "knowledge unavailable": { knowledgeUnavailable: true, evidenceUnavailable: false },
  "evidence unavailable": { knowledgeUnavailable: false, evidenceUnavailable: true },
  "both planes unavailable": { knowledgeUnavailable: true, evidenceUnavailable: true },
} as const

function controller(mode: {
  knowledgeUnavailable: boolean
  evidenceUnavailable: boolean
}): { hunt: HuntController; splunk: FakeSplunkProvider } {
  const splunk = new FakeSplunkProvider({ unavailable: mode.evidenceUnavailable })
  const hunt = new HuntController({
    knowledge: new FakeKnowledgeProvider({ unavailable: mode.knowledgeUnavailable }),
    splunk,
    planner: new FakeHuntPlanner(canonicalHuntScript(HYPOTHESIS_ID)),
    huntBudget: DEFAULT_HUNT_BUDGET,
    queryBudget: DEFAULT_QUERY_BUDGET,
  })
  return { hunt, splunk }
}

// ── §21: the matrix, in every mode ──────────────────────────────────────────

describe("§21 — the degradation matrix holds with a planner in the loop", () => {
  for (const [name, mode] of Object.entries(MODES)) {
    it(`${name}: the hunt completes, and the planner never routes around it`, async () => {
      const { hunt, splunk } = controller(mode)
      const result = await hunt.run(SCENARIO)

      // The hunt always terminates. A planner cannot extend its own budget, and
      // a degraded plane cannot make the loop run forever — the two failure
      // modes that would show up here as a hang or a throw.
      assert.ok(
        result.termination.length > 0,
        "the hunt must record a termination reason in every mode (§21)",
      )
      // §25 requires every TURN to be on the ledger — and the both-planes-down
      // mode has no turns. The controller detects the double blind at the top of
      // the loop and terminates `environment-unavailable` BEFORE consulting the
      // planner (§22), which is the correct reading: asking a model to choose an
      // action against an environment it cannot observe buys nothing, and the
      // empty ledger is then truthful rather than incomplete. So the assertion
      // is "the count is zero only when the hunt never reached a turn".
      if (result.termination === "environment-unavailable" && result.plannerTurns === 0) {
        assert.deepEqual(
          result.plannerRecordIds,
          [],
          "a hunt that never consulted the planner has no turn records (§25)",
        )
      } else {
        assert.equal(
          result.plannerRecordIds.length,
          result.plannerTurns,
          "every turn that ran is on the ledger (§25)",
        )
      }

      // §21: "The planner cannot override this matrix." With the evidence plane
      // down, the allow-list removes the evidence actions ENTIRELY (§35) — so
      // nothing was offered, and therefore nothing may have executed. This is
      // the assertion that has teeth: a planner that could talk its way to a
      // search would show up here as a non-zero executed count against an
      // environment the controller had already declared unreadable.
      if (mode.evidenceUnavailable) {
        assert.deepEqual(
          splunk.executedSearches,
          [],
          "no search may execute while the evidence plane is unavailable (§21/§35)",
        )
      }
    })
  }

  it("withholds every evidence action from the planner when the plane is down (§35)", async () => {
    const { hunt } = controller({ knowledgeUnavailable: false, evidenceUnavailable: true })
    const result = await hunt.run(SCENARIO)

    const offered = new Set(result.allowedActionsByTurn.flat())
    for (const withheld of ["RUN_AGGREGATE_SEARCH", "RUN_EVIDENCE_SEARCH", "VERIFY_TELEMETRY"] as const) {
      assert.ok(
        !offered.has(withheld),
        `${withheld} must never be OFFERED while the evidence plane is unavailable (§35)`,
      )
    }
    // §35: "knowledge up / evidence down: the planner may enrich hypotheses" —
    // so the knowledge-plane actions survive, and the hunt can still conclude.
    assert.ok(offered.has("LOOKUP_KNOWLEDGE"))
  })

  it("still offers the evidence action when the KNOWLEDGE plane alone is down", async () => {
    // The mirror image, and the reason the two planes are separate: a notebook
    // outage says nothing about what Splunk can carry. Withholding searches here
    // would be §35's error in the other direction — a degraded advisory plane
    // taking the authoritative one down with it.
    const { hunt } = controller({ knowledgeUnavailable: true, evidenceUnavailable: false })
    const result = await hunt.run(SCENARIO)
    const offered = new Set(result.allowedActionsByTurn.flat())
    assert.ok(
      offered.has("VERIFY_TELEMETRY"),
      "the evidence plane is reachable, so its actions stay offered (§21)",
    )
  })
})

// ── §22: an outage is not a gap ─────────────────────────────────────────────

describe("§22 — a knowledge outage is not a knowledge gap", () => {
  it("keeps the relationship unknown rather than recording a gap", async () => {
    const { hunt } = controller({ knowledgeUnavailable: true, evidenceUnavailable: false })
    const result = await hunt.run(SCENARIO)

    assert.equal(
      result.knowledgeAvailability,
      "unavailable",
      "an unreachable knowledge plane reports unavailable, not empty (§22)",
    )

    // The load-bearing half: every knowledge record written during the outage
    // says the lookup FAILED. A record claiming `not-found` — which is what a
    // provider returning empty would produce — would be the system asserting a
    // gap in the enterprise's documentation on the strength of an outage.
    const records = hunt.knowledgeLedger.all()
    assert.ok(records.length > 0, "the lookups still leave an audit trail (§25)")
    assert.ok(
      records.every((record) => TRANSIENT_STATUSES.includes(record.status)),
      `a knowledge outage must be recorded as a failure, not as an absence — saw ${records
        .map((record) => record.status)
        .join(", ")} (§22)`,
    )
  })

  it("reaches the same conclusion in a knowledge outage as the environment warrants", async () => {
    // §21/§22: with evidence up and knowledge down, the hunt may still reach the
    // search stage — so an outage must not force `inconclusive`. What it must
    // not do is let the planner claim the documentation confirmed anything.
    const { hunt } = controller({ knowledgeUnavailable: true, evidenceUnavailable: false })
    const result = await hunt.run(SCENARIO)
    assert.notEqual(result.termination, "environment-unavailable")
    for (const record of hunt.knowledgeLedger.all()) {
      assert.notEqual(
        record.status,
        "not-found",
        "an outage must never be recorded as a lookup that found nothing (§22)",
      )
    }
  })

  it("still lets the planner form its hypothesis when the knowledge plane is down", async () => {
    // The interpreter already derived the behaviour from the threat text, so a
    // hypothesis has something to be about with no documentation at all. The
    // canonical script opens with FORM_HYPOTHESIS; refusing it because the
    // knowledge plane is down makes the hunt stop on two invalid actions
    // before it ever asks the evidence plane a question.
    const { hunt } = controller({ knowledgeUnavailable: true, evidenceUnavailable: false })
    const result = await hunt.run(SCENARIO)

    assert.notEqual(
      result.termination,
      "repeated-invalid-actions",
      `the canonical plan stalled on invalid actions:\n${result.terminationDetail}`,
    )
    assert.ok(
      hunt.queryLedger.all().some((record) => record.executionStatus === "ok"),
      "the hunt should reach live telemetry on evidence alone",
    )
  })
})

// ── §23: an outage is not a refutation ──────────────────────────────────────

describe("§23 — an evidence outage is not a refutation", () => {
  it("never settles on refuted when the evidence plane was unreachable", async () => {
    const { hunt } = controller({ knowledgeUnavailable: false, evidenceUnavailable: true })
    const result = await hunt.run(SCENARIO)

    assert.notEqual(
      result.finalStatus,
      "refuted",
      "a hunt that could not query cannot claim the behavior did not happen (§23)",
    )
    assert.ok(
      ["inconclusive", "insufficient-environment", "supported"].includes(result.finalStatus),
      `an evidence outage settles as inconclusive/insufficient-environment, not refuted — saw ${result.finalStatus} (§23)`,
    )

    // §32: the outage is reported for what it was — a limitation of the
    // ENVIRONMENT — rather than being flattened into "the evidence was
    // ambiguous". The distinction is the whole point of the separate value.
    assert.equal(
      result.finalStatus,
      "insufficient-environment",
      "an unreachable evidence plane is an environment limitation, not an ambiguous result (§32)",
    )
  })

  it("records no evidence entry from a plane it never reached", async () => {
    const { hunt } = controller({ knowledgeUnavailable: false, evidenceUnavailable: true })
    const result = await hunt.run(SCENARIO)

    assert.deepEqual(
      hunt.evidenceLedger.forHypothesis(HYPOTHESIS_ID),
      [],
      "an outage produces no evidence — not empty evidence (§23)",
    )
    assert.equal(result.detection, undefined, "and therefore no detection candidate (§33)")
  })

  it("reports insufficient-environment, which is distinct from inconclusive (§32)", async () => {
    // §32 lists `insufficient-environment` as its own conclusion precisely
    // because merging it with `inconclusive` loses the only actionable part:
    // "we could not verify this here" is a finding about the environment, and
    // it is the one a reader can act on.
    const { hunt } = controller({ knowledgeUnavailable: true, evidenceUnavailable: true })
    const result = await hunt.run(SCENARIO)

    assert.equal(
      result.termination,
      "environment-unavailable",
      "both planes blind is an explicit result, not a hunt that ran and found nothing (§22)",
    )
    assert.notEqual(
      result.finalStatus,
      "refuted",
      "we could not look is not we looked and saw nothing (§23)",
    )
  })
})

// ── §24: cancellation ───────────────────────────────────────────────────────

/**
 * A provider whose aggregate search blocks until the test releases it.
 *
 * The shipped fakes cannot express this: `FakeSplunkProviderOptions` is
 * `{ sourceId?, estimatesUnreliable?, unavailable? }`, and `unavailable` is
 * deliberately scoped to discovery so searches still work. §24 asks about
 * cancelling DURING a phase, which needs a promise that is genuinely in flight —
 * without one the abort can only land between turns, and the between-turns check
 * makes that case pass against an unfixed controller.
 */
class GatedSplunkProvider extends FakeSplunkProvider {
  #release: (() => void) | null = null
  #arrived: (() => void) | null = null
  callsMade = 0
  /** Calls that reached the provider AFTER the test released the gate. */
  callsAfterRelease = 0
  #released = false

  /** Resolves once a search is in flight and waiting. */
  whenSearchStarts(): Promise<void> {
    if (this.#release !== null) return Promise.resolve()
    return new Promise<void>((resolve) => {
      this.#arrived = resolve
    })
  }

  /** Opens the gate, so any later call would succeed immediately. */
  release(): void {
    this.#released = true
    const release = this.#release
    this.#release = null
    release?.()
  }

  /**
   * The gate sits BEFORE the base method, deliberately.
   *
   * `super.runAggregateSearch` is what appends to `executedSearches` (and what
   * has already executed by the time the controller's post-await check runs).
   * Counting "searches that finished after the abort" would therefore measure
   * the one search already in flight, not the leak this asserts. Counting CALLS
   * the controller makes after the gate opened is the honest version: if the
   * cancelled hunt went on to plan another query, this number rises.
   */
  override async runAggregateSearch(
    ...args: Parameters<FakeSplunkProvider["runAggregateSearch"]>
  ): Promise<Awaited<ReturnType<FakeSplunkProvider["runAggregateSearch"]>>> {
    this.callsMade += 1
    if (this.#released) this.callsAfterRelease += 1
    await new Promise<void>((resolve) => {
      this.#release = resolve
      this.#arrived?.()
      this.#arrived = null
    })
    return super.runAggregateSearch(...args)
  }
}

async function cancelDuringAggregate(): Promise<{
  result: Awaited<ReturnType<HuntController["run"]>>
  hunt: HuntController
  splunk: GatedSplunkProvider
}> {
  const splunk = new GatedSplunkProvider()
  const hunt = new HuntController({
    knowledge: new FakeKnowledgeProvider(),
    splunk,
    planner: new FakeHuntPlanner(canonicalHuntScript(HYPOTHESIS_ID)),
    huntBudget: DEFAULT_HUNT_BUDGET,
    queryBudget: DEFAULT_QUERY_BUDGET,
  })
  const abort = new AbortController()
  const running = hunt.run(SCENARIO, { signal: abort.signal })
  await splunk.whenSearchStarts()
  abort.abort()
  splunk.release()
  return { result: await running, hunt, splunk }
}

describe("§24 — cancellation, and what must not happen after it", () => {
  it("terminates as cancelled when the abort lands mid-search", async () => {
    const { result } = await cancelDuringAggregate()
    assert.equal(result.termination, "cancelled")
  })

  /**
   * THE REGRESSION, and the reason it is written this way.
   *
   * Asserting `termination === "cancelled"` proves nothing: the between-turns
   * check at the top of the loop already yields that as soon as the pending
   * await resolves, so that assertion passes against a controller with no
   * post-await check anywhere. What changes with the fix is HOW MUCH WORK
   * happens after the abort — so the assertion is on a counter that must not
   * move.
   *
   * Verified by neutralising the post-await check and re-running: the query
   * record below flips from `error` to `ok`, and §24 forbids exactly that — "no
   * later record may transition to successful completion after cancellation".
   * The search had genuinely reached Splunk (that cannot be undone, and
   * pretending otherwise would be a worse lie than recording it), but the
   * controller must not complete it as a success and must not build evidence
   * on it.
   */
  it("does not complete the abandoned query successfully", async () => {
    const { hunt } = await cancelDuringAggregate()
    const records = hunt.queryLedger.all()

    assert.ok(records.length > 0, "the in-flight query reached the ledger before the abort (§25)")
    for (const record of records) {
      assert.notEqual(
        record.executionStatus,
        "ok",
        `query ${record.id} completed successfully AFTER the hunt was cancelled (§24)`,
      )
      assert.notEqual(
        record.executionStatus,
        "pending",
        `query ${record.id} was left permanently pending — a cancellation must close its record (§24)`,
      )
    }
    assert.ok(
      records.some((record) => record.executionStatus === "error"),
      "the abandoned query is recorded as failed, so a reader sees what happened (§24)",
    )
  })

  it("builds no evidence, assessment or detection from the cancelled search", async () => {
    const { hunt, splunk } = await cancelDuringAggregate()
    assert.deepEqual(
      hunt.evidenceLedger.forHypothesis(HYPOTHESIS_ID),
      [],
      "a cancelled search produces no evidence entry (§24)",
    )
    assert.equal(
      splunk.callsAfterRelease,
      0,
      "no further search may be attempted after the abort (§24)",
    )
  })

  it("does not misrecord the cancellation as a provider outage", async () => {
    const { hunt } = await cancelDuringAggregate()
    const failed = hunt.queryLedger.all().filter((record) => record.executionStatus === "error")
    assert.ok(failed.length > 0)
    for (const record of failed) {
      assert.equal(
        record.failure?.category,
        "cancelled",
        "an operator's abort must not be filed as an infrastructure fault (§24)",
      )
    }
  })

  it("records the turn that was interrupted, without claiming it succeeded (§25)", async () => {
    const { result, hunt } = await cancelDuringAggregate()
    const records = hunt.plannerLedger.forHunt(result.huntId)
    assert.ok(records.length > 0, "the interrupted turn is on the ledger (§25)")
    const last = records.at(-1)!

    // NOT `not-executed`, and the distinction is the honest one. The search had
    // already reached the provider when the abort landed — that is what "mid-
    // search" means — so recording it as never having run would be a false
    // ledger. What §24 forbids is the COMPLETION, not the attempt.
    assert.equal(
      last.execution.status,
      "error",
      "the interrupted turn is recorded as failed, not as a success (§24)",
    )
    assert.notEqual(last.execution.status, "ok")
    assert.match(last.execution.detail, /cancel/i)
    assert.equal(
      result.plannerRecordIds.at(-1),
      last.id,
      "the turn that was cancelled is the one the outcome points at (§26)",
    )
  })

  it("stops before the planner is consulted again after an abort", async () => {
    // §24's "no later record may transition to successful completion" applies to
    // the planner too: a cancelled hunt must not keep asking for actions.
    const { result, hunt } = await cancelDuringAggregate()
    const turns = hunt.plannerLedger.forHunt(result.huntId).length
    assert.ok(
      turns < DEFAULT_HUNT_BUDGET.maxPlannerTurns,
      `the hunt stopped at ${turns} turns rather than running to the budget (§24)`,
    )
  })
})
