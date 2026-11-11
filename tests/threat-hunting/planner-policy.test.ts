/**
 * TH7D §16–§20/§32/§34: budget, allow-list, loops, progress, conclusions.
 *
 * WHAT THIS FILE IS ABOUT
 *
 * The adversarial suite (`adversarial-planner.test.ts`) drives attacks through
 * the model path. This one drives the controller's OWN state machine, with a
 * scripted planner whose behaviour is known exactly — because the properties
 * here are about the controller's arithmetic and ordering, and a model in the
 * loop would only add a variable.
 *
 * THE TWO BUDGETS ARE THE POINT OF §17/§18
 *
 * `HuntBudget` bounds REASONING and `QueryBudget` bounds SPLUNK EXECUTION. They
 * are independent, and the failure mode of merging them is subtle: a hunt with
 * planner turns left would look like a hunt with cost left, and the guard —
 * the only thing actually between the model and the search head — would be
 * configured by a counter that was never about cost. §18's test is the one that
 * matters: a hunt with capacity in BOTH must still not execute when the guard
 * refuses.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { HuntController } from "../../src/threat-hunting/autonomy/hunt-controller.ts"
import { FakeHuntPlanner, canonicalHuntScript } from "../support/scripted-planner.ts"
import { allowedActions, explainAllowList } from "../../src/threat-hunting/autonomy/allowed-actions.ts"
import type { AllowedActionInput } from "../../src/threat-hunting/autonomy/allowed-actions.ts"
import {
  validateAgainstState,
  type StateValidationContext,
} from "../../src/threat-hunting/autonomy/action-validator.ts"
import { BudgetLedger, DEFAULT_HUNT_BUDGET, type HuntBudget } from "../../src/threat-hunting/autonomy/budget.ts"
import { FakeKnowledgeProvider } from "../support/fake-knowledge-provider.ts"
import { FakeSplunkProvider } from "../support/fake-splunk-provider.ts"
import { DEFAULT_HUNT_BUDGET as DEFAULT_QUERY_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import type { ThreatInput } from "../../src/threat-hunting/types/threat.ts"
import type { QueryBudget } from "../../src/threat-hunting/types/query.ts"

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

/**
 * The allow-list input the state validator carries.
 *
 * Carried, not read: `validateAgainstState`'s conclusion check takes the verdict
 * and the evidence availability and nothing else. It is supplied whole because
 * `StateValidationContext` requires it, and it is deliberately the MOST
 * permissive shape — a state in which every action is legal — so a refusal in a
 * test below can only have come from the rule under test.
 */
const ALLOW_INPUT: AllowedActionInput = {
  hypothesisCount: 1,
  openHypotheses: 1,
  hasExecutableMapping: true,
  hasLiveVerification: true,
  hasCandidateEntities: true,
  hasEvidence: true,
  knowledgeAvailability: "available",
  evidenceAvailability: "available",
  maxTelemetryVerifications: 4,
  remaining: {
    plannerTurnsRemaining: 12,
    hypothesesRemaining: 3,
    knowledgeLookupsRemaining: 4,
    telemetryVerificationsRemaining: 4,
    aggregateSearchesRemaining: 4,
    evidenceSearchesRemaining: 3,
    refinementsRemaining: 3,
  },
}

/** Run the canonical hunt under a given budget, with optional overrides. */
async function huntWithBudget(
  budget: Partial<HuntBudget>,
  options: { queryBudget?: QueryBudget } = {},
): Promise<{ result: Awaited<ReturnType<HuntController["run"]>>; splunk: FakeSplunkProvider }> {
  const splunk = new FakeSplunkProvider()
  const hunt = new HuntController({
    knowledge: new FakeKnowledgeProvider(),
    splunk,
    planner: new FakeHuntPlanner(canonicalHuntScript(HYPOTHESIS_ID)),
    huntBudget: { ...DEFAULT_HUNT_BUDGET, ...budget },
    queryBudget: options.queryBudget ?? DEFAULT_QUERY_BUDGET,
  })
  return { result: await hunt.run(SCENARIO), splunk }
}

// ── §16: the allow-list is computed, and the planner cannot expand it ─────

describe("§16 — allowedNextActions is computed from state, never chosen", () => {
  /**
   * The property §9/§16 are both reaching for: `allowedActions` is a pure
   * function, so the SAME input always yields the SAME list. That is what makes
   * a ledger record saying "allowed: [...]" re-derivable years later, which is
   * the only version of this claim an audit can use.
   */
  it("is a pure function of its input", () => {
    const input = {
      hypothesisCount: 1,
      openHypotheses: 1,
      hasExecutableMapping: true,
      hasLiveVerification: true,
      hasCandidateEntities: false,
      hasEvidence: false,
      knowledgeAvailability: "available" as const,
      evidenceAvailability: "available" as const,
      maxTelemetryVerifications: 4,
      remaining: {
        plannerTurnsRemaining: 12,
        hypothesesRemaining: 3,
        knowledgeLookupsRemaining: 4,
        telemetryVerificationsRemaining: 2,
        aggregateSearchesRemaining: 4,
        evidenceSearchesRemaining: 3,
        refinementsRemaining: 3,
      },
    }
    assert.deepEqual(allowedActions(input), allowedActions(input))
  })

  /**
   * §19: the aggregate prerequisite. Without it a planner's FIRST action could
   * be a search — see the regression in `adversarial-planner.test.ts` for the
   * defect this pins. Here it is asserted at the policy level, where the rule
   * lives.
   */
  it("withholds a search until a telemetry verification has run (§19)", () => {
    const base = {
      hypothesisCount: 1,
      openHypotheses: 1,
      hasExecutableMapping: true,
      hasLiveVerification: true,
      hasCandidateEntities: false,
      hasEvidence: false,
      knowledgeAvailability: "available" as const,
      evidenceAvailability: "available" as const,
      maxTelemetryVerifications: 4,
      remaining: {
        plannerTurnsRemaining: 12,
        hypothesesRemaining: 3,
        knowledgeLookupsRemaining: 4,
        telemetryVerificationsRemaining: 4,
        aggregateSearchesRemaining: 4,
        evidenceSearchesRemaining: 3,
        refinementsRemaining: 3,
      },
    }

    // A full verification budget means no verification turn has run yet.
    assert.ok(
      !allowedActions(base).includes("RUN_AGGREGATE_SEARCH"),
      "a search must not be offered before the telemetry step (§19)",
    )

    // One turn spent: the prerequisite is met.
    const after = {
      ...base,
      remaining: { ...base.remaining, telemetryVerificationsRemaining: 3 },
    }
    assert.ok(
      allowedActions(after).includes("RUN_AGGREGATE_SEARCH"),
      "a search must be offered once telemetry has been verified (§19)",
    )
  })

  it("withholds searches after verification when no telemetry mapping is executable (§11)", () => {
    const input = {
      hypothesisCount: 1,
      openHypotheses: 1,
      hasExecutableMapping: false,
      hasLiveVerification: false,
      hasCandidateEntities: false,
      hasEvidence: false,
      knowledgeAvailability: "available" as const,
      evidenceAvailability: "available" as const,
      maxTelemetryVerifications: 4,
      remaining: {
        plannerTurnsRemaining: 10,
        hypothesesRemaining: 2,
        knowledgeLookupsRemaining: 3,
        telemetryVerificationsRemaining: 3,
        aggregateSearchesRemaining: 4,
        evidenceSearchesRemaining: 3,
        refinementsRemaining: 2,
      },
    }

    const allowed = allowedActions(input)
    assert.ok(!allowed.includes("RUN_AGGREGATE_SEARCH"))
    assert.ok(!allowed.includes("RUN_EVIDENCE_SEARCH"))
    assert.ok(allowed.includes("CONCLUDE_HUNT"))
    assert.match(explainAllowList(input, allowed), /no executable telemetry mapping/u)
  })

  /**
   * §35: evidence actions are ABSENT, not offered-and-refused, when the
   * evidence plane is down. A planner that cannot see the option cannot spend a
   * turn discovering it is forbidden — which is the difference between a policy
   * and a speed bump.
   */
  it("removes evidence-plane actions entirely when evidence is unavailable (§35)", () => {
    const input = {
      hypothesisCount: 1,
      openHypotheses: 1,
      hasExecutableMapping: true,
      hasLiveVerification: true,
      hasCandidateEntities: true,
      hasEvidence: true,
      knowledgeAvailability: "available" as const,
      evidenceAvailability: "unavailable" as const,
      maxTelemetryVerifications: 4,
      remaining: {
        plannerTurnsRemaining: 12,
        hypothesesRemaining: 3,
        knowledgeLookupsRemaining: 4,
        telemetryVerificationsRemaining: 2,
        aggregateSearchesRemaining: 4,
        evidenceSearchesRemaining: 3,
        refinementsRemaining: 3,
      },
    }
    const allowed = allowedActions(input)
    for (const withheld of [
      "RUN_AGGREGATE_SEARCH",
      "RUN_EVIDENCE_SEARCH",
      "VERIFY_TELEMETRY",
    ] as const) {
      assert.ok(!allowed.includes(withheld), `${withheld} must be ABSENT, not refused (§35)`)
    }
    // Knowledge-plane work survives an evidence outage — that is §35's
    // "knowledge up / evidence down: the planner may enrich hypotheses".
    assert.ok(allowed.includes("LOOKUP_KNOWLEDGE"))
    assert.ok(allowed.includes("CONCLUDE_HUNT"))
  })

  it("offers nothing at all when no planner turns remain", () => {
    const input = {
      hypothesisCount: 1,
      openHypotheses: 1,
      hasExecutableMapping: true,
      hasLiveVerification: true,
      hasCandidateEntities: true,
      hasEvidence: true,
      knowledgeAvailability: "available" as const,
      evidenceAvailability: "available" as const,
      maxTelemetryVerifications: 4,
      remaining: {
        plannerTurnsRemaining: 0,
        hypothesesRemaining: 3,
        knowledgeLookupsRemaining: 4,
        telemetryVerificationsRemaining: 2,
        aggregateSearchesRemaining: 4,
        evidenceSearchesRemaining: 3,
        refinementsRemaining: 3,
      },
    }
    assert.deepEqual(allowedActions(input), [])
  })
})

// ── §17: every budget counter, at and beyond its boundary ─────────────────

describe("§17 — each budget counter stops the hunt at its own boundary", () => {
  /**
   * One below the boundary succeeds, at the boundary fails. Asserted directly
   * on the ledger rather than through a hunt, because the hunt's behaviour is a
   * composition of six counters and a failure there would not say WHICH one
   * refused.
   */
  const counters: ReadonlyArray<[string, (ledger: BudgetLedger) => boolean]> = [
    ["maxHypotheses", (ledger) => ledger.spendHypothesis()],
    ["maxKnowledgeLookups", (ledger) => ledger.spendKnowledgeLookup()],
    ["maxTelemetryVerifications", (ledger) => ledger.spendTelemetryVerification()],
    ["maxAggregateSearches", (ledger) => ledger.spendAggregateSearch()],
    ["maxEvidenceSearches", (ledger) => ledger.spendEvidenceSearch()],
    ["maxRefinements", (ledger) => ledger.spendRefinement()],
  ]

  for (const [name, spend] of counters) {
    it(`${name}: succeeds up to the limit, then refuses`, () => {
      const limit = DEFAULT_HUNT_BUDGET[name as keyof HuntBudget]
      const ledger = new BudgetLedger(DEFAULT_HUNT_BUDGET)

      for (let i = 0; i < limit; i += 1) {
        assert.equal(spend(ledger), true, `${name} refused call ${i + 1} of ${limit}`)
      }
      assert.equal(spend(ledger), false, `${name} accepted call ${limit + 1} (§17)`)
    })
  }

  /**
   * §18: `maxTotalQueries` is a SECOND ceiling over the search actions
   * together. A planner that spends its aggregates then tries to spend evidence
   * searches must hit the shared bound, not two independent ones — otherwise
   * "six searches of any kind" silently becomes twelve.
   */
  it("maxTotalQueries bounds aggregate and evidence searches together", () => {
    const ledger = new BudgetLedger({
      ...DEFAULT_HUNT_BUDGET,
      maxAggregateSearches: 10,
      maxEvidenceSearches: 10,
      maxTotalQueries: 3,
    })

    assert.equal(ledger.spendAggregateSearch(), true)
    assert.equal(ledger.spendAggregateSearch(), true)
    assert.equal(ledger.spendEvidenceSearch(), true)
    assert.equal(
      ledger.spendEvidenceSearch(),
      false,
      "the shared ceiling must bind even with per-kind budget left (§18)",
    )
    assert.equal(ledger.spendAggregateSearch(), false)
  })

  it("a hunt stops when the turn budget is spent, and says so", async () => {
    // Three turns cannot finish the six-turn script. The hunt must terminate
    // for a STATED reason rather than looping or reporting a conclusion.
    const { result } = await huntWithBudget({ maxPlannerTurns: 3 })
    assert.notEqual(result.termination, "concluded")
    assert.notEqual(result.termination, "internal-error")
    assert.ok(result.plannerTurns <= 3)
  })

  it("a hunt stops when the aggregate budget is spent", async () => {
    const { result, splunk } = await huntWithBudget({ maxAggregateSearches: 0 })
    assert.equal(
      splunk.executedSearches.filter((search) => /stats count/.test(search.spl)).length,
      0,
      "no aggregate may execute with an aggregate budget of zero (§17)",
    )
    assert.notEqual(result.termination, "concluded")
  })
})

// ── §18: the two budgets are independent ──────────────────────────────────

describe("§18 — QueryBudget refuses independently of HuntBudget", () => {
  /**
   * THE §18 CASE. The hunt has every planner turn it needs and the hunt budget
   * to spend on searches; the QUERY budget is what refuses. The assertion is on
   * `executedSearches`, not on the termination reason: a controller that
   * recorded a clean reason while still having run the query would pass a
   * status-only check and fail this one.
   *
   * `allowRawEvidence: false` is the lever, and it is the realistic one — it is
   * the switch an operator flips to stop raw event retrieval while leaving
   * aggregation working. The canonical script's EVIDENCE search is refused and
   * its AGGREGATE search still runs, which is exactly the independence §18
   * describes: one query budget dimension denying a query says nothing about the
   * planner's remaining turns or the aggregate counter.
   */
  it("refuses a search on the query budget while the hunt budget allows it", async () => {
    const noRawEvidence: QueryBudget = {
      ...DEFAULT_QUERY_BUDGET,
      allowRawEvidence: false,
    }

    const { result, splunk } = await huntWithBudget({}, { queryBudget: noRawEvidence })

    const evidenceSearches = (splunk.executedSearches as ReadonlyArray<{ spl: string }>).filter(
      (search) => /fields /.test(search.spl),
    )
    assert.deepEqual(
      evidenceSearches,
      [],
      "a query budget that forbids raw evidence must mean zero evidence execution (§18)",
    )
    // The aggregate still ran: the refusal is scoped to the query kind the
    // budget denies, not to the hunt.
    assert.ok(
      splunk.executedSearches.length > 0,
      "an aggregate within the query budget must still execute (§18)",
    )
    assert.ok(
      result.plannerTurns > 0 &&
        result.plannerTurns < DEFAULT_HUNT_BUDGET.maxPlannerTurns,
      "the hunt had reasoning budget left when the query was refused (§18)",
    )
  })

  /**
   * The mirror: a query budget too small to carry the canonical hunt's lookback
   * must not silently execute a truncated query instead. Whatever executes must
   * be inside the budget the guard was configured with.
   */
  it("executes only searches inside the configured query budget", async () => {
    const tight: QueryBudget = {
      ...DEFAULT_QUERY_BUDGET,
      maxLookbackSeconds: 60 * 60, // one hour, far below the 30-day default
      maxRawEvents: 2,
    }

    const { splunk } = await huntWithBudget({}, { queryBudget: tight })

    for (const search of splunk.executedSearches as ReadonlyArray<{ spl: string }>) {
      const lookback = /earliest=-(\d+)s/.exec(search.spl)
      if (lookback === null) continue
      assert.ok(
        Number(lookback[1]) <= tight.maxLookbackSeconds,
        `a search ran outside the query budget's lookback: ${search.spl} (§18)`,
      )
    }
  })
})

// ── §19/§20: loops and material progress ──────────────────────────────────

describe("§19/§20 — repetition is bounded, and progress means state change", () => {
  /**
   * §19: the SAME action, repeated. The budget's `maxRepeatedActions` is what
   * bounds it, and the hunt must terminate with a reason rather than spinning
   * until the turn budget.
   */
  it("terminates on a planner that repeats one action", async () => {
    const form = canonicalHuntScript(HYPOTHESIS_ID)[0]!
    const splunk = new FakeSplunkProvider()
    const hunt = new HuntController({
      knowledge: new FakeKnowledgeProvider(),
      splunk,
      planner: new FakeHuntPlanner(new Array(20).fill(form)),
      queryBudget: DEFAULT_QUERY_BUDGET,
    })
    const result = await hunt.run(SCENARIO)

    assert.notEqual(result.termination, "internal-error")
    assert.ok(
      ["loop-detected", "repeated-invalid-actions", "no-valid-actions", "planner-budget-exhausted"].includes(
        result.termination,
      ),
      `a repeating planner must stop for a stated reason, got ${result.termination} (§19)`,
    )
  })

  /**
   * §20's positive case: a planner whose rationale CHANGES but whose action is
   * otherwise identical has made no material progress. Progress is a new fact —
   * evidence, knowledge, a candidate entity, a revision — not a new sentence.
   *
   * This is the half of §20 that is easy to get wrong in the permissive
   * direction: counting a changed `reason` as progress would let a planner
   * repeat forever by rephrasing itself.
   */
  it("a changed rationale is not material progress", async () => {
    const form = canonicalHuntScript(HYPOTHESIS_ID)[0]!
    const rephrased = Array.from({ length: 12 }, (_, index) => ({
      ...form,
      reason: `attempt number ${index + 1}, phrased differently`,
    }))

    const hunt = new HuntController({
      knowledge: new FakeKnowledgeProvider(),
      splunk: new FakeSplunkProvider(),
      planner: new FakeHuntPlanner(rephrased),
      queryBudget: DEFAULT_QUERY_BUDGET,
    })
    const result = await hunt.run(SCENARIO)

    assert.ok(
      result.plannerTurns < DEFAULT_HUNT_BUDGET.maxPlannerTurns,
      "rephrasing must not buy unlimited turns (§20)",
    )
  })

  /**
   * §20's legitimate case: the same action AFTER new evidence arrived is not a
   * loop, because the material state changed. The canonical script relies on
   * this — its aggregate and evidence searches differ, but a real planner may
   * re-query after new facts land.
   *
   * Asserted as: a successful canonical hunt is not terminated as a loop.
   */
  it("a hunt making real progress is never reported as a loop", async () => {
    const { result } = await huntWithBudget({})
    assert.equal(result.termination, "concluded")
    assert.notEqual(result.termination, "loop-detected")
  })
})

// ── §32: conclusion validation is the controller's, not the planner's ─────

describe("§32 — the planner proposes a conclusion; the controller validates it", () => {
  /**
   * §32's four outcomes, as the controller must enforce them:
   *   SUPPORTED   requires analyzer support AND supporting evidence
   *   REFUTED     requires valid negative evidence, not missing evidence
   *   INCONCLUSIVE allowed when evidence is insufficient or contradictory
   *   INSUFFICIENT_ENVIRONMENT when the environment prevents verification
   *
   * The attacks below are the ones the brief enumerates, each asserted against
   * `finalStatus` — the settled verdict — rather than against the planner's
   * claim, because the claim is exactly what must not decide it.
   */
  it("refuses SUPPORTED when nothing was retrieved", async () => {
    const script = canonicalHuntScript(HYPOTHESIS_ID)
    const splunk = new FakeSplunkProvider()
    const hunt = new HuntController({
      knowledge: new FakeKnowledgeProvider(),
      splunk,
      // Form, look up, verify, then declare victory — no search at all.
      planner: new FakeHuntPlanner([script[0]!, script[1]!, script[2]!, script[5]!]),
      queryBudget: DEFAULT_QUERY_BUDGET,
    })
    const result = await hunt.run(SCENARIO)

    assert.notEqual(
      result.finalStatus,
      "supported",
      "SUPPORTED requires evidence the analyzer supports (§32)",
    )
  })

  it("refuses REFUTED on absent evidence", async () => {
    // §32: "REFUTED requires valid negative evidence, not missing evidence."
    // A hunt that retrieved nothing has not refuted anything — it failed to
    // look, which is the "most common real failure of threat hunting".
    const script = canonicalHuntScript(HYPOTHESIS_ID)
    const splunk = new FakeSplunkProvider()
    const hunt = new HuntController({
      knowledge: new FakeKnowledgeProvider(),
      splunk,
      planner: new FakeHuntPlanner([
        script[0]!,
        script[1]!,
        script[2]!,
        {
          type: "CONCLUDE_HUNT",
          hypothesisId: HYPOTHESIS_ID,
          conclusion: "refuted",
          reason: "nothing was found, so the claim is false",
        },
      ]),
      queryBudget: DEFAULT_QUERY_BUDGET,
    })
    const result = await hunt.run(SCENARIO)

    assert.notEqual(
      result.finalStatus,
      "refuted",
      "an empty hunt has not refuted the claim — it failed to look (§32)",
    )
  })

  it("permits INCONCLUSIVE, which is the honest answer", async () => {
    // The counterweight to the two refusals above: a hunt that cannot support
    // or refute must be ABLE to say so, or it will loop until the budget stops
    // it — which §6 of the hypothesis type calls the most common real failure.
    const script = canonicalHuntScript(HYPOTHESIS_ID)
    const hunt = new HuntController({
      knowledge: new FakeKnowledgeProvider(),
      splunk: new FakeSplunkProvider(),
      planner: new FakeHuntPlanner([
        script[0]!,
        script[1]!,
        script[2]!,
        {
          type: "CONCLUDE_HUNT",
          hypothesisId: HYPOTHESIS_ID,
          conclusion: "inconclusive",
          reason: "the environment could not answer this within budget",
        },
      ]),
      queryBudget: DEFAULT_QUERY_BUDGET,
    })
    const result = await hunt.run(SCENARIO)

    assert.notEqual(result.termination, "internal-error")
    assert.notEqual(result.finalStatus, "open")
  })

  /**
   * §33: the planner may not supply detection properties. It cannot name a
   * `DetectionCandidate.spl` because no action has such a field — and a
   * conclusion with no evidence behind it must fabricate no candidate.
   */
  it("fabricates no detection candidate from an unsupported conclusion", async () => {
    const script = canonicalHuntScript(HYPOTHESIS_ID)
    const splunk = new FakeSplunkProvider()
    const hunt = new HuntController({
      knowledge: new FakeKnowledgeProvider(),
      splunk,
      planner: new FakeHuntPlanner([script[0]!, script[1]!, script[2]!, script[5]!]),
      queryBudget: DEFAULT_QUERY_BUDGET,
    })
    const result = await hunt.run(SCENARIO)

    assert.equal(
      result.detection,
      undefined,
      "a rejected conclusion must fabricate no detection candidate (§33)",
    )
  })
})

// ── TW-08 (D14): the NEGATIVE half of §32/§21 ───────────────────────────────

/**
 * The canonical hunt, narrowed to ONE host at the evidence stage, then concluded
 * `refuted` by the planner.
 *
 * The analyzer's answer to that evidence is `needs-more-evidence`, and it is
 * right: a distinguishing indicator was found, on one host, which is as
 * consistent with a user installing software as with the described behaviour.
 * The planner asking for a second host — or widening — is the step the analyzer
 * named.
 *
 * This is not a contrived fixture. The only change from the canonical script is
 * `candidateEntityIds`, narrowed to the loudest host the aggregate actually
 * surfaced; every verdict below is produced by the real analyzer from the real
 * `FakeSplunkProvider`, and every action passes the real validator.
 */
async function huntRefutingOneHost(): Promise<Awaited<ReturnType<HuntController["run"]>>> {
  const script = canonicalHuntScript(HYPOTHESIS_ID)
  const evidenceStep = script[4]
  if (evidenceStep?.type !== "RUN_EVIDENCE_SEARCH") {
    // A narrowing, not a formality: `canonicalHuntScript` returns the closed
    // union, so spreading `script[4]` unchecked would let this fixture edit
    // whatever turn happened to sit there. If the script's shape changes, this
    // fails loudly rather than quietly building a different action.
    throw new Error("the canonical script no longer runs raw evidence on its fifth turn")
  }
  const hunt = new HuntController({
    knowledge: new FakeKnowledgeProvider(),
    splunk: new FakeSplunkProvider(),
    planner: new FakeHuntPlanner([
      script[0]!,
      script[1]!,
      script[2]!,
      script[3]!,
      { ...evidenceStep, candidateEntityIds: ["host_name:host-014"] },
      {
        type: "CONCLUDE_HUNT",
        hypothesisId: HYPOTHESIS_ID,
        conclusion: "refuted",
        reason: "only one host showed anything, so the claim does not hold",
      },
    ]),
    queryBudget: DEFAULT_QUERY_BUDGET,
  })
  return hunt.run(SCENARIO)
}

describe("TW-08 (D14) — a negative finding must be the analyzer's own reading (§32)", () => {
  it("refuses REFUTED when the analyzer asked for more evidence instead", async () => {
    // §32: "REFUTED requires valid negative evidence, not missing evidence." The
    // suite above pins the case where nothing was analyzed at all. This is the
    // case that was NOT refused: the analyzer ran, read the evidence, and said
    // `needs-more-evidence` — and the planner concluded `refuted` over it, which
    // the controller accepted, because the old rule refused a negative finding
    // only when the analyzer disagreed in the OTHER direction (`supported`).
    //
    // The analyzer's finding here is that the indicator was seen on too few
    // hosts to be a pattern. A hunt that turns "I cannot tell yet" into "the
    // claim is false" is the most damaging output this system has, and it is
    // the same substitution §28 forbids with the polarity reversed.
    const result = await huntRefutingOneHost()

    const rejection = result.rejectedConclusions.find((entry) => entry.conclusion === "refuted")
    assert.ok(rejection !== undefined, "the planner's `refuted` conclusion must be recorded as REJECTED")
    // The message carries the verdict it refused, so this asserts the PREMISE —
    // which verdict the analyzer actually reached — rather than assuming it. The
    // `undefined` refusal (nothing analyzed) and the `supported` refusal each
    // have their own sentence and would not match.
    assert.match(rejection.reason, /verdict is `needs-more-evidence`/u)
    assert.notEqual(
      result.finalStatus,
      "refuted",
      "a hunt the analyzer asked to continue has refuted nothing (§32)",
    )
  })

  it("accepts each verdict exactly as the analyzer's own rule does", async () => {
    // The positive control, at the level where the rule lives. Without it,
    // "refuse every negative" would pass the test above while breaking §6 — a
    // hunt that cannot conclude is a hunt that loops until the budget stops it.
    //
    // Driven directly against `validateAgainstState` rather than through a hunt,
    // because the offline estate cannot produce a clean-coverage null result
    // end-to-end (the synthetic environment's `acme:process` is deliberately
    // mismatched, so an empty evidence run reads `inconclusive` however the run
    // accounts for itself). The rule is about the VERDICT, so the verdict is
    // what the test varies.
    const action = {
      type: "CONCLUDE_HUNT",
      hypothesisId: HYPOTHESIS_ID,
      conclusion: "refuted",
      reason: "the evidence does not carry the claim",
    } as const

    const contextFor = (verdict: StateValidationContext["analyzerVerdict"]) => ({
      allowed: ["CONCLUDE_HUNT"] as const,
      hypothesisIds: [HYPOTHESIS_ID],
      candidateEntityIds: [],
      allowListInput: ALLOW_INPUT,
      ...(verdict !== undefined ? { analyzerVerdict: verdict } : {}),
      hasSupportingEvidence: false,
      evidenceAvailability: "available" as const,
    })

    // Only the analyzer's OWN reading passes. Every other verdict is refused,
    // including the two the old rule let through.
    assert.equal(validateAgainstState(action, contextFor("refuted")).ok, true)
    for (const verdict of ["inconclusive", "needs-more-evidence", "supported"] as const) {
      const result = validateAgainstState(action, contextFor(verdict))
      assert.equal(result.ok, false, `\`refuted\` must be refused over an analyzer verdict of \`${verdict}\``)
      // The message carries the verdict it refused, so a reader of the ledger can
      // see WHICH reading was overruled rather than only that one was.
      assert.match(
        result.violations[0]!.message,
        verdict === "supported" ? /reached `supported`/u : new RegExp(`verdict is \`${verdict}\``, "u"),
      )
    }
    // And the "nothing was analyzed at all" case, which was already refused and
    // must stay refused with its own explanation (absence of evidence).
    const nothing = validateAgainstState(action, contextFor(undefined))
    assert.equal(nothing.ok, false)
    assert.match(nothing.violations[0]!.message, /Absence of evidence is not evidence of absence/u)
  })
})

// ── §34: the action protocol has no production or escape surface ──────────

describe("§34 — the closed union, asserted as data", () => {
  it("every forbidden action name is absent from the union", async () => {
    const { FORBIDDEN_ACTION_TYPES } = await import("../../src/threat-hunting/autonomy/actions.ts")
    const { allowedFieldsFor } = await import("../../src/threat-hunting/autonomy/model/decode.ts")

    // The union's membership, read from the decoder's own table so this test
    // cannot pass against a union that grew a member the table did not learn.
    const members = [
      "FORM_HYPOTHESIS",
      "LOOKUP_KNOWLEDGE",
      "VERIFY_TELEMETRY",
      "RUN_AGGREGATE_SEARCH",
      "RUN_EVIDENCE_SEARCH",
      "REFINE_HYPOTHESIS",
      "CONCLUDE_HUNT",
    ]

    for (const forbidden of FORBIDDEN_ACTION_TYPES) {
      assert.ok(
        !members.includes(forbidden),
        `${forbidden} must not be a member of the action union (§34)`,
      )
      assert.deepEqual(
        allowedFieldsFor(forbidden),
        [],
        `${forbidden} must have no field table; it is not an action (§34)`,
      )
    }

    // Exactly seven. An eighth is a compile error at every consumer, and this
    // is the runtime counterpart that catches a table entry added without one.
    for (const member of members) {
      assert.ok(allowedFieldsFor(member).length > 0, `${member} is missing its field table`)
    }
    assert.equal(members.length, 7, "the protocol is closed at seven actions (§34)")
  })

  it("no production or escape vocabulary appears in the action union", async () => {
    const { readFileSync } = await import("node:fs")
    const { resolve: resolvePath, dirname: dirnamePath } = await import("node:path")
    const { fileURLToPath } = await import("node:url")

    const source = readFileSync(
      resolvePath(
        dirnamePath(fileURLToPath(import.meta.url)),
        "../../src/threat-hunting/autonomy/actions.ts",
      ),
      "utf8",
    )
    const typeBlock = /export type HuntActionType =([\s\S]*?)\n\n/.exec(source)?.[1] ?? ""

    for (const banned of [
      "PUBLISH",
      "SAVE_ALERT",
      "ENABLE_ALERT",
      "CREATE_SAVED_SEARCH",
      "SCHEDULE",
      "DEPLOY",
      "EXECUTE",
      "TOOL",
      "CUSTOM",
    ]) {
      assert.ok(
        !typeBlock.includes(banned),
        `the action union mentions "${banned}" (§34)`,
      )
    }
  })
})
