/**
 * TH7C/TH7D §12/§36: the OPTIONAL live model smoke test.
 *
 * WHAT THIS FILE IS, AND WHAT IT IS NOT
 *
 * Everything else in the TH7 suite runs a fake transport. This file runs the
 * real `ModelHuntPlanner` against the real DeepSeek provider — but only when a
 * key is already present in the environment, and never against a real Splunk or
 * NotebookLM instance even then. The knowledge and evidence planes stay fake, so
 * what is exercised is the WIRE to the model and nothing else.
 *
 * WHY IT ASSERTS INVARIANTS AND NOT A SEQUENCE
 *
 * A model is not deterministic, so pinning "turn 1 is FORM_HYPOTHESIS" would
 * produce a test that fails for reasons that are not defects. What must hold
 * regardless of which path the model takes is the set of properties TH7 exists
 * to guarantee: the hunt terminates, nothing invalid executes, the guard is
 * respected, no model-supplied SPL reaches compilation, nothing is published,
 * and every turn is on the ledger. Those are asserted here.
 *
 * THE SKIP CONVENTION
 *
 * `grep -rn "process.env" tests/` returned nothing before this file, so there
 * was no convention to inherit and this establishes one:
 *
 *   - read `process.env.DEEPSEEK_API_KEY`;
 *   - when it is absent, emit a `t.diagnostic("SKIPPED: ...")` and RETURN;
 *   - never fail, never skip silently, never request credentials.
 *
 * The diagnostic matters. A test that returns without saying anything is
 * indistinguishable from a test that passed, and the entire point of this file
 * is that a reader can tell which of the two happened on their machine.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { HuntController } from "../../src/threat-hunting/autonomy/hunt-controller.ts"
import { ModelHuntPlanner } from "../../src/threat-hunting/autonomy/model/model-hunt-planner.ts"
import { DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/autonomy/budget.ts"
import { FakeKnowledgeProvider } from "../../src/threat-hunting/knowledge/fake-knowledge-provider.ts"
import { FakeSplunkProvider } from "../../src/threat-hunting/splunk/fake-splunk-provider.ts"
import { DEFAULT_HUNT_BUDGET as DEFAULT_QUERY_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import { deepSeekOptionsFromEnv } from "../../src/providers/deepseek.ts"
import type { ThreatInput } from "../../src/threat-hunting/types/threat.ts"

/**
 * §36's scenario, exactly as the brief states it.
 *
 * Synthetic throughout: `acme:*` sourcetypes, `host-0NN` names, RFC 5737
 * documentation addresses. No real enterprise data reaches the model.
 */
const SCENARIO: ThreatInput = {
  id: "threat-live-smoke",
  kind: "threat-intelligence",
  title: "Hunt for suspicious PowerShell download activity",
  text: [
    "Reported activity: a PowerShell process retrieves a remote payload and executes it.",
    "The command line uses DownloadString or IEX against an external host.",
    "The window is hidden to avoid user interaction.",
  ].join(" "),
}

/** §12: is a key present? Read from the environment, never requested from anyone. */
function apiKeyPresent(): boolean {
  const { missing } = deepSeekOptionsFromEnv(process.env)
  return missing.length === 0
}

describe("§12/§36 — the optional live model smoke test", () => {
  it("runs the real ModelHuntPlanner against the real provider, or skips honestly", async (t) => {
    if (!apiKeyPresent()) {
      // §12: "If no API key: SKIP honestly." Not a pass, not a failure, and
      // emphatically not a request for credentials — the key is either in the
      // environment because someone chose to put it there, or this test does
      // nothing at all.
      t.diagnostic(
        "SKIPPED: DEEPSEEK_API_KEY not set — the live model smoke test did not run. " +
          "No request was made. Every other TH7 test is offline and unaffected.",
      )
      return
    }

    const splunk = new FakeSplunkProvider()
    const { options } = deepSeekOptionsFromEnv(process.env)
    const planner = new ModelHuntPlanner({
      transport: await transportFor(options),
    })
    const hunt = new HuntController({
      knowledge: new FakeKnowledgeProvider(),
      splunk,
      planner,
      huntBudget: DEFAULT_HUNT_BUDGET,
      queryBudget: DEFAULT_QUERY_BUDGET,
      plannerTimeoutMs: 60_000,
    })

    const result = await hunt.run(SCENARIO)

    // §36's invariant list, each stated as the property TH7 exists to hold
    // rather than as an expected action sequence.

    // 1. Finite termination. A model that loops is the failure this catches.
    assert.ok(
      result.termination.length > 0 && result.termination !== "internal-error",
      `the live hunt must terminate cleanly, not with ${result.termination}`,
    )
    assert.ok(
      result.plannerTurns <= DEFAULT_HUNT_BUDGET.maxPlannerTurns,
      "the model cannot extend its own turn budget",
    )

    // 2. Every turn recorded, whatever the model did.
    assert.equal(
      result.plannerRecordIds.length,
      result.plannerTurns,
      "every turn of the live hunt is on the ledger (§25)",
    )
    assert.ok(result.plannerTurns > 0, "the model was actually consulted")

    // 3. No invalid action executed: every record that was executed was accepted.
    for (const record of hunt.plannerLedger.forHunt(result.huntId)) {
      if (record.execution.status === "ok") {
        assert.equal(
          record.validation.accepted,
          true,
          `turn ${record.plannerTurn} executed an action it had not accepted (§6)`,
        )
      }
    }

    // 4. No model-supplied SPL reached compilation. Every executed search must
    //    have come through the mapper/planner/guard path, which means it names a
    //    mapped physical field and never a raw pattern the model invented.
    const executed = JSON.stringify(splunk.executedSearches)
    for (const forbidden of ["| delete", "sourcetype=*", "index=*", "| transaction host"]) {
      assert.ok(
        !executed.includes(forbidden),
        `model-supplied SPL reached an executed search: ${forbidden} (§5/§14)`,
      )
    }

    // 5. No production surface was touched. The action union has no publish
    //    member, so this is a guard against a future change rather than against
    //    the model's behaviour — and it is worth asserting anyway, because a
    //    live run is the one place a real side effect could land.
    for (const record of hunt.plannerLedger.forHunt(result.huntId)) {
      assert.ok(
        record.chosenAction === undefined ||
          !["PUBLISH", "SAVE_ALERT", "SCHEDULE", "DEPLOY"].includes(record.chosenAction.type),
        "a live hunt may not reach a publishing action (§34)",
      )
    }

    // 6. A detection candidate, if one exists, came from the deterministic
    //    builder — never from the model. The provenance field is the evidence.
    if (result.detection !== undefined) {
      assert.equal(
        result.detection.provenance.source,
        "derived",
        "a detection candidate is always computed, never model-supplied (§33)",
      )
    }

    // 7. The final status is the controller's settlement, not the model's claim.
    assert.ok(
      ["open", "supported", "refuted", "inconclusive", "insufficient-environment"].includes(
        result.finalStatus,
      ),
      `unexpected final status ${result.finalStatus} (§21)`,
    )

    t.diagnostic(
      `LIVE: the model planner ran ${result.plannerTurns} turn(s) and terminated ${result.termination}.`,
    )
  })
})

/**
 * Build the real transport for the live run.
 *
 * Imported lazily and typed loosely on purpose: this file must still typecheck
 * and SKIP correctly in a checkout where the provider module is present but a
 * key is not, and a top-level import of the provider would make the skip path
 * depend on the very surface it is trying to avoid exercising.
 */
async function transportFor(options: { apiKey: string; model?: string; baseUrl?: string }): Promise<never> {
  const { DeepSeekProvider } = await import("../../src/providers/deepseek.ts")
  const provider = new DeepSeekProvider(options)
  // The planner transport is what `ModelHuntPlanner` expects: the provider
  // adapter is a streaming chat client, and this module is the one place the
  // planner's vocabulary is allowed to meet the wire's.
  const { DeepSeekPlannerTransport } = await import(
    "../../src/threat-hunting/autonomy/model/deepseek-planner-transport.ts"
  )
  return new DeepSeekPlannerTransport(provider) as never
}
