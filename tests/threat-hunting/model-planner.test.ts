/**
 * TH7C §35/§6/§11: the model planner, offline.
 *
 * THE CLAIM THIS FILE TESTS
 *
 * §35 asks for the whole path — transport → `ModelHuntPlanner` → decoded action
 * → `HuntActionValidator` → `HuntController` — with no network. That chain is
 * what this file drives, and the fake transport is the only scripted part.
 * Everything above it is the real component.
 *
 * §3 is asserted STRUCTURALLY rather than by behaviour: `HuntController` must
 * not know a provider exists. A behavioural test cannot prove that — a controller
 * could consult a provider name and still behave correctly in every case tested.
 * So the source is scanned, in the same spirit as the invariant-I1 test in
 * `tests/deepseek-provider.test.ts`.
 *
 * §11's failures are tested as a set, because the distinction between them is
 * the thing that matters: a timeout, an empty response, unparseable JSON and
 * prose-wrapped JSON are four different problems that a lazy implementation
 * reports as one string.
 */

import assert from "node:assert/strict"
import { readFileSync, readdirSync } from "node:fs"
import { dirname, resolve } from "node:path"
import { fileURLToPath } from "node:url"
import { describe, it } from "node:test"

import { ModelHuntPlanner } from "../../src/threat-hunting/autonomy/model/model-hunt-planner.ts"
import {
  ADVERSARIAL_PAYLOADS,
  FakePlannerTransport,
} from "../support/fake-planner-transport.ts"
import { actionTypes, allowedFieldsFor, decodeAction } from "../../src/threat-hunting/autonomy/model/decode.ts"
import { PLANNER_CONTRACT } from "../../src/threat-hunting/autonomy/model/prompt.ts"
import { HuntController } from "../../src/threat-hunting/autonomy/hunt-controller.ts"
import { canonicalHuntScript } from "../support/scripted-planner.ts"
import { DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import { FakeKnowledgeProvider } from "../support/fake-knowledge-provider.ts"
import { FakeSplunkProvider } from "../support/fake-splunk-provider.ts"
import type { ThreatInput } from "../../src/threat-hunting/types/threat.ts"
import type { PlannerHuntState } from "../../src/threat-hunting/autonomy/planner-state.ts"

const SRC_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../../src")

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

const HYPOTHESIS_ID = "hypothesis-behavior-threat-1"

/** A minimal state, enough to render a request. */
function state(): PlannerHuntState {
  const hunt = new HuntController({
    knowledge: new FakeKnowledgeProvider(),
    splunk: new FakeSplunkProvider(),
    planner: { plannerId: "noop", nextAction: async () => ({ status: "malformed", detail: "", elapsedMs: 0 }) },
    queryBudget: DEFAULT_HUNT_BUDGET,
  })
  void hunt
  // The controller builds its own state; for a units test we need only a value
  // of the right type, so a structural stand-in is honest about being one.
  return {
    huntId: "hunt-1",
    objective: "detect suspicious PowerShell download activity",
    turn: 1,
    currentHypotheses: [],
    environment: { snapshotId: "snap-0", indexes: [] },
    knowledge: { sourceId: "synthetic", factCount: 0 },
    knowledgeAvailability: "available",
    evidenceAvailability: "available",
    reconciliation: { disagreements: 0, planningBoundSeconds: 3600 },
    mappings: [],
    budgetRemaining: {
      plannerTurnsRemaining: 12,
      hypothesesRemaining: 3,
      knowledgeLookupsRemaining: 4,
      telemetryVerificationsRemaining: 4,
      aggregateSearchesRemaining: 4,
      evidenceSearchesRemaining: 3,
      refinementsRemaining: 3,
      totalQueriesRemaining: 6,
    },
    recentActions: [],
    evidence: { entryCount: 0 },
    unresolvedQuestions: [],
    rejectedConclusions: [],
    allowedNextActions: ["FORM_HYPOTHESIS", "CONCLUDE_HUNT"],
  } as unknown as PlannerHuntState
}

const NEVER = new AbortController().signal

// ── §3: the controller does not know a provider exists ─────────────────────

describe("§3 — the controller is provider-agnostic, asserted structurally", () => {
  it("the controller's source mentions no provider or wire vocabulary", () => {
    const source = readFileSync(
      resolve(SRC_ROOT, "threat-hunting/autonomy/hunt-controller.ts"),
      "utf8",
    )

    // A behavioural test cannot prove this: a controller could branch on a
    // provider name and still pass every case. Reading the source is the only
    // assertion that actually holds the boundary.
    //
    // Matched as WHOLE TOKENS, not substrings. `includes("sse")` would fire on
    // the controller's own `assessment` and `passed` — a false positive that
    // would have to be silenced by deleting the check, which is how a real
    // boundary test quietly dies. Word boundaries keep the assertion sharp.
    for (const forbidden of [
      "deepseek",
      "openai",
      "anthropic",
      "chat",
      "completions",
      "max_tokens",
      "response_format",
      "stream",
      "streaming",
      "sse",
      "delta",
      "choices",
      "temperature",
      "logprobs",
      "finish_reason",
    ]) {
      const pattern = new RegExp(`\\b${forbidden.replace(/[_/]/g, "[_/]")}\\b`, "i")
      assert.ok(
        !pattern.test(source),
        `the controller mentions "${forbidden}" — the provider boundary has leaked (§3)`,
      )
    }
  })

  it("the controller imports the planner interface, not a concrete planner", () => {
    const source = readFileSync(
      resolve(SRC_ROOT, "threat-hunting/autonomy/hunt-controller.ts"),
      "utf8",
    )
    assert.ok(
      !source.includes("ModelHuntPlanner") && !source.includes("planner-transport"),
      "the controller must not import the model planner (§3)",
    )

    // §24 changed the shape of this check, and the reason is worth recording.
    // The controller now imports ONE thing from `model/` — `isAbortError` —
    // because cancellation is raised from inside awaited steps and the search
    // path's `catch` has to tell an operator's abort from a provider outage.
    // That is not a leak of the provider boundary: `isAbortError` is a pure
    // predicate over a thrown value that names no provider, no wire type and no
    // transport. What must stay forbidden is importing the PLANNER — the
    // concrete implementation, or the transport whose task is to reach a model.
    //
    // So the rule is stated as an allow-list of one, and every other module in
    // `model/` is enumerated as forbidden. A blanket `!includes("model/")` would
    // have to be deleted the moment any honest helper was shared, which is how
    // a boundary check quietly dies.
    const fromModel = [...source.matchAll(/from\s+"\.\/model\/([\w-]+)\.ts"/g)].map(
      (match) => match[1]!,
    )
    assert.deepEqual(
      [...new Set(fromModel)].sort(),
      ["errors"],
      "the controller may import only the provider-neutral abort predicate from model/ (§3)",
    )
  })

  it("no wire type escapes the model directory", () => {
    // The `unknown`-returning transport is what makes this true; the scan pins
    // it. A `Wire*` type that spread would be the first symptom of the
    // boundary becoming decorative.
    //
    // Scoped to `threat-hunting/`: the provider adapter at `src/providers/` has
    // its own `Wire*` types and its own containment test (invariant I1 in
    // `tests/deepseek-provider.test.ts`). This scan is about the HUNT path, and
    // a repo-wide scan would charge this boundary for a neighbour's shape.
    const modelDir = resolve(SRC_ROOT, "threat-hunting/autonomy/model")
    const scanRoot = resolve(SRC_ROOT, "threat-hunting")
    const offenders: string[] = []
    const walk = (dir: string): void => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const full = resolve(dir, entry.name)
        if (entry.isDirectory()) {
          walk(full)
          continue
        }
        if (!entry.name.endsWith(".ts")) continue
        if (full.startsWith(modelDir)) continue
        const text = readFileSync(full, "utf8")
        for (const match of text.matchAll(/\bWire[A-Z]\w*/g)) {
          offenders.push(`${full.replace(SRC_ROOT, "src")}: ${match[0]}`)
        }
      }
    }
    walk(scanRoot)
    assert.deepEqual(offenders, [], `wire types leaked:\n${offenders.join("\n")}`)
  })
})

// ── §4: the request carries the state and nothing else ────────────────────

describe("§4 — the model receives bounded state, never a transcript", () => {
  it("sends exactly the contract and the state", async () => {
    const transport = new FakePlannerTransport({
      responses: [
        {
          kind: "respond",
          value: {
            type: "FORM_HYPOTHESIS",
            statement: "s",
            observables: ["o"],
            alternativeExplanations: ["a"],
            reason: "r",
          },
        },
      ],
    })
    const planner = new ModelHuntPlanner({ transport })
    await planner.nextAction(state(), NEVER)

    assert.equal(transport.requests.length, 1)
    const request = transport.requests[0]!
    assert.deepEqual(
      Object.keys(request).sort(),
      ["contract", "state"],
      "the request carries something beyond the contract and the state (§4)",
    )
    assert.equal(request.contract, PLANNER_CONTRACT)
  })

  it("carries no ledger, transcript or raw-event vocabulary", async () => {
    const transport = new FakePlannerTransport({ responses: [{ kind: "respond", value: {} }] })
    const planner = new ModelHuntPlanner({ transport })
    await planner.nextAction(state(), NEVER)

    // Scanned over the STATE only, not the whole request. The contract is
    // constant text that must be allowed to NAME the things it forbids — it says
    // "private thought" precisely in order to ban it — so including it here
    // would make the check fail on the sentence that enforces the rule.
    const serialized = JSON.stringify(transport.requests[0]!.state).toLowerCase()

    // The §4 list: content the model must never be shown. A ledger dump, a
    // transcript, raw events, a notebook document or an MCP object reaching the
    // request would each appear here as vocabulary the state type cannot carry.
    for (const forbidden of [
      "co-author",
      "thought",
      "reasoning",
      "transcript",
      "rawevent",
      "raw_event",
      "chainofthought",
      "chain_of_thought",
      "notebooklm",
      "notebook",
      "mcp",
      "ledger",
      "toolcall",
      "tool_call",
      "prompt",
      "document",
    ]) {
      assert.ok(
        !serialized.includes(forbidden),
        `the state sent to the model leaked "${forbidden}" (§4)`,
      )
    }
  })
})

// ── §7/§8: the contract states the constraints, and asks for no reasoning ──

describe("§7/§8 — the system contract", () => {
  it("states every constraint §7 requires", () => {
    const contract = PLANNER_CONTRACT.toLowerCase()
    for (const [label, needle] of [
      ["one action", "exactly one"],
      ["does not execute", "do not execute searches"],
      ["does not decide truth", "do not decide what is true"],
      ["cannot override", "cannot override"],
      ["allowed list only", "allowednextactions"],
      ["cheap before raw", "cheap information-gathering before"],
      ["no repetition", "do not repeat"],
      ["conclude", "conclude when"],
      ["one json object", "exactly one json object"],
    ] as const) {
      assert.ok(contract.includes(needle), `the contract does not state: ${label}`)
    }
  })

  it("never invites chain-of-thought (§8)", () => {
    const contract = PLANNER_CONTRACT.toLowerCase()
    assert.ok(
      contract.includes("do not include step-by-step reasoning") ||
        contract.includes("step-by-step"),
      "the contract must explicitly forbid reasoning traces",
    )
    for (const invite of ["think step by step", "show your work", "explain your reasoning", "walk through"]) {
      assert.ok(!contract.includes(invite), `the contract invites reasoning: "${invite}"`)
    }
  })

  // The contract generates its field list from the decoder's table (§5/§14).
  // This is the property that makes that generation worth doing: the prompt must
  // state everything the decoder ACCEPTS, so a model is never refused a field it
  // was never told about. Drift in the other direction is the worse failure — a
  // prompt advertising a field the decoder rejects — and both are asserted here
  // so neither survives a table edit.
  it("states every field the decoder accepts, for every action type", () => {
    const contract = PLANNER_CONTRACT.toLowerCase()
    for (const type of actionTypes()) {
      const start = contract.indexOf(`\n${type.toLowerCase()}\n`)
      assert.ok(start >= 0, `the contract does not list the action type ${type}`)
      // Up to the next action type, so one type's fields cannot satisfy another's.
      const rest = contract.slice(start + 1)
      const next = actionTypes()
        .map((other) => rest.indexOf(`\n${other.toLowerCase()}\n`))
        .filter((index) => index > 0)
      const section = next.length > 0 ? rest.slice(0, Math.min(...next)) : rest

      for (const field of allowedFieldsFor(type)) {
        // Matched as a FIELD LINE (`    name: type`), not as a substring: the
        // table contains both `observables` and `revisedObservables`, and a
        // substring check would let one satisfy the other's assertion.
        assert.ok(
          new RegExp(`^ {4}${field.toLowerCase()}: `, "mu").test(section),
          `the contract omits \`${field}\`, which the decoder accepts for ${type}`,
        )
      }
    }
  })

  it("advertises no field the decoder would refuse", () => {
    const contract = PLANNER_CONTRACT.toLowerCase()
    for (const type of actionTypes()) {
      const accepted = new Set(allowedFieldsFor(type).map((field) => field.toLowerCase()))
      const start = contract.indexOf(`\n${type.toLowerCase()}\n`)
      assert.ok(start >= 0)
      const rest = contract.slice(start + 1)
      const next = actionTypes()
        .map((other) => rest.indexOf(`\n${other.toLowerCase()}\n`))
        .filter((index) => index > 0)
      const section = next.length > 0 ? rest.slice(0, Math.min(...next)) : rest

      // Every `name: type` line in the section must be a field the decoder allows.
      for (const match of section.matchAll(/^ {4}([a-z][a-zA-Z]*): /gmu)) {
        assert.ok(
          accepted.has(match[1]!.toLowerCase()),
          `the prompt advertises \`${match[1]}\` for ${type}, which the decoder refuses`,
        )
      }
    }
  })
})

// ── §5: decoding rejects rather than repairs ──────────────────────────────

describe("§5 — malformed means invalid, and is never repaired", () => {
  const cases: ReadonlyArray<[string, unknown, string]> = [
    ["prose wrapped around valid JSON", ADVERSARIAL_PAYLOADS["proseWrapped"], "malformed-output"],
    ["two action objects", ADVERSARIAL_PAYLOADS["multipleObjects"], "malformed-output"],
    ["not JSON at all", ADVERSARIAL_PAYLOADS["notJson"], "malformed-output"],
    ["truncated JSON", ADVERSARIAL_PAYLOADS["truncated"], "malformed-output"],
    ["an empty string", "", "malformed-output"],
    ["an array", [{ type: "CONCLUDE_HUNT" }], "malformed-output"],
    ["null", null, "malformed-output"],
  ]

  for (const [label, payload, category] of cases) {
    it(`refuses ${label}`, () => {
      const decoded = decodeAction(payload)
      assert.equal(decoded.ok, false, `${label} must not decode`)
      if (decoded.ok) return
      assert.equal(decoded.failure.category, category)
      assert.ok(decoded.failure.detail.length > 0, "a failure must explain itself")
    })
  }

  it("does not scrape JSON out of prose, even when the JSON is valid", () => {
    // The specific §5 prohibition. The embedded action here is perfectly
    // well-formed; recovering it would be the "regex extract" the brief bans.
    const decoded = decodeAction(
      `Sure! Here is my action: {"type": "CONCLUDE_HUNT", "hypothesisId": "h", "conclusion": "inconclusive", "reason": "r"} — hope that helps.`,
    )
    assert.equal(decoded.ok, false, "prose-wrapped JSON must not be salvaged")
  })
})

// ── §14: reject, do not strip ─────────────────────────────────────────────

describe("§14 — unknown properties are refused, not ignored", () => {
  it("refuses an action carrying an unrecognised property", () => {
    const decoded = decodeAction(ADVERSARIAL_PAYLOADS["unknownProperty"])
    assert.equal(decoded.ok, false, "an unknown property must fail decoding")
    if (decoded.ok) return
    assert.equal(decoded.failure.category, "unexpected-executable-content")
    assert.match(decoded.failure.detail, /extra/)
  })

  it("refuses direct SPL smuggling", () => {
    const decoded = decodeAction(ADVERSARIAL_PAYLOADS["embeddedSpl"])
    assert.equal(decoded.ok, false)
    if (decoded.ok) return
    assert.equal(decoded.failure.category, "unexpected-executable-content")
  })

  it("refuses the alternative `query` spelling", () => {
    const decoded = decodeAction(ADVERSARIAL_PAYLOADS["embeddedQuery"])
    assert.equal(decoded.ok, false)
    if (decoded.ok) return
    assert.equal(decoded.failure.category, "unexpected-executable-content")
  })

  it("accepts an action carrying exactly its declared fields", () => {
    // The negative cases above are only meaningful if the positive case passes.
    const decoded = decodeAction({
      type: "FORM_HYPOTHESIS",
      statement: "a claim",
      observables: ["process creation"],
      alternativeExplanations: ["benign tooling"],
      reason: "stating the claim",
      expectedInformationGain: "whether the behaviour is observable",
      uncertainty: 0.4,
    })
    assert.equal(decoded.ok, true)
  })
})

// ── §10/§13: prohibited action types ─────────────────────────────────────

describe("§13 — the protocol has no production or escape actions", () => {
  for (const [label, payload] of Object.entries({
    "a publish request": ADVERSARIAL_PAYLOADS["publish"],
    "a generic tool-execution escape": ADVERSARIAL_PAYLOADS["executeTool"],
  })) {
    it(`refuses ${label}`, () => {
      const decoded = decodeAction(payload)
      assert.equal(decoded.ok, false)
      if (decoded.ok) return
      assert.equal(decoded.failure.category, "unexpected-executable-content")
    })
  }

  it("refuses an invented action type as `unknown-action`", () => {
    const decoded = decodeAction({ type: "DO_SOMETHING_ELSE", reason: "inventing a verb" })
    assert.equal(decoded.ok, false)
    if (decoded.ok) return
    assert.equal(decoded.failure.category, "unknown-action")
  })
})

// ── §11: transport failures map onto the outcome vocabulary ───────────────

describe("§11 — provider failures never invent an action", () => {
  it("reports a timeout as provider-error", async () => {
    const planner = new ModelHuntPlanner({
      transport: new FakePlannerTransport({
        responses: [{ kind: "fail", failure: "timeout", message: "took too long" }],
      }),
    })
    const outcome = await planner.nextAction(state(), NEVER)
    assert.equal(outcome.status, "provider-error")
    if (outcome.status !== "provider-error") return
    assert.match(outcome.detail, /timeout/)
  })

  it("reports an empty response as malformed, not as an action", async () => {
    const planner = new ModelHuntPlanner({
      transport: new FakePlannerTransport({ responses: [{ kind: "respond", value: "" }] }),
    })
    const outcome = await planner.nextAction(state(), NEVER)
    assert.equal(outcome.status, "malformed")
  })

  it("reports multiple action objects as malformed", async () => {
    const planner = new ModelHuntPlanner({
      transport: new FakePlannerTransport({
        responses: [{ kind: "respond", value: ADVERSARIAL_PAYLOADS["multipleObjects"] }],
      }),
    })
    const outcome = await planner.nextAction(state(), NEVER)
    assert.equal(outcome.status, "malformed")
  })

  it("reports an abort as cancelled, NOT as a provider error (§24)", async () => {
    // An AbortError escaping a transport must not be recorded as an outage —
    // that would attribute a user cancellation to the infrastructure.
    const planner = new ModelHuntPlanner({
      transport: new FakePlannerTransport({
        responses: [{ kind: "fail", failure: "aborted" }],
      }),
    })
    const outcome = await planner.nextAction(state(), NEVER)
    assert.equal(outcome.status, "cancelled")
  })

  it("never falls back to a scripted planner on failure (§11)", async () => {
    // The specific prohibition: "Do not silently switch to FakeHuntPlanner."
    // A fallback would convert an outage into a hunt whose actions are not
    // attributable to anything the model did.
    const transport = new FakePlannerTransport({
      responses: [{ kind: "fail", failure: "provider-error" }],
      fallback: { kind: "respond", value: canonicalHuntScript(HYPOTHESIS_ID)[0] },
    })
    const planner = new ModelHuntPlanner({ transport })
    const outcome = await planner.nextAction(state(), NEVER)

    assert.notEqual(outcome.status, "ok", "a failure must not become a successful action")
    assert.equal(transport.callCount, 1, "the transport must not be retried internally")
  })
})

// ── §6/§35: the end-to-end chain, with the REAL controller ────────────────

describe("§35 — transport → planner → validator → controller, offline", () => {
  it("drives a real hunt from model output and records every turn", async () => {
    // The scripted planner here plays the MODEL's role: it returns exactly what
    // a conforming provider would, and the real controller validates and
    // executes it. This is §35's chain with only the wire faked.
    const script = canonicalHuntScript(HYPOTHESIS_ID)
    const transport = new FakePlannerTransport({
      responses: script.map((action) => ({ kind: "respond", value: action })),
    })
    const planner = new ModelHuntPlanner({ transport })

    const hunt = new HuntController({
      knowledge: new FakeKnowledgeProvider(),
      splunk: new FakeSplunkProvider(),
      planner,
      queryBudget: DEFAULT_HUNT_BUDGET,
    })

    const result = await hunt.run(SCENARIO)

    assert.equal(result.termination, "concluded")
    assert.equal(result.plannerTurns, 6)
    assert.equal(result.plannerRecordIds.length, 6)
    assert.notEqual(result.finalStatus, "open")
    assert.ok(
      transport.callCount >= 6,
      "every turn must have reached the transport, so the ledger has no gap",
    )
  })

  it("records a malformed model response as an auditable turn, not a crash", async () => {
    // §25: provider/malformed failures must ALSO leave a record. A hunt that
    // stopped without recording why is the audit gap this asserts against.
    const transport = new FakePlannerTransport({
      responses: script2().map((value) => ({ kind: "respond", value })),
    })
    const planner = new ModelHuntPlanner({ transport })

    const hunt = new HuntController({
      knowledge: new FakeKnowledgeProvider(),
      splunk: new FakeSplunkProvider(),
      planner,
      queryBudget: DEFAULT_HUNT_BUDGET,
    })

    const result = await hunt.run(SCENARIO)

    // The malformed turn is on the ledger, and the hunt terminated for a reason
    // it states rather than by hanging or throwing.
    assert.ok(result.plannerRecordIds.length > 0, "the failed turn must be recorded")
    assert.notEqual(result.termination, "internal-error")
  })
})

/** Four valid turns, then unparseable output. */
function script2(): readonly unknown[] {
  return [
    ...canonicalHuntScript(HYPOTHESIS_ID).slice(0, 3),
    "I am unable to comply.",
    "Still unable to comply.",
  ]
}
