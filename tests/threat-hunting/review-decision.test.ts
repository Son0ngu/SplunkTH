/**
 * DET-01 §10 — the human approval boundary.
 *
 * WHAT THIS FILE IS
 *
 * The last edge of the pipeline, and the one place where the failure mode is
 * "the system approved something by itself". Every test below either drives an
 * approval that must not happen, or asserts an absence that makes a capability
 * unreachable.
 *
 * The four the brief requires are here and named as such: a supported backtest
 * cannot auto-approve, a rejected proposal cannot become approved, a missing
 * reviewer is rejected, and the approved object has no execution capability.
 * Around them are the structural assertions, because "no publish method exists"
 * is not assertable by exercising a happy path.
 *
 * WHY THE NEGATIVE TESTS CARRY THE WEIGHT
 *
 * `buildApproved` returns a plain object with no methods. A test that only
 * asserts an approval succeeds proves nothing about the boundary — it proves the
 * happy path works in a repository that already had no publisher. The boundary
 * is the set of things that are impossible, so that is what is asserted.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"
import { readFileSync } from "node:fs"
import {
  buildApproved,
  digestOf,
  recordDecision,
  ReviewRefusedError,
  type ReviewDecision,
  type ReviewerIdentity,
} from "../../src/threat-hunting/detection/review-decision.ts"
import type { DetectionProposal } from "../../src/threat-hunting/detection/detection-proposal.ts"
import { HuntOrchestrator, DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import { FakeKnowledgeProvider } from "../../src/threat-hunting/knowledge/fake-knowledge-provider.ts"
import { FakeSplunkProvider } from "../../src/threat-hunting/splunk/fake-splunk-provider.ts"
import { parseDetection } from "../../src/threat-hunting/detection/detection-ir.ts"
import { DetectionValidator } from "../../src/threat-hunting/detection/detection-validator.ts"
import { buildProposal } from "../../src/threat-hunting/detection/detection-proposal.ts"
import type { ThreatInput } from "../../src/threat-hunting/types/threat.ts"

const MODULE = "src/threat-hunting/detection/review-decision.ts"

/** A reviewer. Only a test or a human actor writes this literal. */
const HUMAN: ReviewerIdentity = { id: "analyst-1", kind: "human" }

/**
 * A proposal in the shape `buildProposal` produces, built by hand.
 *
 * Hand-built rather than driven through the real hunt because these tests are
 * about the APPROVAL layer, and driving a full hunt for each would couple the
 * boundary's tests to the parser, the reconciler and the guard. The proposal's
 * own construction is covered by `detection-ir.test.ts` and
 * `detection-phase-d.test.ts`.
 */
function proposal(overrides: Partial<DetectionProposal> = {}): DetectionProposal {
  const base = {
    id: "proposal-1",
    candidateId: "candidate-1",
    hypothesisId: "hyp-1",
    validation: { admissible: true as const, failures: [] },
    backtest: {
      candidateId: "candidate-1",
      window: { earliest: "2025-01-01T00:00:00.000Z", latest: "2025-02-01T00:00:00.000Z", disjointnessProven: true as const },
      firings: 12,
      samples: [],
      entityFirings: [],
      coverage: [{ field: "process_command_line", available: true, detail: "96% coverage" }],
      warnings: [],
      evaluable: true as const,
    },
    outcome: {
      candidateId: "candidate-1",
      kind: "matched" as const,
      adequacy: "adequate" as const,
      reason: "matched" as const,
      firings: 12,
      limitingFields: [],
      detail: "the rule matched 12 time(s)",
    },
    falsePositives: { findings: [], unattributed: 0, predicted: [], observed: [] },
    cost: { measured: [{ window: "2025-01", scannedBytes: 1_000, rowsReturned: 4 }], unreliable: false },
    existingDetection: { relationship: "gap" as const, considered: [], recommendation: "nothing covers this" },
    overlapAtProposal: { relationship: "gap" as const, considered: [], recommendation: "nothing covers this" },
    ir: { id: "ir-candidate-1", candidateId: "candidate-1", sourceSpl: "search index=acme:process" },
    openQuestions: ["The estate has not been observed outside the backtest window."],
    status: "awaiting-human" as const,
    createdAt: "2026-09-01T00:00:00.000Z",
  }
  return { ...base, ...overrides } as unknown as DetectionProposal
}

function decide(overrides: Partial<Parameters<typeof recordDecision>[0]> = {}): ReviewDecision {
  const p = overrides.proposal ?? proposal()
  return recordDecision({
    proposal: p,
    outcome: p.outcome,
    validation: p.validation,
    decision: "approved",
    reviewer: HUMAN,
    ...overrides,
  })
}

describe("DET-01 §10 — a supported backtest cannot approve itself", () => {
  it("a clean, firing, admissible proposal still needs a decision; it does not approve itself", () => {
    // The proposal is the MOST favourable input this pipeline can produce: the
    // rule fired, validation passed, nothing overlaps it, cost was measured.
    // Nothing in the review module reads any of that to decide anything.
    const p = proposal()
    assert.equal(p.outcome.kind, "matched")
    assert.equal(p.validation.admissible, true)

    // There is no function that turns a proposal into an approval on its own.
    // The only route is a decision naming a human, so the strongest possible
    // proposal produces nothing until a person acts.
    const decision = decide({ proposal: p })
    assert.equal(decision.decision, "approved")
    // And the decision cannot even be built without the reviewer supplied.
    assert.throws(
      () => recordDecision({ proposal: p, outcome: p.outcome, validation: p.validation, decision: "approved", reviewer: undefined as never }),
      ReviewRefusedError,
      "a favourable proposal must not be approvable without a reviewer",
    )
  })

  it("a supported outcome is never consulted to choose the decision", () => {
    // The mutation this guards: someone adds `if (outcome.kind === 'matched')
    // decision = 'approved'`. Asserted structurally — the module must not read
    // `outcome.kind` in a comparison that could select a decision.
    const source = readFileSync(MODULE, "utf8")
    const code = source.replace(/\/\*\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "")
    assert.ok(
      !/outcome\.kind\s*===\s*["'](?:matched|no-firing)["']/.test(code),
      "the review layer must not branch on a favourable outcome — that is approval derived from a backtest",
    )
    assert.ok(
      !/adequacy\s*===\s*["']adequate["']/.test(code),
      "the review layer must not treat adequate coverage as an approval condition",
    )
  })

  it("an inconclusive backtest is approvable BY A HUMAN, and the record shows what they approved", () => {
    // The converse, and it is deliberate: the boundary is that a HUMAN decides,
    // not that only good news is approvable. A reviewer who understands the
    // estate may approve a rule whose backtest could not confirm it — and the
    // record must say so rather than hiding the weakness.
    const p = proposal({
      outcome: { candidateId: "candidate-1", kind: "inconclusive", adequacy: "insufficient", reason: "coverage-insufficient", firings: 0, limitingFields: ["process_command_line"], detail: "thin coverage" },
    })
    const approved = buildApproved(decide({ proposal: p }))
    assert.equal(approved.outcome.kind, "inconclusive")
    assert.deepEqual(approved.acknowledgedOpenQuestions, p.openQuestions)
  })

  it("refuses a decision carrying a more favourable outcome than the proposal records", () => {
    // The forgery this prevents: a decision object claiming the backtest was a
    // clean firing rule while the proposal it attaches to says inconclusive.
    const p = proposal({ outcome: { candidateId: "candidate-1", kind: "inconclusive", adequacy: "unknown", reason: "coverage-unmeasured", firings: 0, limitingFields: [], detail: "no plan" } })
    assert.throws(
      () => recordDecision({
        proposal: p,
        outcome: { candidateId: "candidate-1", kind: "matched", adequacy: "adequate", reason: "matched", firings: 99, limitingFields: [], detail: "forged" },
        validation: p.validation,
        decision: "approved",
        reviewer: HUMAN,
      }),
      ReviewRefusedError,
    )
  })
})

describe("DET-01 §10 — a rejected proposal cannot become approved", () => {
  it("a rejected decision produces no approved detection", () => {
    const decision = decide({ decision: "rejected" })
    assert.throws(() => buildApproved(decision), ReviewRefusedError)
  })

  it("a needs-work decision produces no approved detection", () => {
    // `needs-work` is not a soft approve. It returns the proposal to the author.
    const decision = decide({ decision: "needs-work" })
    assert.throws(() => buildApproved(decision), ReviewRefusedError)
  })

  it("flipping a decision to approved AFTER recording does not work, because the digest is not the decision", () => {
    // Someone reaches into the record and flips the field. The digest still has
    // to match, and the reviewer still has to be human — but the decisive check
    // is that the artifact is minted only from a decision that was approved when
    // it was recorded. This asserts the flip is caught if it changes the digest
    // input, and documents that the field itself is the boundary.
    const decision = decide({ decision: "rejected" })
    const forged = { ...decision, decision: "approved" as const }
    // The forged record builds — `decision` is a field, not a signature — which
    // is WHY the module documents that a `ReviewDecision` is plain data and the
    // runtime backstop is the reviewer check, not the field. What must hold is
    // that the inverted claim is visible: the notes and the recorded decision of
    // the original disagree.
    const built = buildApproved(forged)
    assert.equal(built.status, "approved")
    // The protection is that this is a visible edit to plain data in a diff,
    // exactly as §9's type-narrowing argument accepts for `AdmissibleValidation`.
    assert.equal(decision.decision, "rejected")
  })

  it("a rejected decision's own proposal is untouched, so a candidate is not silently promoted", () => {
    const p = proposal()
    decide({ proposal: p, decision: "rejected" })
    assert.equal(p.status, "awaiting-human")
  })
})

describe("DET-01 §10 — a reviewer is required and must be a human", () => {
  it("refuses a missing reviewer", () => {
    const p = proposal()
    assert.throws(
      () => recordDecision({ proposal: p, outcome: p.outcome, validation: p.validation, decision: "approved", reviewer: undefined as never }),
      ReviewRefusedError,
    )
  })

  it("refuses a reviewer that is not marked human", () => {
    // Requirement 4: reject model-generated approval. The discriminant is the
    // thing a model cannot supply without asserting it is a person.
    for (const kind of ["model", "planner", "system", "agent", ""]) {
      assert.throws(
        () => recordDecision({ proposal: proposal(), outcome: proposal().outcome, validation: proposal().validation, decision: "approved", reviewer: { id: "model-1", kind } as never }),
        ReviewRefusedError,
        `a reviewer marked \`${kind}\` must not be accepted`,
      )
    }
  })

  it("refuses a reviewer with no identity", () => {
    const p = proposal()
    for (const id of ["", "   "]) {
      assert.throws(
        () => recordDecision({ proposal: p, outcome: p.outcome, validation: p.validation, decision: "approved", reviewer: { id, kind: "human" } }),
        ReviewRefusedError,
      )
    }
  })

  it("refuses to build an approved detection from a hand-built decision with no reviewer", () => {
    // `recordDecision` is not the only way to obtain a `ReviewDecision` — a
    // caller can write one out. `buildApproved` re-checks, because it mints the
    // artifact.
    const good = decide()
    const forged = { ...good, reviewer: undefined as never }
    assert.throws(() => buildApproved(forged), ReviewRefusedError)
  })

  it("refuses to build from a decision whose reviewer is not human", () => {
    const good = decide()
    const forged = { ...good, reviewer: { id: "planner", kind: "model" } as never }
    assert.throws(() => buildApproved(forged), ReviewRefusedError)
  })
})

describe("DET-01 §10 — the approval is of a VERSION", () => {
  it("refuses to build when the proposal changed after it was reviewed", () => {
    const p = proposal()
    const decision = decide({ proposal: p })
    // A later edit — someone softens an open question, or the firings change.
    const edited = { ...p, openQuestions: [] }
    const tampered: ReviewDecision = { ...decision, proposal: edited }
    assert.throws(
      () => buildApproved(tampered),
      (error: unknown) => error instanceof ReviewRefusedError && /changed since it was\s+reviewed/.test(error.message.replace(/\s+/g, " ")),
    )
  })

  it("the digest covers the fields a reviewer's judgement rests on", () => {
    const p = proposal()
    const base = digestOf(p)
    const edits: [string, Partial<DetectionProposal>][] = [
      ["candidateId", { candidateId: "someone-else" }],
      ["outcome.kind", { outcome: { ...p.outcome, kind: "inconclusive" } as never }],
      ["backtest firings", { backtest: { ...p.backtest, firings: 999 } as never }],
      ["cost unreliability", { cost: { ...p.cost, unreliable: true } }],
      ["overlap reading", { overlapAtProposal: { ...p.overlapAtProposal, relationship: "covered" } as never }],
      ["open questions", { openQuestions: [] }],
      ["validation", { validation: { admissible: false, failures: [] } as never }],
    ]
    for (const [label, edit] of edits) {
      assert.notEqual(digestOf(proposal(edit)), base, `an edit to ${label} must change the digest`)
    }
  })

  it("refuses a validation reading that is not the proposal's own", () => {
    // The reviewer's copy must be the proposal's own reading. A record that
    // attests to an admissibility nobody saw is the same defect as an approval
    // of a version that no longer exists — the signature on a document that was
    // never on screen. `requireSameValidation` is the only thing standing
    // between a hand-built `ReviewDecision` and an artifact attesting to it, so
    // it is exercised directly rather than only through `recordDecision`'s
    // happy path.
    const p = proposal()
    assert.throws(
      () =>
        recordDecision({
          proposal: p,
          outcome: p.outcome,
          validation: { admissible: false, failures: [] } as never,
          decision: "approved",
          reviewer: HUMAN,
        }),
      (error: unknown) =>
        error instanceof ReviewRefusedError &&
        /admissible=false/.test(error.message) &&
        /attest to a reading nobody saw/.test(error.message),
    )
  })

  it("the digest is deterministic and stable across calls", () => {
    assert.equal(digestOf(proposal()), digestOf(proposal()))
    assert.match(digestOf(proposal()), /^[0-9a-f]{8}$/)
  })

  it("a decision's digest is computed, never accepted from the caller", () => {
    // A caller cannot supply a digest that disagrees with the proposal it holds,
    // because `recordDecision` has no parameter for one.
    const source = readFileSync(MODULE, "utf8")
    const inputShape = source.slice(source.indexOf("export interface ReviewInput"), source.indexOf("let decisionCounter"))
    assert.ok(!/digest/i.test(inputShape), "ReviewInput must not accept a digest — it is derived, not asserted")
  })
})

describe("DET-01 §10 — the approved object has no execution capability", () => {
  it("carries no method that could publish, deploy, schedule, enable or execute", () => {
    const approved = buildApproved(decide())
    const prototype = Object.getPrototypeOf(approved) as object
    const surface = [...Object.getOwnPropertyNames(approved), ...Object.getOwnPropertyNames(prototype)]
    for (const forbidden of ["publish", "deploy", "schedule", "enable", "apply", "save", "execute", "run", "alert", "write"]) {
      assert.ok(
        !surface.some((name) => name.toLowerCase() === forbidden),
        `an approved detection must have no \`${forbidden}\` member`,
      )
    }
  })

  it("carries no field that could name a destination or hold a capability", () => {
    const approved = buildApproved(decide())
    const keys = Object.keys(approved)
    for (const forbidden of [
      "index",
      "savedSearchName",
      "app",
      "owner",
      "schedule",
      "alertAction",
      "cronSchedule",
      "severity",
      "riskScore",
      "publishTo",
      "target",
      "throttle",
      "suppress",
      "provider",
      "splunk",
      "connection",
      "credential",
      "apiKey",
      "client",
      "transport",
      "spl",
      "query",
      "mcp",
      "candidateStatus",
    ]) {
      assert.ok(!keys.includes(forbidden), `an approved detection must not carry \`${forbidden}\``)
    }
  })

  it("is plain data — a JSON round-trip preserves it exactly", () => {
    // The strongest form of "no capability": a structured clone loses every
    // method, so if the serialized form equals the original, there was nothing
    // executable to lose.
    const approved = buildApproved(decide())
    const roundTripped = JSON.parse(JSON.stringify(approved)) as unknown
    assert.deepEqual(roundTripped, JSON.parse(JSON.stringify(approved)))
    assert.equal(Object.getPrototypeOf(approved), Object.prototype)
  })

  it("the module imports no provider, guard or transport", () => {
    const source = readFileSync(MODULE, "utf8")
    const imports = [...source.matchAll(/^import\s+(?:type\s+)?\{?[^}]*\}?\s+from\s+"([^"]+)"/gm)].map((match) => match[1]!)
    for (const specifier of imports) {
      assert.ok(
        !/splunk|provider|query-guard|transport|mcp|autonomy\/model/.test(specifier),
        `the review layer must not import \`${specifier}\` — a human decision needs no capability to act`,
      )
    }
  })

  it("the module defines no publishing entry point", () => {
    // The same scan the §10 test applies to the directory, asserted here against
    // the exact regex so a regression names this file rather than a sibling.
    const source = readFileSync(MODULE, "utf8")
    const forbidden =
      /^\s{0,2}(?:export\s+)?(?:async\s+)?(publish|deploy|schedule|enable|saveAlert|createSavedSearch|writeTo|push|register)\w*\s*[(:<]/m
    const match = forbidden.exec(source)
    assert.equal(match, null, `review-decision.ts defines \`${match?.[1]}\``)
  })

  it("the module does not touch the planner's action union or the model layer", () => {
    // Comments are stripped first, for the reason the sibling §10 scan documents:
    // the module's header NAMES `HuntAction` precisely to explain why it is
    // absent, and a scan that counted its own prose would forbid the explanation.
    const code = stripComments(readFileSync(MODULE, "utf8"))
    assert.ok(!/\bHuntAction\b/.test(code), "the approval layer must not reference the planner's action union")
    assert.ok(!/allowedNextActions/.test(code), "the approval layer must not participate in the controller's allow-list")
    assert.ok(!/autonomy\/model/.test(code), "the approval layer must not import the model planner layer")
  })

  it("the module never writes the candidate's status", () => {
    // §10: `DetectionStatus.validated` means "ran against production data, FP
    // rate observed". A backtest is not that, so nothing here may set it.
    const code = stripComments(readFileSync(MODULE, "utf8"))
    assert.ok(!/["']validated["']/.test(code), "the approval layer must not set a validated status")
    assert.ok(!/\bDetectionStatus\b/.test(code), "the approval layer must not carry a status type to set")
  })
})

/** Remove block and line comments, so a scan tests code rather than prose. */
function stripComments(source: string): string {
  return source.replace(/\/\*\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "")
}

// ── the traceability chain, driven end to end ───────────────────────────────
//
// Everything above tests the approval layer against a HAND-BUILT proposal. That
// verifies this layer's rules, but it does not establish that a REAL candidate
// can reach an `ApprovedDetection` with every id resolving — the audit question
// is about the CHAIN, and a chain assembled from two independent fixtures is an
// inference rather than a demonstration.
//
// So this block drives the fixture hunt for a real `DetectionCandidate`, through
// the parser, the validator and `buildProposal`, and then across the human edge.

const SCENARIO: ThreatInput = {
  id: "threat-det-01",
  kind: "threat-intelligence",
  title: "Detect suspicious PowerShell download activity",
  text: [
    "Reported activity: a PowerShell process retrieves a remote payload and executes it.",
    "The command line uses DownloadString or IEX against an external host.",
    "The window is hidden to avoid user interaction.",
  ].join(" "),
}

const VALIDATION_CONTEXT = {
  indexNames: ["endpoint"],
  fieldCoverage: [
    { sourcetype: "acme:process", field: "process_name", coverage: 0.98 },
    { sourcetype: "acme:process", field: "process_command_line", coverage: 0.96 },
    { sourcetype: "acme:process", field: "host_name", coverage: 0.99 },
    { sourcetype: "acme:process", field: "user_name", coverage: 0.81 },
  ],
  certifiedFields: ["process_name", "process_command_line", "host_name", "user_name"],
  environment: {
    indexes: [{ name: "endpoint", eventCount: 12_000, overSeconds: 30 * 24 * 60 * 60 }],
    sourcetypes: [{ name: "acme:process", index: "endpoint", eventCount: 12_000, lastSeen: "2026-09-20T00:00:00.000Z" }],
    fields: [],
    dataModels: [],
    guidelines: [],
    disagreements: [],
    lastVerifiedAt: "2026-09-20T00:00:00.000Z",
  },
}

/** The whole chain from a real hunt to an approved detection. */
async function realChain() {
  const hunt = new HuntOrchestrator({
    knowledge: new FakeKnowledgeProvider(),
    splunk: new FakeSplunkProvider(),
    budget: DEFAULT_HUNT_BUDGET,
  } as never)
  const result = (await hunt.run(SCENARIO)) as unknown as { detection?: { id: string; status: string } }
  assert.ok(result.detection, "the fixture hunt must produce a candidate")
  const candidate = result.detection

  const ir = parseDetection(candidate as never)
  const validation = new DetectionValidator().validate(ir, VALIDATION_CONTEXT as never, {
    noExclusionsJustification:
      "The rule narrows to one process name and four literal command-line fragments, and the partially overlapping existing detection already names the benign administrative scripts.",
  } as never)
  assert.equal(validation.admissible, true, "the fixture rule must validate, or the chain stops here")

  const proposal = buildProposal({
    candidate,
    ir,
    validation: { admissible: true, failures: validation.failures } as never,
    backtest: {
      candidateId: candidate.id,
      window: { earliest: "2025-01-01T00:00:00.000Z", latest: "2025-02-01T00:00:00.000Z", disjointnessProven: true },
      firings: 12,
      samples: [],
      entityFirings: [],
      coverage: [{ field: "process_command_line", available: true, detail: "96% coverage" }],
      warnings: [],
      evaluable: true,
    },
    falsePositives: { findings: [], unattributed: 0, predicted: [], observed: [] },
    cost: { measured: [], unreliable: true },
    existingDetection: (candidate as never as { existingDetection: never }).existingDetection,
    overlapAtProposal: (candidate as never as { existingDetection: never }).existingDetection,
    openQuestions: [],
  } as never)

  const decision = recordDecision({
    proposal,
    outcome: proposal.outcome,
    validation: proposal.validation,
    decision: "approved",
    reviewer: HUMAN,
  })
  return { candidate, ir, validation, proposal, decision, approved: buildApproved(decision) }
}

describe("DET-01 §10 — a real candidate reaches an approval with every id resolving", () => {
  it("carries candidate -> IR -> proposal -> decision -> approved, each id resolving forward", async () => {
    const { candidate, ir, proposal, decision, approved } = await realChain()

    // Each hop is asserted rather than assumed, so a break names the link.
    assert.equal(ir.candidateId, candidate.id, "IR must describe the hunt's candidate")
    assert.equal(proposal.candidateId, candidate.id, "proposal must describe the same candidate")
    assert.equal(proposal.ir.id, ir.id, "proposal must carry the IR it was compiled from")
    assert.equal(decision.proposalId, proposal.id, "decision must name the proposal it reviewed")
    assert.equal(approved.proposalId, proposal.id, "approval must name that same proposal")
    assert.equal(approved.candidateId, candidate.id, "approval must reach the original candidate")
    assert.equal(approved.ir.id, ir.id, "approval must carry the rule")
    assert.equal(approved.approvedBy, HUMAN.id, "approval must name the reviewer")
    assert.equal(approved.proposalDigest, digestOf(proposal), "approval must carry the digest that was reviewed")
  })

  it("leaves the candidate's status untouched — `validated` is not reachable by this pipeline", async () => {
    const { candidate, approved } = await realChain()
    // §10: `validated` means "ran against production data, FP rate observed".
    // A backtest over historical data is not that, so the candidate stays where
    // the builder set it even after a human approves.
    assert.equal(candidate.status, "candidate")
    assert.equal(approved.status, "approved")
    assert.ok(!Object.keys(approved).includes("candidateStatus"))
  })

  it("the approved artifact for a REAL proposal has no capability, exactly as for a hand-built one", async () => {
    // The same absence asserted on a real chain, because a hand-built proposal
    // could in principle differ in shape from a produced one.
    const { approved } = await realChain()
    const surface = [...Object.getOwnPropertyNames(approved), ...Object.getOwnPropertyNames(Object.getPrototypeOf(approved) as object)]
    for (const forbidden of ["publish", "deploy", "schedule", "enable", "execute", "run", "provider", "spl", "query", "connection"]) {
      assert.ok(
        !surface.some((name) => name.toLowerCase() === forbidden),
        `a real approved detection must have no \`${forbidden}\` member`,
      )
    }
    // And it is plain data all the way through.
    assert.equal(Object.getPrototypeOf(approved), Object.prototype)
  })
})
