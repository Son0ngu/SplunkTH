/**
 * DET-01-02 — the reviewer call site, and the channel that reaches it.
 *
 * Three things are under test, and they fail in three different ways:
 *
 *   `reviewProposal` — the human edge. The load-bearing claim is that the
 *   DECISION IS THE ANSWER and nothing else: a matrix of four backtest verdicts
 *   against three answers, asserting the recorded decision follows the answer
 *   every time. If a future author makes a `matched` outcome approve itself, or
 *   makes an `inconclusive` one refuse, the matrix fails.
 *
 *   `readProposalDocument` — the input channel. The load-bearing claim is that
 *   it is a VERIFIER and not a second constructor: it re-derives the outcome
 *   with `classifyBacktest` and the caveats with `derivedOpenQuestions`, and
 *   refuses a document that disagrees with either.
 *
 *   the wiring — the TOOLS-01 lesson. A call site nothing calls is latent, so
 *   `main.ts` is read as text and required to reach both, the way
 *   `cli-hunt-tools.test.ts` requires the tool surface to be reached.
 */

import { test, describe } from "node:test"
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"

import { buildProposal, derivedOpenQuestions } from "../src/threat-hunting/detection/detection-proposal.ts"
import type { DetectionProposal } from "../src/threat-hunting/detection/detection-proposal.ts"
import type { BacktestOutcome, BacktestOutcomeKind } from "../src/threat-hunting/detection/backtest-outcome.ts"
import { readCost, isCostRefusal } from "../src/threat-hunting/detection/cost-reading.ts"
import { reviewProposal } from "../src/cli/review-proposal.ts"
import { readProposalDocument, ProposalDocumentRefusedError } from "../src/cli/proposal-document.ts"

// ── fixtures ───────────────────────────────────────────────────────────────

/** An overlap reading with nothing considered — the shape the analyzer returns for a gap. */
function gap() {
  return {
    relationship: "gap" as const,
    considered: [] as readonly string[],
    recommendation: "no existing detection covers this behaviour",
  }
}

/**
 * A COMPLETE IR.
 *
 * Hand-written rather than cast, unlike the Phase D fixture: the document reader
 * validates this structure field by field, and the renderer prints the rule, so
 * a stub here would test the stub.
 */
function completeIr(candidateId: string) {
  return {
    id: `ir-${candidateId}`,
    candidateId,
    sourceSpl: "index=endpoint sourcetype=acme:process process_command_line=*powershell* | where host_name!=\"build-01\"",
    search: { indexes: ["endpoint"], sourcetypes: ["acme:process"], unscopedIndex: false },
    predicates: [
      { field: "process_command_line", operator: "contains" as const, value: "powershell", clause: "process_command_line=*powershell*" },
    ],
    fieldsRead: ["process_command_line", "host_name"],
    fieldsProjected: ["host_name", "process_command_line"],
    exclusions: [{ field: "host_name", pattern: "build-01", literal: "host_name!=\"build-01\"" }],
    commands: [{ name: "where", classification: "streaming" as const }],
    timeSemantics: "open" as const,
    unparsed: [] as readonly { text: string; offset: number }[],
  }
}

function backtest(candidateId: string, firings: number, available = true) {
  return {
    candidateId,
    window: { earliest: "2025-01-01T00:00:00Z", latest: "2025-01-08T00:00:00Z", disjointnessProven: true as const },
    firings,
    samples: [],
    entityFirings: [],
    coverage: [{ field: "process_command_line", available, detail: available ? "96% coverage" : "0% coverage" }],
    warnings: [],
    evaluable: true as const,
  }
}

/**
 * A real proposal, built by the real constructor.
 *
 * `firings: 0` with no plan classifies as `inconclusive`, which is also the case
 * that raises an open question — so the default fixture exercises the path where
 * the caveats matter.
 */
function proposal(overrides: Partial<Parameters<typeof buildProposal>[0]> = {}): DetectionProposal {
  const candidateId = "candidate-1"
  return buildProposal({
    candidate: { id: candidateId, hypothesisId: "hyp-1", existingDetection: gap() },
    ir: completeIr(candidateId),
    validation: { admissible: true as const, failures: [] },
    backtest: backtest(candidateId, 0),
    falsePositives: { findings: [], unattributed: 0, predicted: [], observed: [] },
    cost: { measured: [{ window: "2025-01", scannedBytes: 1_000, rowsReturned: 4 }], unreliable: false },
    existingDetection: gap(),
    overlapAtProposal: gap(),
    openQuestions: [] as readonly string[],
    ...overrides,
  } as Parameters<typeof buildProposal>[0])
}

/**
 * The four verdicts, as `classifyBacktest` would state them.
 *
 * Hand-built on purpose, and it is the only hand-built thing in this file. A
 * proposal reachable through `buildProposal` without a plan can only be
 * `matched` or `inconclusive`, and one reached through the document channel can
 * only be those two as well — so the matrix below could not otherwise exercise
 * `no-firing` or `not-run`. `recordDecision` is documented as having to tolerate
 * a hand-built proposal (it is the same tolerance L3 describes), and the point
 * of the matrix is that the DECISION follows the ANSWER for every verdict,
 * including verdicts no channel currently produces.
 */
const VERDICTS: Readonly<Record<BacktestOutcomeKind, BacktestOutcome>> = {
  matched: {
    candidateId: "candidate-1",
    kind: "matched",
    adequacy: "adequate",
    reason: "matched",
    firings: 3,
    detail: "the rule matched 3 event(s) in a period it was not written from",
    limitingFields: [],
  },
  "no-firing": {
    candidateId: "candidate-1",
    kind: "no-firing",
    adequacy: "adequate",
    reason: "no-matches",
    firings: 0,
    detail: "the rule ran, the estate could have shown it, and it did not fire",
    limitingFields: [],
  },
  inconclusive: {
    candidateId: "candidate-1",
    kind: "inconclusive",
    adequacy: "insufficient",
    reason: "coverage-insufficient",
    firings: 0,
    detail: "process_command_line has no usable coverage in this window",
    limitingFields: ["process_command_line"],
  },
  "not-run": {
    candidateId: "candidate-1",
    kind: "not-run",
    adequacy: "unknown",
    reason: "not-evaluable",
    firings: 0,
    detail: "the backtest was refused before it ran",
    limitingFields: [],
  },
}

/** A proposal carrying the verdict asked for, whatever the backtest could produce. */
function proposalWithOutcome(kind: BacktestOutcomeKind): DetectionProposal {
  return { ...proposal(), outcome: VERDICTS[kind] }
}

/** The document form a producer would emit, and a person would hand to `--review`. */
function documentOf(value: unknown): string {
  return JSON.stringify(value, null, 2)
}

function roundTrip(value: unknown): string {
  return documentOf(JSON.parse(JSON.stringify(value)))
}

/** A prompt that answers with `answer`, recording the order of what happened. */
function scriptedPrompt(answer: string, log: string[] = []) {
  return {
    ask: async (question: string): Promise<string> => {
      log.push("ask")
      assert.ok(question.includes("approve"), "the question must name the three words")
      return answer
    },
    close: () => {},
  }
}

function recorder(): { lines: string[]; write: (line: string) => void } {
  const lines: string[] = []
  return { lines, write: (line: string) => void lines.push(line) }
}

// ── the call site: the decision is the answer ──────────────────────────────

describe("DET-01-02 — the recorded decision is the person's answer", () => {
  const KINDS: readonly BacktestOutcomeKind[] = ["matched", "no-firing", "inconclusive", "not-run"]
  const ANSWERS: readonly [string, string][] = [
    ["approve", "approved"],
    ["reject", "rejected"],
    ["needs-work", "needs-work"],
  ]

  for (const kind of KINDS) {
    for (const [answer, expected] of ANSWERS) {
      test(`a \`${kind}\` backtest answered \`${answer}\` records \`${expected}\``, async () => {
        // The whole of §10 in one assertion. The outcome never chooses the
        // decision — a rule whose backtest matched is rejected by typing
        // `reject`, and a rule whose backtest never ran is approved by typing
        // `approve`. A future author who "improves" this by letting a verdict
        // pick the decision fails twelve tests at once.
        const { write } = recorder()
        const outcome = await reviewProposal({
          proposal: proposalWithOutcome(kind),
          prompt: scriptedPrompt(answer),
          write,
          reviewerId: "analyst-a",
        })
        assert.equal(outcome.kind, "recorded")
        assert.equal(outcome.kind === "recorded" ? outcome.decision.decision : undefined, expected)
      })
    }
  }

  test("an approval builds an approved detection; a rejection and a needs-work do not", async () => {
    const { write } = recorder()
    const approvedRun = await reviewProposal({
      proposal: proposalWithOutcome("matched"),
      prompt: scriptedPrompt("approve"),
      write,
      reviewerId: "analyst-a",
    })
    assert.ok(approvedRun.kind === "recorded" && approvedRun.approved !== undefined)
    assert.equal(approvedRun.kind === "recorded" ? approvedRun.approved?.status : undefined, "approved")

    for (const answer of ["reject", "needs-work"]) {
      const run = await reviewProposal({
        proposal: proposal(),
        prompt: scriptedPrompt(answer),
        write,
        reviewerId: "analyst-a",
      })
      assert.equal(run.kind, "recorded")
      assert.equal(
        run.kind === "recorded" ? run.approved : "built-something",
        undefined,
        `\`${answer}\` produced an approved artifact`,
      )
    }
  })
})

describe("DET-01-02 — no answer records nothing, and there is no default", () => {
  for (const answer of ["", "   ", "maybe", "y e s", "1", "true"]) {
    test(`\`${JSON.stringify(answer)}\` records nothing`, async () => {
      // Not a rejection — nothing at all. A default of "approve" would make the
      // boundary one keystroke wide; a default of "reject" would make an
      // accidental Enter look like a decision.
      const { lines, write } = recorder()
      const outcome = await reviewProposal({
        proposal: proposal(),
        prompt: scriptedPrompt(answer),
        write,
        reviewerId: "analyst-a",
      })
      assert.equal(outcome.kind, "declined")
      assert.ok(
        lines.some((line) => /Nothing recorded/.test(line)),
        "the person must be told that nothing was recorded",
      )
      assert.ok(
        lines.some((line) => /still awaiting a human/.test(line)),
        "the proposal's status must be stated as unchanged",
      )
    })
  }

  test("a declined review produces no decision id at all", async () => {
    // The strongest form of "nothing happened": `recordDecision` mints ids from a
    // module counter, so if it had run, the next recorded decision would skip a
    // number. Two consecutive recorded reviews must be consecutive.
    const { write } = recorder()
    const first = await reviewProposal({
      proposal: proposal(),
      prompt: scriptedPrompt("reject"),
      write,
      reviewerId: "analyst-a",
    })
    await reviewProposal({ proposal: proposal(), prompt: scriptedPrompt(""), write, reviewerId: "analyst-a" })
    const second = await reviewProposal({
      proposal: proposal(),
      prompt: scriptedPrompt("reject"),
      write,
      reviewerId: "analyst-a",
    })
    const id = (run: typeof first): number =>
      Number((run.kind === "recorded" ? run.decision.id : "review-NaN").replace("review-", ""))
    assert.equal(id(second), id(first) + 1, "a declined review consumed a decision id, so it recorded something")
  })
})

describe("DET-01-02 — what the person is shown, and what the record attests to", () => {
  test("every open question is rendered BEFORE the question is asked", async () => {
    // `buildApproved` copies `proposal.openQuestions` onto the artifact as
    // `acknowledgedOpenQuestions`. A reviewer who never saw them would be
    // acknowledging sentences they were not shown.
    const target = proposal()
    assert.ok(target.openQuestions.length > 0, "the fixture must carry an open question to test this")

    const log: string[] = []
    const { lines, write } = recorder()
    await reviewProposal({
      proposal: target,
      prompt: scriptedPrompt("reject", log),
      write: (line) => {
        log.push("write")
        write(line)
      },
      reviewerId: "analyst-a",
    })

    const askedAt = log.indexOf("ask")
    assert.ok(askedAt > 0, "the question was never asked")
    const rendered = lines.join("\n")
    for (const question of target.openQuestions) {
      assert.ok(rendered.includes(question), `open question not shown to the reviewer: ${question}`)
    }
    assert.ok(
      log.slice(0, askedAt).includes("write"),
      "the proposal was asked about before it was shown",
    )
  })

  test("an approved detection acknowledges exactly the proposal's open questions", async () => {
    const target = proposal()
    const { write } = recorder()
    const run = await reviewProposal({
      proposal: target,
      prompt: scriptedPrompt("approve"),
      write,
      reviewerId: "analyst-a",
    })
    assert.ok(run.kind === "recorded" && run.approved !== undefined)
    assert.deepEqual(
      run.kind === "recorded" ? run.approved?.acknowledgedOpenQuestions : undefined,
      target.openQuestions,
    )
  })

  test("the record carries the PROPOSAL's own outcome and validation, not a re-description", async () => {
    const target = proposal()
    const { write } = recorder()
    const run = await reviewProposal({
      proposal: target,
      prompt: scriptedPrompt("reject"),
      write,
      reviewerId: "analyst-a",
    })
    assert.ok(run.kind === "recorded")
    assert.equal(run.kind === "recorded" ? run.decision.outcome : undefined, target.outcome)
    assert.equal(run.kind === "recorded" ? run.decision.validation : undefined, target.validation)
  })

  test("the reviewer id the person supplied is the id on the record", async () => {
    const { write } = recorder()
    const run = await reviewProposal({
      proposal: proposal(),
      prompt: scriptedPrompt("reject"),
      write,
      reviewerId: "  analyst-b  ",
    })
    assert.equal(run.kind === "recorded" ? run.decision.reviewer.id : undefined, "analyst-b")
    assert.equal(run.kind === "recorded" ? run.decision.reviewer.kind : undefined, "human")
  })

  test("a blank reviewer id refuses before anything is shown", async () => {
    const { lines, write } = recorder()
    await assert.rejects(
      () => reviewProposal({ proposal: proposal(), prompt: scriptedPrompt("approve"), write, reviewerId: "   " }),
      /names nobody|no reviewer id/,
    )
    assert.deepEqual(lines, [], "a proposal was shown to a reviewer the decision could not name")
  })

  test("the proposal reaches a terminal as LINES, not as one run-on paragraph", async () => {
    // The terminal receives the writes CONCATENATED, with nothing added between
    // them — which is what this test does, and what every other test in this
    // file does not. They assert `lines.join("\n")`, and that re-supplies
    // exactly the separators a renderer might have failed to emit, so the whole
    // suite passed while the command was unreadable: the first version of
    // `render` put a leading `\n` on section headers and none on the lines
    // inside a section, and its twenty-nine writes arrived as eight lines —
    // `── proposal proposal-1 ──candidate  detection-…hypothesis …`. Found by
    // running the command, not by reading it.
    const target = proposal()
    const { lines, write } = recorder()
    await reviewProposal({
      proposal: target,
      prompt: scriptedPrompt("reject"),
      write,
      reviewerId: "analyst-a",
    })

    const rendered = lines.join("").split("\n")

    // Each of these must BEGIN a line. `includes` on the concatenation would not
    // do: the mashed output CONTAINS every one of these strings too, because a
    // line that swallowed the next one still contains both.
    const wholeLines = [
      `── proposal ${target.id} ──`,
      `candidate  ${target.candidateId}`,
      `hypothesis ${target.hypothesisId}`,
      `status     ${target.status}`,
      "── the rule ──",
      target.ir.sourceSpl,
      `reads      ${target.ir.fieldsRead.join(", ")}`,
      "── the backtest ──",
      `window     ${target.backtest.window.earliest} → ${target.backtest.window.latest}`,
      `firings    ${target.backtest.firings}`,
      "── the cost ──",
      "── overlap with existing detections ──",
      "── validation ──",
      "── open questions (approving acknowledges ALL of these) ──",
    ]
    for (const expected of wholeLines) {
      assert.ok(
        rendered.includes(expected),
        `not rendered as a line of its own: ${JSON.stringify(expected)}\n` +
          `the terminal received ${rendered.length} line(s):\n${rendered.map((l) => `  ${JSON.stringify(l)}`).join("\n")}`,
      )
    }

    // And the arithmetic, so a future renderer that regains the run-on shape by
    // some other route is caught by the count as well as by the membership.
    assert.ok(
      rendered.length >= wholeLines.length + 1,
      `the proposal arrived as ${rendered.length} line(s); at least ${wholeLines.length + 1} were expected`,
    )
  })
})

// ── the reader: a verifier, not a second constructor ───────────────────────

describe("DET-01-02 — the document reader admits a real proposal", () => {
  test("a proposal round-tripped through JSON is admitted, field for field", () => {
    const original = proposal()
    const admitted = readProposalDocument(roundTrip(original))
    // The fields the reviewer's judgement rests on survive the round trip
    // unchanged. The outcome is RE-DERIVED, so it is compared rather than
    // trusted — if the two ever disagree, the producer changed and this fails.
    assert.deepEqual(admitted.outcome, original.outcome)
    assert.deepEqual(admitted.backtest, original.backtest)
    assert.deepEqual(admitted.validation, original.validation)
    assert.deepEqual(admitted.ir, original.ir)
    assert.deepEqual(admitted.openQuestions, original.openQuestions)
    assert.equal(admitted.status, "awaiting-human")
    assert.equal(admitted.candidateId, original.candidateId)
  })

  test("the admitted proposal is reviewable end to end", async () => {
    // The point of the channel: what comes out of the reader can be handed to
    // the call site, which is what makes the human edge reachable at all.
    const { write } = recorder()
    const run = await reviewProposal({
      proposal: readProposalDocument(roundTrip(proposal())),
      prompt: scriptedPrompt("approve"),
      write,
      reviewerId: "analyst-a",
    })
    assert.equal(run.kind, "recorded")
    assert.ok(run.kind === "recorded" && run.approved !== undefined)
  })
})

describe("DET-01-02 — the reader re-derives the outcome rather than trusting it", () => {
  test("a tampered verdict is refused", () => {
    const raw = JSON.parse(roundTrip(proposal())) as Record<string, unknown>
    const outcome = raw["outcome"] as Record<string, unknown>
    outcome["kind"] = "matched"
    assert.throws(() => readProposalDocument(documentOf(raw)), (error: unknown) => {
      assert.ok(error instanceof ProposalDocumentRefusedError)
      assert.match(error.message, /outcome/)
      assert.match(error.message, /recomputed/)
      return true
    })
  })

  test("a tampered `detail` is refused, even though the verdict is unchanged", () => {
    // The prose is generated by `classifyBacktest`. Requiring it to match byte
    // for byte means a forged outcome has to reproduce the producer's own
    // sentence exactly, which is a much smaller hole than "check the enum".
    const raw = JSON.parse(roundTrip(proposal())) as Record<string, unknown>
    ;(raw["outcome"] as Record<string, unknown>)["detail"] = "the rule matched 412 times"
    assert.throws(() => readProposalDocument(documentOf(raw)), /detail/)
  })

  test("a stripped open question is refused", () => {
    // The `#coverageInsufficient` defect, closed at the door: a proposal cannot
    // reach a reviewer with the sentence that says its zero refutes nothing
    // removed.
    const raw = JSON.parse(roundTrip(proposal())) as Record<string, unknown>
    assert.ok((raw["openQuestions"] as unknown[]).length > 0, "the fixture must carry a derived question")
    raw["openQuestions"] = []
    assert.throws(() => readProposalDocument(documentOf(raw)), /caveats stripped|omits/)
  })

  test("the derived questions are the ones `buildProposal` itself would add", () => {
    // One authority, asserted: the reader must not carry its own copy of the
    // prose. If `derivedOpenQuestions` changes, both the producer and the reader
    // change together, and this test says so.
    const target = proposal()
    const reading = readCost(target.cost)
    assert.equal(isCostRefusal(reading), false)
    const derived = derivedOpenQuestions(
      target.outcome,
      isCostRefusal(reading) ? (undefined as never) : reading,
      target.existingDetection,
      target.overlapAtProposal,
    )
    for (const question of derived) {
      assert.ok(target.openQuestions.includes(question), `the producer did not add: ${question}`)
    }
  })

  test("a cost that claims reliability with no measurement is refused", () => {
    const raw = JSON.parse(roundTrip(proposal())) as Record<string, unknown>
    raw["cost"] = { measured: [], unreliable: false }
    assert.throws(() => readProposalDocument(documentOf(raw)), /not self-consistent|reliability-unsupported/)
  })
})

describe("DET-01-02 — the reader refuses what `buildProposal` would have refused", () => {
  const mutations: readonly [string, (raw: Record<string, unknown>) => void, RegExp][] = [
    [
      "a status the pipeline has already moved past",
      (raw) => void (raw["status"] = "validated"),
      /awaiting-human/,
    ],
    [
      "a validation that did not succeed",
      (raw) => void ((raw["validation"] as Record<string, unknown>)["admissible"] = false),
      /only a validation that SUCCEEDED/,
    ],
    [
      "a validation whose checks could not be performed",
      (raw) =>
        void ((raw["validation"] as Record<string, unknown>)["unavailableReason"] = "the knowledge plane was unavailable"),
      /could not be performed/,
    ],
    [
      "a backtest that never ran",
      (raw) => void ((raw["backtest"] as Record<string, unknown>)["evaluable"] = false),
      /a rule nobody could test is not a proposal/,
    ],
    [
      "a window not proven disjoint from the rule's own period",
      (raw) =>
        void (((raw["backtest"] as Record<string, unknown>)["window"] as Record<string, unknown>)[
          "disjointnessProven"
        ] = false),
      /disjointnessProven|tests nothing/,
    ],
    [
      "an IR describing a different candidate",
      (raw) => void ((raw["ir"] as Record<string, unknown>)["candidateId"] = "candidate-2"),
      /ir\.candidateId/,
    ],
    [
      "an outcome describing a different candidate",
      (raw) => void ((raw["outcome"] as Record<string, unknown>)["candidateId"] = "candidate-2"),
      /outcome\.candidateId/,
    ],
    [
      "a plan, which this reader cannot verify",
      (raw) => void (raw["plan"] = { id: "plan-1" }),
      /plan/,
    ],
    [
      "a field this reader does not understand",
      (raw) => void (raw["approvedBy"] = "analyst-a"),
      /unknown field/,
    ],
  ]

  for (const [what, mutate, pattern] of mutations) {
    test(`refuses ${what}`, () => {
      const raw = JSON.parse(roundTrip(proposal())) as Record<string, unknown>
      mutate(raw)
      assert.throws(() => readProposalDocument(documentOf(raw)), (error: unknown) => {
        assert.ok(error instanceof ProposalDocumentRefusedError, `wrong error: ${String(error)}`)
        assert.match(error.message, pattern)
        return true
      })
    })
  }

  test("refuses a document that is not JSON at all", () => {
    assert.throws(() => readProposalDocument("candidate-1: looks fine to me"), /not valid JSON/)
  })

  test("refuses a JSON array, and a JSON scalar", () => {
    assert.throws(() => readProposalDocument("[]"), /expected an object/)
    assert.throws(() => readProposalDocument("42"), /expected an object/)
  })

  test("refuses a document missing a required field rather than defaulting it", () => {
    // A default is how a missing reading becomes a plausible-looking one.
    const raw = JSON.parse(roundTrip(proposal())) as Record<string, unknown>
    delete raw["falsePositives"]
    assert.throws(() => readProposalDocument(documentOf(raw)), /falsePositives/)
  })
})

// ── the wiring: a call site nothing calls is latent ────────────────────────

const MAIN = readFileSync("src/cli/main.ts", "utf8")
const CALL_SITE = readFileSync("src/cli/review-proposal.ts", "utf8")
const READER = readFileSync("src/cli/proposal-document.ts", "utf8")

/**
 * The source scans below read CODE, not prose.
 *
 * Both of these files explain in their headers what they cannot do — "it cannot
 * store, publish, deploy, schedule or enable anything" — and a scan that reads
 * comments fails on the sentence asserting the very property it is checking.
 * That is the wrong failure: it would push an author toward deleting the
 * explanation to make the test green, which is backwards.
 *
 * The stripper is deliberately naive (it does not know about string literals or
 * regex bodies). Neither file contains a `//` or `/*` inside a literal, and if
 * one ever does, the scan gets MORE suspicious rather than less — it would see
 * code where there is none, and the failure would be investigated.
 */
function codeOf(source: string): string {
  return source.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "")
}

describe("DET-01-02 — the CLI actually reaches the call site", () => {
  test("`main.ts` reaches both the reader and the call site", () => {
    // TOOLS-01's mechanism, reused. `createThreatHuntingTools` was called only
    // from tests, and everything it enforced was latent because of it. A
    // `reviewProposal` that only tests call would be the same shape.
    assert.match(MAIN, /import \{ readProposalDocument \} from "\.\/proposal-document\.ts"/)
    assert.match(MAIN, /import \{ reviewProposal \} from "\.\/review-proposal\.ts"/)
    assert.match(MAIN, /readProposalDocument\(document\)/, "the reader is imported but never called")
    assert.match(MAIN, /await reviewProposal\(\{/, "the call site is imported but never called")
  })

  test("`--review` is parsed, and takes a value", () => {
    assert.match(MAIN, /case "--review":/)
    const block = MAIN.slice(MAIN.indexOf('case "--review":'), MAIN.indexOf('case "--review":') + 60)
    assert.match(block, /next\(\)/, "`--review` does not take the path it needs")
  })

  test("`--review` is off unless asked for", () => {
    // A review mode that turned itself on would put a terminal question in front
    // of a session that never asked to review anything.
    assert.match(MAIN, /review\?: string/)
    assert.equal(/review: "/.test(MAIN), false, "`--review` gained a default")
  })

  test("the decision needs an interactive terminal", () => {
    // §10's boundary is a person crossing it. `echo approve | splunkth --review`
    // would otherwise approve a detection with nobody deciding, and the record
    // would name someone who never saw the proposal.
    assert.match(MAIN, /stdin\.isTTY !== true/, "the piped-stdin refusal is gone")
  })

  test("the reviewer is required and never inferred from the environment", () => {
    assert.match(MAIN, /--review needs --reviewer/, "the reviewer requirement is gone")
    const body = codeOf(MAIN.slice(MAIN.indexOf("async function reviewCommand")))
    assert.equal(
      /process\.env\b/.test(body),
      false,
      "the reviewer id is being inferred from the environment",
    )
  })

  test("`--review` refuses to be combined with flags it would silently ignore", () => {
    // "Reject, do not strip": a `--hunt` alongside `--review` would parse and do
    // nothing, which is the latent shape this milestone exists to remove.
    assert.match(MAIN, /options\.hunt \|\| options\.prompt !== undefined/)
    assert.match(MAIN, /silently/)
  })
})

describe("DET-01-02 — §10 holds over the new modules", () => {
  test("neither module defines a publishing or execution entry point", () => {
    // The same regex `detection-ir.test.ts` applies to the whole detection
    // directory, applied to the two files that now sit between a proposal and a
    // person. A `publish`/`deploy`/`schedule`/`enable` here would be the
    // boundary undone one layer out from where it was drawn.
    const forbidden =
      /^\s{0,2}(?:export\s+)?(?:async\s+)?(publish|deploy|schedule|enable|saveAlert|createSavedSearch|writeTo|push|register)\w*\s*[(:<]/m
    for (const [name, text] of [
      ["review-proposal.ts", CALL_SITE],
      ["proposal-document.ts", READER],
    ] as const) {
      assert.equal(forbidden.test(codeOf(text)), false, `${name} defines a publishing entry point`)
    }
  })

  test("the call site stores nothing and reaches no filesystem", () => {
    // The approved detection is returned to the caller. There is no path from
    // this module to a saved search, an alert action, or a file.
    const code = codeOf(CALL_SITE)
    for (const module of ["node:fs", "node:child_process", "node:net", "node:http"]) {
      assert.equal(code.includes(`"${module}"`), false, `review-proposal.ts imports ${module}`)
    }
    // An identifier, not the word in a sentence: `storeDecision(`, `new Store`,
    // or an import of one. The header's "it cannot store anything" is prose.
    const storeIdentifier = /\b(?:new\s+)?[A-Za-z]*[Ss]tore[A-Za-z]*\s*[(\w]*\s*[({=]|\bfrom\s+"[^"]*store[^"]*"/
    assert.equal(storeIdentifier.test(code), false, "the call site reaches a store")
  })

  test("the call site cannot approve on a timer, a threshold or a count", () => {
    // §10: "a design that allowed proposals to auto-approve after N consistent
    // human approvals would be the whole boundary undone by a counter."
    const code = codeOf(CALL_SITE)
    for (const pattern of [/setTimeout/, /setInterval/, /Date\.now\(\)/, /\bthreshold\b/]) {
      assert.equal(pattern.test(code), false, `review-proposal.ts matches ${String(pattern)}`)
    }
  })

  test("the decision comes from the answer table and nowhere else", () => {
    // The mechanism, not just the behaviour: `decisionKind` is read out of
    // `ANSWERS` by the answer, and the only other thing that could set it is a
    // branch on the outcome. The 12-case matrix above is the behavioural half.
    const code = codeOf(CALL_SITE)
    assert.match(code, /const decisionKind = ANSWERS\[answer\.trim\(\)\.toLowerCase\(\)\]/)
    assert.match(code, /decision: decisionKind,/, "the decision no longer comes from the answer")
  })

  test("the reader reaches no filesystem, no network and no provider", () => {
    // It reads a string and returns a proposal. If it ever read a file itself,
    // `main.ts` would be one of two places that decide what a document is.
    const code = codeOf(READER)
    for (const module of ["node:fs", "node:child_process", "node:net", "node:http"]) {
      assert.equal(code.includes(`"${module}"`), false, `proposal-document.ts imports ${module}`)
    }
    assert.match(READER, /export function readProposalDocument\(text: string\)/, "the reader takes a string")
  })
})
