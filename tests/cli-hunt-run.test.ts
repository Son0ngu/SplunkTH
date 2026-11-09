/**
 * TASK 1.7 — `--hunt-run` from a threat document to a proposal on disk.
 *
 * WHAT THIS PROVES
 *
 * The command is one RUN, not a collection of modules: a threat JSON goes in,
 * the real `HuntController` executes, the deterministic builder emits a
 * candidate, the validator admits it, the compiler and `BacktestEngine` score it
 * over a proven-disjoint window, and `buildProposal` writes the artifact a human
 * reviews. The summary says `supported` about the same run the file describes,
 * so a reader can tell the two apart from the output alone.
 *
 * WHERE THE TEST STOPS AND WHY
 *
 * The planner and the knowledge plane are injected at their boundaries. That is
 * the seam `runHunt` states in `HuntRunDependencies`: production leaves it
 * unset and runs the same function. A scripted planner is required here because
 * §23 puts the fake first — a regression test cannot depend on a model. The
 * knowledge wrapper has no existing detections on purpose: the point under test
 * is the WIRING from a candidate to a written document, and the synthetic
 * enterprise's PowerShell download rule covers the only threat shape whose
 * mapping reaches a process rule with a projection, so using it unchanged would
 * test "the controller correctly refuses to build a covered candidate" instead.
 * That behaviour has its own tests; it is not what this file is for.
 *
 * The no-exclusions justification is a HUMAN input, supplied here the way an
 * operator supplies it. Without it the same fixture is REFUSED, and the second
 * test holds that line: the CLI states `exclusion-absent` and writes no file
 * rather than inventing a reason.
 */

import { test, describe } from "node:test"
import assert from "node:assert/strict"
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

import { readThreatInput, runHunt, type HuntRunDependencies } from "../src/cli/hunt-run.ts"
import { readProposalDocument } from "../src/cli/proposal-document.ts"
import { FakeHuntPlanner, canonicalHuntScript } from "../src/threat-hunting/autonomy/planner.ts"
import { HypothesisBuilder } from "../src/threat-hunting/planning/hypothesis-builder.ts"
import { ThreatInterpreter } from "../src/threat-hunting/planning/threat-interpreter.ts"
import { FakeKnowledgeProvider } from "../src/threat-hunting/knowledge/fake-knowledge-provider.ts"
import type { KnowledgeProvider } from "../src/threat-hunting/knowledge/knowledge-provider.ts"
import type { ThreatInput } from "../src/threat-hunting/types/threat.ts"

// ── fixtures ───────────────────────────────────────────────────────────────

/**
 * The only threat shape whose concept list is `["process creation"]` alone.
 *
 * Why that shape: the controller builds the rule from the FIRST verified
 * mapping, and the concepts are sorted, so any second concept sorts before
 * "process creation" and sends the rule to a mapping with no command line —
 * producing a rule with no projection, which the backtest adapter rightly
 * refuses. One concept is what reaches a process rule with a `| fields`
 * projection, which is what makes a backtest evaluable.
 */
const THREAT: ThreatInput = {
  id: "threat-cli-proc",
  kind: "threat-intelligence",
  title: "Suspicious host process execution",
  text: "powershell.exe executes with a suspicious command line on a host.",
}

const HUMAN_REASON =
  "The rule names one process and the estate has no benign producer that matches it, " +
  "so an exclusion list would suppress nothing this environment runs."

const NOW = (): Date => new Date("2026-09-30T00:00:00.000Z")

/** Write the threat document and return its path, inside a fresh directory. */
function writeThreat(): { directory: string; path: string } {
  const directory = mkdtempSync(join(tmpdir(), "splunkth-hunt-run-"))
  const path = join(directory, "threat.json")
  writeFileSync(path, JSON.stringify(THREAT), "utf8")
  return { directory, path }
}

/**
 * The canonical §23 sequence, with the planner's hypothesis statement brought
 * into identity with the seeded one.
 *
 * `HuntController.#formHypothesis` recognises the seeded hypothesis by its
 * STATEMENT, not by an id: a planner that phrases the same claim differently
 * opens a revision, and the detection is still built from the seeded claim. The
 * substitution therefore does not change what is tested; it removes a branch the
 * test is not about.
 */
function scriptedPlanner(): FakeHuntPlanner {
  const behavior = new ThreatInterpreter().interpret(THREAT)
  const seeded = new HypothesisBuilder().build(THREAT, behavior)
  return new FakeHuntPlanner(
    canonicalHuntScript(seeded.id).map((action) =>
      action.type === "FORM_HYPOTHESIS"
        ? { ...action, statement: seeded.statement }
        : action,
    ),
  )
}

/**
 * The synthetic knowledge plane, reporting no existing detections.
 *
 * A delegate rather than a hand-built table: the fields, indexes and
 * sourcetypes are the enterprise's real answers, and only the one query this
 * test needs to control is overridden. `sourceId` passes through, so the
 * summary's provenance line is true.
 */
function knowledgeWithoutExistingDetections(): KnowledgeProvider {
  const base = new FakeKnowledgeProvider()
  return {
    sourceId: base.sourceId,
    lookupTelemetry: (concepts) => base.lookupTelemetry(concepts),
    lookupFields: (subject) => base.lookupFields(subject),
    lookupSearchGuidelines: (topic) => base.lookupSearchGuidelines(topic),
    lookupExistingDetections: async () => [],
    lookupDataModels: (subject) => base.lookupDataModels(subject),
  }
}

function dependencies(): HuntRunDependencies {
  return {
    planner: scriptedPlanner(),
    knowledge: knowledgeWithoutExistingDetections(),
    now: NOW,
  }
}

/** Run the command, collecting what it told the terminal. */
async function run(
  threatPath: string,
  proposalPath: string,
  extra: { noExclusionsJustification?: string } = {},
): Promise<{ code: number; lines: string[] }> {
  const lines: string[] = []
  const code = await runHunt({
    threatPath,
    proposalPath,
    providerId: "fake",
    env: {},
    ...(extra.noExclusionsJustification === undefined
      ? {}
      : { noExclusionsJustification: extra.noExclusionsJustification }),
    write: (line) => lines.push(line),
    dependencies: dependencies(),
  })
  return { code, lines }
}

// ── the run ────────────────────────────────────────────────────────────────

describe("--hunt-run — one command from a threat document to a proposal", () => {
  test("writes a proposal a reviewer can open, and says which run it describes", async () => {
    const { directory, path } = writeThreat()
    const proposalPath = join(directory, "out", "proposal.json")

    const { code, lines } = await run(path, proposalPath, {
      noExclusionsJustification: HUMAN_REASON,
    })
    assert.equal(code, 0, `the run failed; it said:\n${lines.join("\n")}`)

    // The summary is a reading of the SAME run, not a separate claim: the
    // verdict line carries the controller's final status and the proposal line
    // names the artifact written from it.
    assert.ok(
      lines.some((line) => /^verdict\s+supported \(concluded\)/.test(line)),
      `expected a supported verdict, got:\n${lines.join("\n")}`,
    )
    assert.ok(
      !lines.some((line) => /^detection\s+.*did not validate/.test(line)),
      "a written proposal must not be accompanied by a validation refusal",
    )
    assert.ok(
      lines.some((line) => line.startsWith("written ")),
      `expected a written path line, got:\n${lines.join("\n")}`,
    )

    assert.equal(existsSync(proposalPath), true, "the proposal file was not written")
    const proposal = readProposalDocument(readFileSync(proposalPath, "utf8"))
    assert.equal(proposal.status, "awaiting-human")
    assert.equal(proposal.candidateId, `detection-hypothesis-behavior-${THREAT.id}`)
    // The backtest belongs to the same artifact and carries the proof that the
    // window it ran over is disjoint from the rule's own period.
    assert.equal(proposal.backtest.window.disjointnessProven, true)
    assert.equal(proposal.validation.admissible, true)
  })

  test("refuses to invent a human's no-exclusions reason", async () => {
    const { directory, path } = writeThreat()
    const proposalPath = join(directory, "proposal.json")

    const { code, lines } = await run(path, proposalPath)
    assert.equal(code, 1, `expected a refusal, got:\n${lines.join("\n")}`)
    assert.ok(
      lines.some((line) => /exclusion-absent/.test(line)),
      `expected the refusal to name exclusion-absent, got:\n${lines.join("\n")}`,
    )
    assert.equal(
      existsSync(proposalPath),
      false,
      "a refusal must not leave a proposal on disk for a reviewer to approve",
    )
  })

  test("refuses a provider it cannot plan with, before running anything", async () => {
    const { directory, path } = writeThreat()
    const lines: string[] = []
    // Deliberately no injected planner: the provider id is what this test is
    // about, and an injected planner would bypass the selection that reads it.
    const code = await runHunt({
      threatPath: path,
      proposalPath: join(directory, "proposal.json"),
      providerId: "not-a-provider",
      env: {},
      write: (line) => lines.push(line),
      dependencies: { knowledge: knowledgeWithoutExistingDetections(), now: NOW },
    })
    assert.equal(code, 2)
    assert.ok(
      lines.some((line) => /unknown provider "not-a-provider"/.test(line)),
      `expected the unknown provider to be named, got:\n${lines.join("\n")}`,
    )
  })
})

// ── the threat document ────────────────────────────────────────────────────

describe("readThreatInput — the minimal contract is checked, not defaulted", () => {
  test("accepts { id, kind, title, text }", () => {
    const threat = readThreatInput(JSON.stringify(THREAT), "fixture.json")
    assert.deepEqual(threat, THREAT)
  })

  test("refuses an unknown kind rather than guessing one", () => {
    assert.throws(
      () =>
        readThreatInput(
          JSON.stringify({ ...THREAT, kind: "rumour" }),
          "fixture.json",
        ),
      /`kind` is "rumour"/,
    )
  })

  test("refuses a document with no id — two reports must not share one provenance", () => {
    assert.throws(
      () =>
        readThreatInput(
          JSON.stringify({ kind: THREAT.kind, title: THREAT.title, text: THREAT.text }),
          "fixture.json",
        ),
      /`id` must be a non-empty string/,
    )
  })
})
