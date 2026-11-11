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
import { FakeHuntPlanner, canonicalHuntScript } from "./support/scripted-planner.ts"
import { HypothesisBuilder } from "../src/threat-hunting/planning/hypothesis-builder.ts"
import { ThreatInterpreter } from "../src/threat-hunting/planning/threat-interpreter.ts"
import { FakeKnowledgeProvider } from "./support/fake-knowledge-provider.ts"
import type { KnowledgeProvider } from "../src/threat-hunting/knowledge/knowledge-provider.ts"
import { FakeSplunkProvider } from "./support/fake-splunk-provider.ts"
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

/**
 * A threat the synthetic estate is only PARTIALLY covered for.
 *
 * `det-ps-download` covers the payload-download and process-creation half, so
 * the overlap analyzer reports `partially-covered` rather than `covered`, and
 * the builder runs. The credential-access half is the part no existing rule
 * covers — the case a detection is supposed to be built for.
 */
const CREDENTIAL_THREAT: ThreatInput = {
  id: "threat-cli-credential",
  kind: "threat-intelligence",
  title: "Credential access by a PowerShell download",
  text: "powershell.exe downloads a remote payload and accesses credential material from memory.",
}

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
function scriptedPlannerFor(threat: ThreatInput): FakeHuntPlanner {
  const behavior = new ThreatInterpreter().interpret(threat)
  const seeded = new HypothesisBuilder().build(threat, behavior)
  return new FakeHuntPlanner(
    canonicalHuntScript(seeded.id).map((action) =>
      action.type === "FORM_HYPOTHESIS"
        ? { ...action, statement: seeded.statement }
        : action,
    ),
  )
}

function scriptedPlanner(): FakeHuntPlanner {
  return scriptedPlannerFor(THREAT)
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
    splunk: new FakeSplunkProvider(),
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

/**
 * The same command with NO injected knowledge plane.
 *
 * This is the production `--provider fake` path: the scripted planner is the
 * provider's own, and the knowledge plane is the synthetic enterprise's real
 * answers — including `det-ps-download`, which partly covers the credential
 * threat below. Injecting an empty detection list here would hide the overlap
 * analysis the command is supposed to run.
 */
async function runWithDefaultKnowledge(
  threat: ThreatInput,
  directory: string,
  proposalPath: string,
  extra: { noExclusionsJustification?: string } = {},
): Promise<{ code: number; lines: string[] }> {
  const threatPath = join(directory, "threat.json")
  writeFileSync(threatPath, JSON.stringify(threat), "utf8")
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
    dependencies: {
      planner: scriptedPlannerFor(threat),
      knowledge: new FakeKnowledgeProvider(),
      splunk: new FakeSplunkProvider(),
      now: NOW,
    },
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
      dependencies: {
        knowledge: knowledgeWithoutExistingDetections(),
        splunk: new FakeSplunkProvider(),
        now: NOW,
      },
    })
    assert.equal(code, 2)
    assert.ok(
      lines.some((line) => /unknown provider "not-a-provider"/.test(line)),
      `expected the unknown provider to be named, got:\n${lines.join("\n")}`,
    )
  })

  test("refuses to run without a live evidence endpoint", async () => {
    const { directory, path } = writeThreat()
    const lines: string[] = []
    const code = await runHunt({
      threatPath: path,
      proposalPath: join(directory, "proposal.json"),
      providerId: "deepseek",
      env: {},
      write: (line) => lines.push(line),
    })
    assert.equal(code, 2)
    assert.ok(lines.some((line) => /no synthetic evidence fallback/.test(line)))
  })
})

// ── the run, with the synthetic knowledge plane's real answers ─────────────

describe("--hunt-run — injected test doubles exercise overlap behavior", () => {
  /**
   * WHY THE HUMAN REASON IS REQUIRED HERE
   *
   * The controller builds the rule from the FIRST verified mapping, and the
   * concepts are ordered alphabetically: `credential access` precedes `process
   * creation`. That surface maps `user` and `process name` but has no
   * path-bearing field, so no exclusion clause can be expressed on it. The
   * validator's `exclusion-absent` then asks a human — the designed input, not
   * a workaround. Preferring a mapping that can express the condition is a
   * separate product decision about mapping selection.
   */
  const HUMAN_REASON_FOR_CREDENTIAL_RULE =
    "The credential-access surface this estate maps has no path-bearing field, so an " +
    "in-query exclusion cannot be expressed; no benign producer of this exact behaviour is known."

  test("writes a proposal for a partially-covered threat", async () => {
    const directory = mkdtempSync(join(tmpdir(), "splunkth-hunt-run-cred-"))
    const proposalPath = join(directory, "out", "proposal.json")

    const { code, lines } = await runWithDefaultKnowledge(
      CREDENTIAL_THREAT,
      directory,
      proposalPath,
      { noExclusionsJustification: HUMAN_REASON_FOR_CREDENTIAL_RULE },
    )
    assert.equal(code, 0, `the run failed; it said:\n${lines.join("\n")}`)
    assert.ok(
      lines.some((line) => /^written\s+/.test(line)),
      `expected a written proposal, got:\n${lines.join("\n")}`,
    )

    const proposal = readProposalDocument(readFileSync(proposalPath, "utf8"))
    assert.equal(proposal.status, "awaiting-human")
    assert.equal(proposal.candidateId, `detection-hypothesis-behavior-${CREDENTIAL_THREAT.id}`)
    assert.equal(proposal.validation.admissible, true)
    // The backtest ran over a window proven disjoint from the evidence, and the
    // rule fired there — the two properties that make the proposal reviewable.
    assert.equal(proposal.backtest.window.disjointnessProven, true)
    assert.ok(
      (proposal.backtest.firings ?? 0) > 0,
      "a proposal whose backtest produced no firing is not evidence the rule works",
    )
  })

  test("refuses the same threat when no human supplies the exclusion reason", async () => {
    const directory = mkdtempSync(join(tmpdir(), "splunkth-hunt-run-cred-"))
    const proposalPath = join(directory, "proposal.json")

    const { code, lines } = await runWithDefaultKnowledge(
      CREDENTIAL_THREAT,
      directory,
      proposalPath,
    )
    assert.equal(code, 1, `expected a refusal, got:\n${lines.join("\n")}`)
    assert.ok(
      lines.some((line) => /exclusion-absent/.test(line)),
      `expected the exclusion gap to be named, got:\n${lines.join("\n")}`,
    )
    assert.equal(
      existsSync(proposalPath),
      false,
      "the command must not write a proposal it could not validate",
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
