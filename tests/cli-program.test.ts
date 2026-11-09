/**
 * TASK 1.8 — PEAK-01's hunting program, reached from the CLI.
 *
 * WHAT THIS PROVES
 *
 * The two modes are two different claims, and both are tested against a real
 * file store:
 *
 *   record  runs one hunt against a threat document and folds the EXECUTION
 *           into the program. The test asserts the line the command prints and
 *           the execution the file now holds — the same run, said twice.
 *   report  reads a store back and derives the register, the metrics and the
 *           report. Nothing runs; a second process sees what the first wrote.
 *
 * The duplicate-record test is the one that protects the register's arithmetic:
 * a repeated `huntId` would count one hunt as a recurrence, so the command stops
 * and says why instead of appending.
 *
 * WHERE THE TEST STOPS AND WHY
 *
 * The planner and the knowledge plane are injected at their boundaries, exactly
 * as in `tests/cli-hunt-run.test.ts`: a regression test cannot depend on a
 * model, and the synthetic enterprise's PowerShell rule covers the threat shape
 * this fixture uses, so the knowledge wrapper reports no existing detections to
 * exercise the record path itself.
 */

import { test, describe } from "node:test"
import assert from "node:assert/strict"
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

import { runProgram, type ProgramRunDependencies } from "../src/cli/program-run.ts"
import { FakeHuntPlanner, canonicalHuntScript } from "../src/threat-hunting/autonomy/planner.ts"
import { FakeKnowledgeProvider } from "../src/threat-hunting/knowledge/fake-knowledge-provider.ts"
import type { KnowledgeProvider } from "../src/threat-hunting/knowledge/knowledge-provider.ts"
import { HypothesisBuilder } from "../src/threat-hunting/planning/hypothesis-builder.ts"
import { ThreatInterpreter } from "../src/threat-hunting/planning/threat-interpreter.ts"
import { FakeSplunkProvider } from "../src/threat-hunting/splunk/fake-splunk-provider.ts"
import { SYNTHETIC_NOW } from "../src/threat-hunting/splunk/synthetic-environment.ts"
import type { ThreatInput } from "../src/threat-hunting/types/threat.ts"

// ── fixtures ───────────────────────────────────────────────────────────────

const THREAT: ThreatInput = {
  id: "threat-program-proc",
  kind: "threat-intelligence",
  title: "Suspicious host process execution",
  text: "powershell.exe executes with a suspicious command line on a host.",
}

const NOW = (): Date => new Date(SYNTHETIC_NOW)

function writeThreat(): { directory: string; path: string } {
  const directory = mkdtempSync(join(tmpdir(), "splunkth-program-"))
  const path = join(directory, "threat.json")
  writeFileSync(path, JSON.stringify(THREAT), "utf8")
  return { directory, path }
}

function scriptedPlanner(): FakeHuntPlanner {
  const behavior = new ThreatInterpreter().interpret(THREAT)
  const seeded = new HypothesisBuilder().build(THREAT, behavior)
  return new FakeHuntPlanner(
    canonicalHuntScript(seeded.id).map((action) =>
      action.type === "FORM_HYPOTHESIS" ? { ...action, statement: seeded.statement } : action,
    ),
  )
}

function knowledgeWithoutExistingDetections(): KnowledgeProvider {
  const base = new FakeKnowledgeProvider()
  return {
    sourceId: base.sourceId,
    lookupTelemetry: (concepts) => base.lookupTelemetry(concepts),
    lookupFields: (subject) => base.lookupFields(subject),
    lookupExistingDetections: async () => [],
    lookupSearchGuidelines: (topic) => base.lookupSearchGuidelines(topic),
    lookupDataModels: (subject) => base.lookupDataModels(subject),
  }
}

function dependencies(): ProgramRunDependencies {
  return {
    planner: scriptedPlanner(),
    knowledge: knowledgeWithoutExistingDetections(),
    splunk: new FakeSplunkProvider(),
    now: NOW,
  }
}

async function run(
  options: Partial<Parameters<typeof runProgram>[0]> & { storePath: string },
): Promise<{ code: number; lines: string[] }> {
  const lines: string[] = []
  const code = await runProgram({
    mode: "report",
    providerId: "fake",
    env: {},
    write: (line) => lines.push(line),
    dependencies: dependencies(),
    ...options,
  })
  return { code, lines }
}

// ── record ────────────────────────────────────────────────────────────────

describe("--program record — one hunt folded into the program", () => {
  test("records the execution and prints the program it now holds", async () => {
    const { directory, path: threatPath } = writeThreat()
    const storePath = join(directory, "program.json")

    const { code, lines } = await run({ mode: "record", storePath, threatPath })
    assert.equal(code, 0, `recording failed; it said:\n${lines.join("\n")}`)

    assert.ok(
      lines.some((line) =>
        line.startsWith(`recorded      hunt-${THREAT.id} — supported (concluded)`),
      ),
      `expected the recorded hunt to be named with its status, got:\n${lines.join("\n")}`,
    )
    assert.ok(
      lines.some((line) => /^store\s+.*1 execution\(s\), 0 backlog item\(s\), 0 proposal\(s\)/.test(line)),
      `expected one recorded execution, got:\n${lines.join("\n")}`,
    )

    // The file, not just the summary: a reader can reopen the program later.
    assert.equal(existsSync(storePath), true, "the program store was not written")
    const state = JSON.parse(readFileSync(storePath, "utf8")) as {
      version: number
      executions: { huntId: string; finalStatus: string }[]
    }
    assert.equal(state.version, 1)
    assert.equal(state.executions.length, 1)
    assert.equal(state.executions[0]?.huntId, `hunt-${THREAT.id}`)
    assert.equal(state.executions[0]?.finalStatus, "supported")
  })

  test("refuses a second record of the same hunt, because it would read as a recurrence", async () => {
    const { directory, path: threatPath } = writeThreat()
    const storePath = join(directory, "program.json")

    const first = await run({ mode: "record", storePath, threatPath })
    assert.equal(first.code, 0, first.lines.join("\n"))

    const second = await run({ mode: "record", storePath, threatPath })
    assert.equal(second.code, 1)
    assert.ok(
      second.lines.some((line) => /refusing to record `hunt-.*` twice/.test(line)),
      `expected the duplicate refusal, got:\n${second.lines.join("\n")}`,
    )

    const state = JSON.parse(readFileSync(storePath, "utf8")) as { executions: unknown[] }
    assert.equal(state.executions.length, 1, "the refusal must not have appended a second record")
  })

  test("refuses to record without a threat document", async () => {
    const { directory } = writeThreat()
    const { code, lines } = await run({
      mode: "record",
      storePath: join(directory, "program.json"),
    })
    assert.equal(code, 2)
    assert.ok(
      lines.some((line) => /--program record needs --threat <file>/.test(line)),
      `expected the missing-threat refusal, got:\n${lines.join("\n")}`,
    )
  })

  test("reports a hunt cancelled before it observed anything, rather than throwing", async () => {
    const { directory, path: threatPath } = writeThreat()
    const storePath = join(directory, "program.json")
    const aborted = new AbortController()
    aborted.abort()

    const { code, lines } = await run({
      mode: "record",
      storePath,
      threatPath,
      dependencies: { ...dependencies(), signal: aborted.signal },
    })

    // A prologue cancellation mints a snapshot id but stores no snapshot: there
    // was nothing to observe. The adapter refuses to build a bundle without one,
    // and that refusal is a message with an exit code, not a stack trace.
    assert.equal(code, 1, lines.join("\n"))
    assert.ok(
      lines.some((line) => /^cannot record: .*snapshot `snap-cancelled-/.test(line)),
      `expected the missing snapshot to be explained, got:\n${lines.join("\n")}`,
    )
    assert.equal(existsSync(storePath), false, "a refused record must not create the store")
  })
})

// ── report ────────────────────────────────────────────────────────────────

describe("--program report — the register read back from the store", () => {
  test("derives the register and the report from a stored execution", async () => {
    const { directory, path: threatPath } = writeThreat()
    const storePath = join(directory, "program.json")

    const recorded = await run({ mode: "record", storePath, threatPath })
    assert.equal(recorded.code, 0, recorded.lines.join("\n"))

    // A SECOND process, with no memory of the first: everything below is read
    // back from the file rather than carried in an object.
    const { code, lines } = await run({ mode: "report", storePath })
    assert.equal(code, 0, `reporting failed; it said:\n${lines.join("\n")}`)

    assert.ok(
      lines.some((line) => /^store\s+.*1 execution\(s\)/.test(line)),
      `expected one execution in the store, got:\n${lines.join("\n")}`,
    )
    assert.ok(
      lines.some((line) => /^metrics\s+hunts 1\b/.test(line)),
      `expected the metrics to count the hunt, got:\n${lines.join("\n")}`,
    )
    // The register is DERIVED, so "it prints gaps" is the observable form of
    // that claim. A controller-path execution carries no mapping source, which
    // is a bounded unknown rather than an absence — the gap must say so.
    assert.ok(
      lines.some((line) => /^gap\s+bounding-gap:record-source:mapping\b/.test(line)),
      `expected the register to print its gaps, got:\n${lines.join("\n")}`,
    )
    assert.ok(
      lines.some((line) => new RegExp(`^finding\\s+hunt-${THREAT.id}\\b`).test(line)),
      `expected a finding for the stored hunt, got:\n${lines.join("\n")}`,
    )
    assert.ok(
      lines.some((line) => /^report\s+.*findings 1\b/.test(line)),
      `expected the report line, got:\n${lines.join("\n")}`,
    )
  })

  test("reports an absent store as an empty program, not an error", async () => {
    const directory = mkdtempSync(join(tmpdir(), "splunkth-program-empty-"))
    const { code, lines } = await run({ storePath: join(directory, "absent.json") })
    assert.equal(code, 0, lines.join("\n"))
    assert.ok(
      lines.some((line) => /^store\s+.*0 execution\(s\)/.test(line)),
      `expected an empty program, got:\n${lines.join("\n")}`,
    )
  })

  test("refuses a file that is not a program state rather than overwriting it", async () => {
    const directory = mkdtempSync(join(tmpdir(), "splunkth-program-other-"))
    const storePath = join(directory, "program.json")
    writeFileSync(storePath, JSON.stringify({ hello: "world" }), "utf8")

    const { code, lines } = await run({ storePath })
    assert.equal(code, 1)
    assert.ok(
      lines.some((line) => /is not a hunt program state/.test(line)),
      `expected the non-program file to be refused, got:\n${lines.join("\n")}`,
    )
  })
})

// ── the wiring ────────────────────────────────────────────────────────────

describe("the CLI reaches both TASK 1.8 modes", () => {
  test("main.ts parses the flags and calls their runners", () => {
    // A runner nothing calls is latent: these modules are tested directly above,
    // so what remains to hold is that the command line actually reaches them.
    const source = readFileSync(new URL("../src/cli/main.ts", import.meta.url), "utf8")
    assert.match(source, /from "\.\/program-run\.ts"/)
    assert.match(source, /from "\.\/baseline-run\.ts"/)
    assert.match(source, /case "--program":/)
    assert.match(source, /case "--baseline":/)
    assert.match(source, /await runProgram\(/)
    assert.match(source, /await runBaseline\(/)

    // Both single-run blocks RETURN. A guard placed after them is unreachable
    // for `--baseline --proposal-out`, and the flag is silently ignored — the
    // latent shape the CLI has been removing one flag at a time.
    const proposalGuard = source.indexOf("only mean something with --hunt-run")
    const baselineBlock = source.indexOf("if (options.baseline)")
    assert.ok(proposalGuard !== -1 && baselineBlock !== -1)
    assert.ok(
      proposalGuard < baselineBlock,
      "the --proposal-out guard must run before the returning --baseline block",
    )
  })
})
