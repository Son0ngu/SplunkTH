/**
 * `scripts/mvp-demo.ts` — the whole product, offline, in one run.
 *
 * WHAT THIS IS FOR
 *
 * A reviewer can see the MVP work end-to-end without a Splunk server, a model
 * key, or a NotebookLM account: data collection, a baseline profile, one hunt
 * through to a written proposal, and the program register read back from a file.
 *
 * WHAT IT IS NOT
 *
 * It is not a live verification. Every reading here comes from
 * `FakeSplunkProvider` and `FakeKnowledgeProvider`, and the banner says so. The
 * live surfaces that HAVE been verified are listed in docs/MVP.md; the ones that
 * have not are listed there too.
 *
 * The proposal's no-exclusions justification is supplied by the demo operator,
 * the same way a human supplies it in production. It is not generated.
 */

import { mkdtempSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

import { FakeHuntPlanner, canonicalHuntScript } from "../src/threat-hunting/autonomy/planner.ts"
import { HypothesisBuilder } from "../src/threat-hunting/planning/hypothesis-builder.ts"
import { ThreatInterpreter } from "../src/threat-hunting/planning/threat-interpreter.ts"
import { FakeKnowledgeProvider } from "../src/threat-hunting/knowledge/fake-knowledge-provider.ts"
import { FakeSplunkProvider } from "../src/threat-hunting/splunk/fake-splunk-provider.ts"
import { runBaseline } from "../src/cli/baseline-run.ts"
import { runDataAll, runDataCollect } from "../src/cli/data-collect.ts"
import { runHunt } from "../src/cli/hunt-run.ts"
import { runProgram } from "../src/cli/program-run.ts"
import { redactSecrets } from "../src/util/redact.ts"

import type { ThreatInput } from "../src/threat-hunting/types/threat.ts"

const NOW = "2026-09-01T00:00:00.000Z"
const now = (): Date => new Date(NOW)

const THREAT: ThreatInput = {
  id: "mvp-demo-credential",
  kind: "threat-intelligence",
  title: "Credential access by a PowerShell download",
  text: "powershell.exe downloads a remote payload and accesses credential material from memory.",
}

const HUMAN_REASON =
  "The mapping this estate resolves carries no path-bearing field, so an in-query exclusion " +
  "cannot be expressed; no benign producer of this exact behaviour is known."

function line(text: string): void {
  process.stdout.write(`${redactSecrets(text)}\n`)
}

function section(title: string): void {
  line("")
  line(`── ${title} ${"─".repeat(Math.max(1, 72 - title.length))}`)
}

function plannerFor(threat: ThreatInput): FakeHuntPlanner {
  const behavior = new ThreatInterpreter().interpret(threat)
  const seeded = new HypothesisBuilder().build(threat, behavior)
  return new FakeHuntPlanner(
    canonicalHuntScript(seeded.id).map((action) =>
      action.type === "FORM_HYPOTHESIS" ? { ...action, statement: seeded.statement } : action,
    ),
  )
}

const directory = mkdtempSync(join(tmpdir(), "splunkth-mvp-"))
const threatPath = join(directory, "threat.json")
const proposalPath = join(directory, "proposal.json")
const storePath = join(directory, "program.json")
writeFileSync(threatPath, JSON.stringify(THREAT), "utf8")

line("SplunkTH MVP demo")
line("OFFLINE / SYNTHETIC — FakeSplunkProvider + FakeKnowledgeProvider. No live service is contacted.")
line(`artifacts     ${directory}`)

// ── 1. what the estate has ─────────────────────────────────────────────────

section("data-all")
{
  const code = await runDataAll({
    write: line,
    dependencies: {
      splunk: new FakeSplunkProvider(),
      knowledge: new FakeKnowledgeProvider(),
    },
  })
  line(`exit          ${code}`)
}

section("data-collect process_command_line")
{
  const code = await runDataCollect({
    field: "process_command_line",
    write: line,
    dependencies: {
      splunk: new FakeSplunkProvider(),
      knowledge: new FakeKnowledgeProvider(),
    },
  })
  line(`exit          ${code}`)
}

// ── 2. estate baseline (PEAK-02) ───────────────────────────────────────────

section("baseline endpoint / process creation")
{
  const code = await runBaseline({
    index: "endpoint",
    concept: "process creation",
    env: {},
    write: line,
    dependencies: { splunk: new FakeSplunkProvider(), now },
  })
  line(`exit          ${code}`)
}

// ── 3. one hunt to a proposal ──────────────────────────────────────────────

section("hunt-run — threat document to proposal")
{
  const code = await runHunt({
    threatPath,
    proposalPath,
    providerId: "fake",
    env: {},
    noExclusionsJustification: HUMAN_REASON,
    write: line,
    dependencies: { planner: plannerFor(THREAT), now },
  })
  line(`exit          ${code}`)
}

// ── 4. the program register ────────────────────────────────────────────────

section("program record — one hunt into the store")
{
  const code = await runProgram({
    mode: "record",
    storePath,
    threatPath,
    providerId: "fake",
    env: {},
    write: line,
    dependencies: {
      planner: plannerFor(THREAT),
      splunk: new FakeSplunkProvider(),
      knowledge: new FakeKnowledgeProvider(),
      now,
    },
  })
  line(`exit          ${code}`)
}

section("program report — the register read back from the file")
{
  const code = await runProgram({
    mode: "report",
    storePath,
    providerId: "fake",
    env: {},
    write: line,
    dependencies: { now },
  })
  line(`exit          ${code}`)
}

line("")
line(`proposal      ${proposalPath}`)
line(`program       ${storePath}`)
line("done. The live verification status is in docs/MVP.md.")
