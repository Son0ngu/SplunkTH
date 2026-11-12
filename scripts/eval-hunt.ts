/**
 * Runs hunt scenarios with known answers against the configured model and
 * Splunk, several times each, and prints how often the hunt was right.
 *
 *   npm run eval -- <scenario-dir> [--repeat N] [--provider ID] [--model NAME] [--only ID,ID]
 *
 * Each run goes through `runHunt`, the path a console hunt takes, so what is
 * scored is the product and not a second wiring of it. Without live services
 * it prints SKIPPED and exits 2; it never falls back to a test double.
 */

import { mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"

import { runHunt } from "../src/cli/hunt-run.ts"
import { findingsOf } from "../src/threat-hunting/autonomy/hunt-summary.ts"
import { parseScenario, type EvalScenario } from "../src/model/eval/scenario.ts"
import { scoreRun, summarize, type EvalFacts, type EvalScore } from "../src/model/eval/score.ts"

const args = process.argv.slice(2)
const option = (name: string): string | undefined => {
  const at = args.indexOf(name)
  return at < 0 ? undefined : args[at + 1]
}
const directory = args.find((arg, index) => !arg.startsWith("--") && !(args[index - 1] ?? "").startsWith("--"))
const env = process.env

const missing = [
  directory === undefined ? "a scenario directory argument" : undefined,
  env["SPLUNK_MCP_ENDPOINT"] === undefined || env["SPLUNK_MCP_ENDPOINT"] === "" ? "SPLUNK_MCP_ENDPOINT" : undefined,
  (env["DEEPSEEK_API_KEY"] ?? env["MODEL_API_KEY"] ?? env["MODEL_BASE_URL"] ?? "") === "" ? "the model configuration (DEEPSEEK_* or MODEL_*)" : undefined,
].filter((entry): entry is string => entry !== undefined)
if (missing.length > 0) {
  console.log(`SKIPPED: missing ${missing.join(", ")}`)
  process.exit(2)
}

const repeat = Math.max(1, Number(option("--repeat") ?? 3) || 3)
const provider = option("--provider") ?? ((env["DEEPSEEK_API_KEY"] ?? "") === "" ? "openai-compatible" : "deepseek")
const model = option("--model")
const only = option("--only")?.split(",")
const scenarios: EvalScenario[] = readdirSync(resolve(directory!))
  .filter((name) => name.endsWith(".json"))
  .sort()
  .map((name) => parseScenario(JSON.parse(readFileSync(join(resolve(directory!), name), "utf8"))))
  .filter((scenario) => only === undefined || only.includes(scenario.id))

const scratch = mkdtempSync(join(tmpdir(), "splunkth-eval-"))
const stamp = new Date().toISOString().replaceAll(":", "-")
const out = resolve(".splunkth/eval")
// Each run's trace is kept beside the scores: a grade says right or wrong, the trace says why.
const traces = join(out, stamp)
mkdirSync(traces, { recursive: true })
const scores: EvalScore[] = []
const notes: { scenarioId: string; run: number; detail: string; summary: unknown }[] = []

for (const scenario of scenarios) {
  const threatPath = join(scratch, `${scenario.id}.json`)
  writeFileSync(threatPath, JSON.stringify(scenario.threat))
  for (let run = 1; run <= repeat; run += 1) {
    const started = Date.now()
    let facts: EvalFacts = { finalStatus: "open", termination: "did-not-run", plannerTurns: 0, invalidTurns: 0, searches: 0, evidenceEntities: [], findings: [], elapsedMs: 0 }
    let summary: unknown
    const lines: string[] = []
    await runHunt({
      threatPath,
      providerId: provider,
      ...(model === undefined ? {} : { model }),
      env,
      write: (line) => void lines.push(line),
      dependencies: {
        onOutcome: ({ outcome, controller }) => {
          const ledger = controller.plannerLedger.forHunt(outcome.huntId)
          const ran = controller.queryLedger.all().filter((record) => record.executionStatus === "ok" || record.executionStatus === "rewritten")
          summary = outcome.summary
          facts = {
            finalStatus: outcome.finalStatus,
            termination: outcome.termination,
            plannerTurns: outcome.plannerTurns,
            invalidTurns: ledger.filter((entry) => entry.plannerCall.status !== "ok" || !entry.validation.accepted).length,
            searches: ran.length,
            evidenceEntities: ran
              .filter((record) => record.stage === "EVIDENCE")
              .flatMap((record) => [
                ...(record.intent.entities ?? []),
                ...(record.intent.terms ?? []).map((term) => ({ field: term.origin, value: term.value })),
              ]),
            findings: findingsOf(outcome.summary).map((finding) => ({ field: finding.field, value: finding.value, carriedByEvidence: finding.carriedByEvidence })),
            elapsedMs: 0,
          }
        },
      },
    }).catch((error: unknown) => {
      // A crash is a defect to fix, and one run must not take the round with it.
      lines.push(`crashed       ${error instanceof Error ? (error.stack ?? error.message) : String(error)}`)
      facts = { ...facts, termination: "crashed" }
    })
    writeFileSync(join(traces, `${scenario.id}-run${run}.log`), `${lines.join("\n")}\n`)
    facts = { ...facts, elapsedMs: Date.now() - started }
    const score = scoreRun(scenario, facts)
    scores.push(score)
    const failed = score.checks.filter((check) => !check.ok).map((check) => `${check.name}: ${check.detail}`)
    notes.push({ scenarioId: scenario.id, run, detail: failed.join("; "), summary })
    console.log(
      `${scenario.id} run ${run}: ${score.passed ? "PASS" : "FAIL"} verdict=${facts.finalStatus} findings=${facts.findings.length === 0 ? "none" : facts.findings.map((finding) => `${finding.field}:${finding.value}`).join(",")} tp=${score.truePositives} fp=${score.falsePositives} ` +
        `turns=${facts.plannerTurns} invalid=${facts.invalidTurns} ${facts.elapsedMs}ms${failed.length === 0 ? "" : ` — ${failed.join("; ")}`}`,
    )
  }
}

const total = summarize(scores)
console.log(JSON.stringify(total))
for (const scenario of scenarios) {
  const own = scores.filter((score) => score.scenarioId === scenario.id)
  const each = summarize(own)
  console.log(`${scenario.id}: ${each.passed}/${each.runs} passed, finding right in ${Math.round(each.findingRate * each.runs)}/${each.runs}`)
}
const file = join(out, `${stamp}.json`)
writeFileSync(file, JSON.stringify({ provider, model, repeat, summary: total, scores, notes }, null, 1))
console.log(`written ${file}`)
process.exit(scores.every((score) => score.passed) ? 0 : 1)
