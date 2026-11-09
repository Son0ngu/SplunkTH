/**
 * `--program report|record` — PEAK-01's program, reached from the CLI.
 *
 * WHAT THE TWO MODES ARE
 *
 *   report   read a store and print the derived register, the metrics and the
 *            report. Nothing runs; the register is recomputed from the stored
 *            executions, which is the design this layer rests on.
 *   record   run one hunt against a threat and fold the EXECUTION into the
 *            store. It records a hunt; it does not decide anything.
 *
 * WHY `record` USES `HuntProgram.record` RATHER THAN `execute`
 *
 * `execute` runs a BACKLOG ITEM and moves its status, which is the right shape
 * when the plan came first. Here a threat arrived as a document and no item
 * exists, so the record adapter is the honest route. The duplicate-id refusal in
 * `record` is kept rather than worked around: two records for one hunt would be
 * counted as a recurrence, and that number is the reason the register exists.
 *
 * WHAT IT DOES NOT DO
 *
 * It records no proposal and no decision. A proposal reaches the program through
 * `recordProposal`, which this command does not call — `--hunt-run` writes the
 * document and `--review` takes the human's answer, and neither is a program
 * mutation.
 */

import { readFileSync } from "node:fs"
import { resolve } from "node:path"

import { HuntController } from "../threat-hunting/autonomy/hunt-controller.ts"
import type { HuntPlanner } from "../threat-hunting/autonomy/planner.ts"
import { DEFAULT_HUNT_BUDGET as DEFAULT_QUERY_BUDGET } from "../threat-hunting/hunt-orchestrator.ts"
import { FakeKnowledgeProvider } from "../threat-hunting/knowledge/fake-knowledge-provider.ts"
import type { KnowledgeProvider } from "../threat-hunting/knowledge/knowledge-provider.ts"
import { executionFromOutcome, HuntProgram } from "../threat-hunting/program/hunt-program.ts"
import { JsonFileHuntProgramStore } from "../threat-hunting/program/store.ts"
import type { SplunkProvider } from "../threat-hunting/splunk/splunk-provider.ts"
import type { ThreatInput } from "../threat-hunting/types/threat.ts"

import { evidencePlane, plannerFor, readThreatInput } from "./hunt-run.ts"

export type ProgramMode = "report" | "record"

export const PROGRAM_MODES: readonly ProgramMode[] = ["report", "record"]

export interface ProgramRunDependencies {
  readonly planner?: HuntPlanner
  readonly splunk?: SplunkProvider
  readonly knowledge?: KnowledgeProvider
  readonly signal?: AbortSignal
  readonly now?: () => Date
}

export interface ProgramRunOptions {
  readonly mode: ProgramMode
  /** The JSON file the program's state lives in; created on first write. */
  readonly storePath: string
  /** Required for `record`: the threat document to hunt. */
  readonly threatPath?: string
  readonly providerId: string
  readonly model?: string
  readonly env?: Readonly<Record<string, string | undefined>>
  readonly write: (line: string) => void
  readonly dependencies?: ProgramRunDependencies
}

export async function runProgram(options: ProgramRunOptions): Promise<number> {
  const env = options.env ?? process.env
  const now = options.dependencies?.now ?? (() => new Date())
  const isoNow = (): string => now().toISOString()

  let store: JsonFileHuntProgramStore
  try {
    store = new JsonFileHuntProgramStore({ path: resolve(options.storePath) })
  } catch (error) {
    options.write(`cannot open the program store: ${messageOf(error)}`)
    return 1
  }

  const program = new HuntProgram({ store, now: isoNow })

  if (options.mode === "record") {
    const result = await recordHunt(options, program, env, now)
    if (result !== 0) return result
  }

  printProgram(program, resolve(options.storePath), options.write)
  return 0
}

/** Run one hunt and append its execution. Returns 0 on success, non-zero on refusal. */
async function recordHunt(
  options: ProgramRunOptions,
  program: HuntProgram,
  env: Readonly<Record<string, string | undefined>>,
  now: () => Date,
): Promise<number> {
  if (options.threatPath === undefined) {
    options.write("cannot record: --program record needs --threat <file>")
    return 2
  }

  let threat: ThreatInput
  let source: string
  try {
    source = resolve(options.threatPath)
    threat = readThreatInput(readFileSync(source, "utf8"), source)
  } catch (error) {
    options.write(`cannot record: ${messageOf(error)}`)
    return 2
  }

  const knowledge: KnowledgeProvider =
    options.dependencies?.knowledge ?? new FakeKnowledgeProvider()

  let splunk: SplunkProvider
  let planner: HuntPlanner
  try {
    splunk =
      options.dependencies?.splunk === undefined
        ? evidencePlane(env).splunk
        : options.dependencies.splunk
    planner =
      options.dependencies?.planner === undefined
        ? plannerFor(options.providerId, threat, env, options.model).planner
        : options.dependencies.planner
  } catch (error) {
    options.write(`cannot record: ${messageOf(error)}`)
    return 2
  }

  const controller = new HuntController({
    knowledge,
    splunk,
    planner,
    queryBudget: DEFAULT_QUERY_BUDGET,
    now,
  })

  const signal = options.dependencies?.signal ?? new AbortController().signal
  const startedAt = now().toISOString()
  const outcome = await controller.run(threat, { signal })
  const finishedAt = now().toISOString()

  // The adapters are the program layer's own: `HuntOutcome` already carries the
  // status and termination in its vocabulary, so nothing is re-read here.
  //
  // A hunt cancelled before its first turn mints a snapshot id but stores no
  // snapshot — nothing was observed to snapshot. The adapter refuses to build a
  // bundle without one, correctly, because a bundle would then state an
  // availability nobody read. That refusal is reported like any other rather
  // than escaping as a stack trace from a Ctrl-C.
  let execution: ReturnType<typeof executionFromOutcome>
  try {
    execution = executionFromOutcome(outcome, controller, { startedAt, finishedAt })
  } catch (error) {
    options.write(`cannot record: ${messageOf(error)}`)
    return 1
  }

  try {
    program.record(execution)
  } catch (error) {
    // A duplicate hunt id is the case this refusal exists for. Stating it and
    // stopping is better than inventing a suffix: a second record would count
    // one hunt as a recurrence.
    options.write(`cannot record: ${messageOf(error)}`)
    return 1
  }

  options.write(
    `recorded      ${execution.huntId} — ${outcome.finalStatus} (${outcome.termination})`,
  )
  return 0
}

function printProgram(
  program: HuntProgram,
  storePath: string,
  write: (line: string) => void,
): void {
  const gaps = program.gaps()
  const metrics = program.metrics()
  const report = program.report()

  write(
    `store         ${storePath} — ${metrics.hunts.total} execution(s), ` +
      `${program.backlog().length} backlog item(s), ${report.proposals.length} proposal(s)`,
  )
  write(
    `gaps          ${metrics.gaps.total} (open ${metrics.gaps.open}, closed ${metrics.gaps.closed}, ` +
      `recurring ${metrics.gaps.recurring})`,
  )
  for (const gap of gaps) {
    write(
      `gap           ${gap.id} [${gap.kind}] ${gap.status} ×${gap.occurrences.length} — ${gap.detail}` +
        (gap.remedy === undefined ? "" : ` (remedy: ${gap.remedy})`),
    )
  }

  const statuses = metrics.hunts.byStatus
  write(
    `metrics       hunts ${metrics.hunts.total} — supported ${statuses.supported}, refuted ${statuses.refuted}, ` +
      `inconclusive ${statuses.inconclusive}, insufficient-environment ${statuses["insufficient-environment"]}; ` +
      `candidates ${metrics.detections.candidates}; environment-limited ` +
      `${Math.round(metrics.environmentLimitedRate * 100)}%`,
  )
  for (const finding of report.findings) {
    write(
      `finding       ${finding.huntId} — ${finding.status}, output ${finding.outputLevel}` +
        (finding.detectionId === undefined ? "" : `, detection ${finding.detectionId}`),
    )
  }
  write(
    `report        ${report.id} generated ${report.generatedAt} — findings ${report.findings.length}, ` +
      `gaps ${report.gaps.length}, open questions ${report.openQuestions.length}, ` +
      `not hunted ${report.notHunted.length}`,
  )
  for (const caveat of report.caveats) {
    write(`caveat        ${caveat}`)
  }
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}
