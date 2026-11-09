/**
 * The CLI — design/ARCHITECTURE.md §5.
 *
 * This is the ONLY place in the harness that writes to a terminal. `AgentLoop`
 * and `ToolRuntime` emit `AgentEvent`s and never touch stdout (invariant I3), so
 * everything a user sees is rendered here, from the event stream.
 *
 * Interactive mode has NO turn cap (invariant L7). A cap is accepted only when
 * explicitly requested, for scripted runs.
 */

import { createInterface } from "node:readline"
import { stdin, stdout } from "node:process"
import { resolve } from "node:path"
import { readFileSync, realpathSync } from "node:fs"

import { SessionManager } from "../core/session.ts"
import { createProvider } from "../providers/index.ts"
import { builtinTools } from "../tools/index.ts"
import { InMemoryRuleStore, PromptApprovalResolver } from "../permissions/approval.ts"
import { isProfileName, PROFILE_NAMES } from "../permissions/profiles.ts"
import type { ProfileName } from "../types/permission.ts"
import type { AgentEvent } from "../types/events.ts"
import type { InternalMessage, SystemInstruction } from "../types/message.ts"
import type { Provider } from "../types/provider.ts"
import { redactSecrets } from "../util/redact.ts"
import { createHuntToolSurface } from "./threat-hunting-tools.ts"
import { describePermissionRequest } from "./prompt-render.ts"
import { readProposalDocument } from "./proposal-document.ts"
import { reviewProposal } from "./review-proposal.ts"
import { runHunt } from "./hunt-run.ts"
import { runBaseline } from "./baseline-run.ts"
import { PROGRAM_MODES, runProgram, type ProgramMode } from "./program-run.ts"

const HELP = `splunkth — a generic agent harness

Usage:
  splunkth [options] [prompt]

Options:
  --profile <name>   permission posture: ${PROFILE_NAMES.join(" | ")}
  --model <id>       model id (default: from config)
  --provider <id>    provider id (default: deepseek)
  --cwd <dir>        working directory / workspace root (default: cwd)
  --max-turns <n>    scripted runs only; interactive mode has no cap
  --prompt <text>    run one turn and exit, without reading stdin
  --hunt             also register the eight threat-hunting tools
  --hunt-run <file>  run the autonomous hunt from a threat JSON end-to-end
  --proposal-out <f> where --hunt-run writes the proposal (default: cwd)
  --no-exclusions-justification <text>
                     a human's reason for a rule that carries no exclusions
  --review <file>    review a detection proposal and record a human decision
  --reviewer <id>    who is deciding; required with --review
  --program <mode>   report on a stored hunting program, or record one hunt
                     (modes: ${PROGRAM_MODES.join(" | ")})
  --store <file>     the JSON program store; required with --program
  --threat <file>    the threat document to record (--program record)
  --baseline         profile one index for outliers (PEAK-02)
  --index <index>    the index to profile; required with --baseline
  --sourcetype <s>   sourcetype within the index (default: first observed)
  --concept <c>      telemetry concept being profiled; required with --baseline
  --entity-field <f> identity dimension (default: host_name, else first usable)
  --value-field <f>  spread dimension (default: a command-line-like field, else the
                     highest-coverage other field)
  --lookback-days <n> baseline window, 1..7 (default: 7)
  -h, --help         show this message

--hunt-run reads { id, kind, title, text }, drives the real controller, and —
when the hunt produces a detection candidate — validates it, backtests it over
a window proven disjoint from the rule's own period, and writes a proposal.
It needs no live Splunk: with SPLUNK_MCP_ENDPOINT unset the evidence plane is
the SYNTHETIC estate, and the summary says so. With --provider fake the planner
is the canonical scripted sequence, not a model; --provider deepseek uses
ModelHuntPlanner and needs DEEPSEEK_API_KEY. A live MCP endpoint also needs
SPLUNK_MCP_INDEXES (an explicit allowlist) and may state
SPLUNK_MCP_ESTATE_WINDOW=earliest,latest.

--hunt adds the threat-hunting surface (knowledge_lookup, discover_telemetry,
profile_fields, estimate_search, run_aggregate_search, run_evidence_search,
get_existing_detection, run_hunt) over the SYNTHETIC estate — no live Splunk.
A raw-evidence retrieval and a whole hunt require approval in every profile
except \`trusted\`.

--review is the human edge of the detection pipeline. It shows a proposal,
asks a person to approve, reject or send it back for work, and records the
answer. It needs an interactive terminal: a piped stdin is not a person
deciding. It stores nothing and ships nothing — the approved detection is
printed and the command exits.
`

interface CliOptions {
  profile: ProfileName
  model?: string
  providerId: string
  cwd: string
  maxTurns?: number
  prompt?: string
  /** Register the threat-hunting tool surface alongside the built-ins. */
  hunt: boolean
  /** Run one autonomous hunt from a threat JSON and write a proposal. */
  huntRun?: string
  /** Where `--hunt-run` writes the proposal. */
  proposalOut?: string
  /** A human's recorded reason for a rule that carries no exclusions. */
  noExclusionsJustification?: string
  /** Review a detection proposal document and record a human decision. */
  review?: string
  /** Who is deciding. Required with `--review`; never inferred. */
  reviewer?: string
  /** Report on, or record into, the stored hunting program. */
  program?: string
  /** The program's JSON store. */
  store?: string
  /** The threat document `--program record` hunts. */
  threat?: string
  /** Profile one index for outliers. */
  baseline: boolean
  index?: string
  sourcetype?: string
  concept?: string
  entityField?: string
  valueField?: string
  lookbackDays?: number
  help: boolean
}

function parseArgs(argv: readonly string[]): CliOptions {
  const options: CliOptions = {
    profile: "ask",
    providerId: "deepseek",
    cwd: process.cwd(),
    hunt: false,
    baseline: false,
    help: false,
  }

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    const next = (): string => {
      const value = argv[i + 1]
      if (value === undefined) throw new Error(`${arg} requires a value`)
      i += 1
      return value
    }

    switch (arg) {
      case "-h":
      case "--help":
        options.help = true
        break
      case "--profile": {
        const value = next()
        if (!isProfileName(value)) {
          throw new Error(`unknown profile "${value}"; expected one of ${PROFILE_NAMES.join(", ")}`)
        }
        options.profile = value
        break
      }
      case "--model":
        options.model = next()
        break
      case "--provider":
        options.providerId = next()
        break
      case "--cwd":
        options.cwd = resolve(next())
        break
      case "--max-turns": {
        const value = Number(next())
        if (!Number.isInteger(value) || value < 1) {
          throw new Error("--max-turns must be a positive integer")
        }
        options.maxTurns = value
        break
      }
      case "--prompt":
        options.prompt = next()
        break
      case "--hunt":
        options.hunt = true
        break
      case "--hunt-run":
        options.huntRun = resolve(next())
        break
      case "--proposal-out":
        options.proposalOut = resolve(next())
        break
      case "--no-exclusions-justification":
        options.noExclusionsJustification = next()
        break
      case "--review":
        options.review = resolve(next())
        break
      case "--reviewer":
        options.reviewer = next()
        break
      case "--program":
        options.program = next()
        break
      case "--store":
        options.store = resolve(next())
        break
      case "--threat":
        options.threat = resolve(next())
        break
      case "--baseline":
        options.baseline = true
        break
      case "--index":
        options.index = next()
        break
      case "--sourcetype":
        options.sourcetype = next()
        break
      case "--concept":
        options.concept = next()
        break
      case "--entity-field":
        options.entityField = next()
        break
      case "--value-field":
        options.valueField = next()
        break
      case "--lookback-days":
        options.lookbackDays = Number(next())
        break
      default:
        if (arg !== undefined && arg.startsWith("-")) {
          throw new Error(`unknown option "${arg}"`)
        }
        // A bare argument is the prompt: `splunkth "explain this repo"`.
        if (arg !== undefined) options.prompt = arg
    }
  }

  return options
}

const SYSTEM_BLOCKS: readonly SystemInstruction[] = [
  {
    seq: 0,
    visibility: "MODEL",
    cacheHint: { scope: "session" },
    text: [
      "You are a coding agent operating in a single workspace directory.",
      "Use the provided tools to inspect and modify files. Prefer Read over Bash",
      "for reading files. Never write outside the workspace: the harness will",
      "deny it regardless of permission profile.",
    ].join(" "),
  },
]

/**
 * Added only under `--hunt`.
 *
 * The two sentences that matter are the ones a model would otherwise get wrong.
 * The tools take TYPED inputs and there is no field for SPL (§17), so a model
 * that tries to write a query is using the surface wrongly rather than
 * adversarially — saying so up front is cheaper than a refusal loop. And the
 * estate is synthetic: a model that reports its findings as facts about a real
 * enterprise has made a claim this repository cannot support.
 */
const HUNT_SYSTEM_BLOCK: SystemInstruction = {
  seq: 1,
  visibility: "MODEL",
  cacheHint: { scope: "session" },
  text: [
    "The threat-hunting tools are also available. They take typed inputs;",
    "there is no tool that accepts SPL, so never try to pass a query.",
    "The telemetry is a SYNTHETIC estate (acme:*), not a live Splunk —",
    "report findings as observations about that fixture, never as facts",
    "about a real environment. Raw-evidence retrieval requires approval.",
  ].join(" "),
}

/**
 * Render one event. `write` is injected so the renderer is testable and so the
 * only thing that touches the terminal is the CLI's own choice.
 */
function renderEvent(event: AgentEvent, write: (line: string) => void): void {
  switch (event.kind) {
    case "turn_started":
      if (event.turnIndex > 0) write(`\n── turn ${event.turnIndex + 1} ──`)
      break
    case "assistant_text":
      write(event.delta)
      break
    case "assistant_thinking":
      // Dim-ish marker; thinking is not part of the answer.
      write(event.delta)
      break
    case "tool_requested":
      write(`\n⚙ ${event.name} (${event.toolUseId})`)
      break
    case "permission_decided": {
      const verdict = event.decision.kind.toUpperCase()
      write(`  permission: ${verdict} — ${event.decision.reason}`)
      break
    }
    case "tool_progress":
      write(`  ${event.message}`)
      break
    case "tool_completed": {
      const result = event.result
      const first = result.content[0]
      const preview =
        first !== undefined && first.type === "text"
          ? first.text.split("\n").slice(0, 3).join("\n").slice(0, 300)
          : "(no text)"
      write(result.isError ? `  ✖ error:\n${preview}` : `  ✔ done (${result.durationMs}ms)`)
      break
    }
    case "retry_scheduled":
      write(`  ↻ retry ${event.attempt} after ${event.delayMs}ms (${event.cause})`)
      break
    case "agent_error":
      write(`  ⚠ ${event.error.layer}: ${event.error.message}`)
      break
    case "request_assembled":
      // Deliberately quiet on the happy path; useful when debugging context.
      break
    case "assistant_message":
      break
    case "agent_finished":
      break
  }
}

/**
 * `--review <file> --reviewer <id>` — the human edge, reached from the CLI.
 *
 * WHY AN INTERACTIVE TERMINAL IS REQUIRED
 *
 * §10's boundary is "only a human crosses the last edge", and this is the only
 * place in the harness that can witness a human: a person started the process
 * and a person typed the answer. A piped stdin witnesses neither. Without the
 * check, `echo approve | splunkth --review p.json --reviewer x` would approve a
 * detection with nobody deciding anything, and the approval record would name a
 * person who never saw the proposal — which is the boundary undone by a shell
 * redirect rather than by a counter.
 *
 * WHY THE REVIEWER IS REQUIRED AND NEVER INFERRED
 *
 * `$USER` is the shell's notion of who is logged in, not a statement about who
 * decided, and an identity inferred from the environment is exactly the kind of
 * claim this repository refuses elsewhere. So the id is asked for by name and
 * the command stops without it, before any proposal is shown.
 *
 * WHAT IT DOES NOT DO
 *
 * It stores nothing, publishes nothing, schedules nothing. `ApprovedDetection`
 * is printed and dropped; there is no path from here to a saved search, an
 * alert action or a file.
 */
async function reviewCommand(path: string, reviewer: string | undefined): Promise<number> {
  if (reviewer === undefined || reviewer.trim().length === 0) {
    process.stderr.write(
      "--review needs --reviewer <id>: the decision names the person who made it, and an identity is " +
        "never inferred from the environment.\n",
    )
    return 2
  }

  if (stdin.isTTY !== true) {
    process.stderr.write(
      "--review needs an interactive terminal. The decision is a person's answer, and a piped stdin is " +
        "not a person deciding.\n",
    )
    return 2
  }

  let document: string
  try {
    document = readFileSync(path, "utf8")
  } catch (error) {
    process.stderr.write(`cannot read ${path}: ${redactSecrets(messageOf(error))}\n`)
    return 2
  }

  // The document is checked BEFORE anything is shown. A person should not be
  // walked through a proposal that is going to be refused, and a half-read
  // document is not something to put in front of a reviewer.
  let proposal
  try {
    proposal = readProposalDocument(document)
  } catch (error) {
    process.stderr.write(`not a reviewable proposal: ${redactSecrets(messageOf(error))}\n`)
    return 2
  }

  const readline = createInterface({ input: stdin, output: stdout })
  try {
    const outcome = await reviewProposal({
      proposal,
      prompt: {
        ask: (question: string) =>
          new Promise<string>((resolveAnswer) => {
            readline.question(question, (answer) => resolveAnswer(answer))
          }),
        close: () => {},
      },
      write: (line) => {
        stdout.write(redactSecrets(line))
      },
      reviewerId: reviewer,
    })
    return outcome.kind === "recorded" ? 0 : 1
  } catch (error) {
    process.stderr.write(`refused: ${redactSecrets(messageOf(error))}\n`)
    return 1
  } finally {
    readline.close()
  }
}

async function main(): Promise<number> {
  let options: CliOptions
  try {
    options = parseArgs(process.argv.slice(2))
  } catch (error) {
    process.stderr.write(`${redactSecrets(messageOf(error))}\n\n${HELP}`)
    return 2
  }

  if (options.help) {
    stdout.write(HELP)
    return 0
  }

  // One run mode at a time. Each of these opens no session and returns its own
  // exit code, so a second one would be silently ignored — the latent shape
  // this CLI has been removing one flag at a time.
  const selectedModes = [
    options.huntRun !== undefined ? "--hunt-run" : undefined,
    options.review !== undefined ? "--review" : undefined,
    options.program !== undefined ? "--program" : undefined,
    options.baseline ? "--baseline" : undefined,
  ].filter((mode): mode is string => mode !== undefined)
  if (selectedModes.length > 1) {
    process.stderr.write(
      `pass one mode, not several: ${selectedModes.join(", ")}. Each runs on its own and opens no session.\n`,
    )
    return 2
  }

  const baselineOnly = [
    options.index === undefined ? undefined : "--index",
    options.sourcetype === undefined ? undefined : "--sourcetype",
    options.concept === undefined ? undefined : "--concept",
    options.entityField === undefined ? undefined : "--entity-field",
    options.valueField === undefined ? undefined : "--value-field",
    options.lookbackDays === undefined ? undefined : "--lookback-days",
  ].filter((flag): flag is string => flag !== undefined)
  if (!options.baseline && baselineOnly.length > 0) {
    process.stderr.write(`${baselineOnly.join(", ")} only mean something with --baseline.\n`)
    return 2
  }

  if (options.store !== undefined && options.program === undefined) {
    process.stderr.write("--store only means something with --program.\n")
    return 2
  }
  if (options.threat !== undefined && options.program !== "record") {
    process.stderr.write("--threat only means something with --program record.\n")
    return 2
  }
  // Checked BEFORE the single-run modes below, because each of them returns:
  // a guard placed after `--baseline`/`--program` would never see these flags
  // and would let them be silently ignored — the latent shape this CLI removes.
  if (
    (options.proposalOut !== undefined || options.noExclusionsJustification !== undefined) &&
    options.huntRun === undefined
  ) {
    process.stderr.write("--proposal-out and --no-exclusions-justification only mean something with --hunt-run.\n")
    return 2
  }

  if (options.baseline) {
    if (
      options.hunt ||
      options.prompt !== undefined ||
      options.maxTurns !== undefined ||
      options.reviewer !== undefined ||
      options.model !== undefined
    ) {
      process.stderr.write(
        "--baseline runs on its own and opens no session, so --hunt, --prompt, --max-turns, " +
          "--reviewer and --model would be silently ignored here.\n",
      )
      return 2
    }
    if (options.index === undefined) {
      process.stderr.write("--baseline needs --index: an unscoped profile is an all-index scan.\n")
      return 2
    }
    if (options.concept === undefined) {
      process.stderr.write(
        "--baseline needs --concept: which behaviour concept is being profiled is an input, " +
          "not something a field table can be read for.\n",
      )
      return 2
    }

    // No SIGINT handler here on purpose: `EstateProfiler` exposes no
    // cancellation seam, and a handler that only aborted an unused controller
    // would stop Ctrl-C from terminating the process while the query ran.
    return await runBaseline({
      index: options.index,
      concept: options.concept,
      ...(options.sourcetype === undefined ? {} : { sourcetype: options.sourcetype }),
      ...(options.entityField === undefined ? {} : { entityField: options.entityField }),
      ...(options.valueField === undefined ? {} : { valueField: options.valueField }),
      ...(options.lookbackDays === undefined ? {} : { lookbackDays: options.lookbackDays }),
      write: (line) => {
        stdout.write(`${redactSecrets(line)}\n`)
      },
    })
  }

  if (options.program !== undefined) {
    if (
      options.hunt ||
      options.prompt !== undefined ||
      options.maxTurns !== undefined ||
      options.reviewer !== undefined ||
      (options.model !== undefined && options.program === "report")
    ) {
      process.stderr.write(
        "--program runs on its own and opens no session, so --hunt, --prompt, --max-turns and " +
          "--reviewer would be silently ignored here; --model is used only by `record`.\n",
      )
      return 2
    }
    const programMode = options.program
    if (!PROGRAM_MODES.includes(programMode as ProgramMode)) {
      process.stderr.write(
        `--program is "${programMode}"; expected one of ${PROGRAM_MODES.join(", ")}.\n`,
      )
      return 2
    }
    if (options.store === undefined) {
      process.stderr.write("--program needs --store <file>: the program's state lives in a file.\n")
      return 2
    }
    if (programMode === "record" && options.threat === undefined) {
      process.stderr.write("--program record needs --threat <file>: there is nothing to hunt without one.\n")
      return 2
    }

    const controller = new AbortController()
    const onSigint = (): void => {
      controller.abort()
    }
    process.on("SIGINT", onSigint)
    try {
      return await runProgram({
        mode: programMode as ProgramMode,
        storePath: options.store,
        ...(options.threat === undefined ? {} : { threatPath: options.threat }),
        providerId: options.providerId,
        ...(options.model === undefined ? {} : { model: options.model }),
        write: (line) => {
          stdout.write(`${redactSecrets(line)}\n`)
        },
        dependencies: { signal: controller.signal },
      })
    } finally {
      process.off("SIGINT", onSigint)
    }
  }

  // `--hunt-run` is a whole mode like `--review`: it opens no session, reads a
  // threat document, runs one hunt and exits. Handled before a provider is
  // created, because the provider choice belongs to the planner and a fake
  // planner needs none.
  if (options.huntRun !== undefined) {
    if (
      options.review !== undefined ||
      options.hunt ||
      options.prompt !== undefined ||
      options.maxTurns !== undefined
    ) {
      process.stderr.write(
        "--hunt-run runs on its own and opens no session, so --review, --hunt, --prompt and " +
          "--max-turns would be silently ignored here. Pass one mode, not several.\n",
      )
      return 2
    }

    const controller = new AbortController()
    const onSigint = (): void => {
      controller.abort()
    }
    process.on("SIGINT", onSigint)
    try {
      return await runHunt({
        threatPath: options.huntRun,
        providerId: options.providerId,
        ...(options.model === undefined ? {} : { model: options.model }),
        ...(options.proposalOut === undefined ? {} : { proposalPath: options.proposalOut }),
        ...(options.noExclusionsJustification === undefined
          ? {}
          : { noExclusionsJustification: options.noExclusionsJustification }),
        write: (line) => {
          stdout.write(`${redactSecrets(line)}\n`)
        },
        dependencies: { signal: controller.signal },
      })
    } finally {
      process.off("SIGINT", onSigint)
    }
  }

  // `--review` is a whole mode, not a session option: it reads a proposal,
  // asks one question and exits. Handled before a provider is created, so a
  // review never needs a model, an API key or a workspace.
  if (options.review !== undefined) {
    // Refused rather than stripped: `--review` never opens a session, so a
    // `--hunt` or `--prompt` alongside it would do nothing at all, and a flag
    // that parses but is never consulted is the latent shape this milestone
    // exists to remove.
    if (options.hunt || options.prompt !== undefined) {
      process.stderr.write(
        "--review runs on its own and opens no session, so --hunt and --prompt would be silently " +
          "ignored here. Pass one or the other, not both.\n",
      )
      return 2
    }
    return await reviewCommand(options.review, options.reviewer)
  }

  if (options.reviewer !== undefined) {
    process.stderr.write("--reviewer only means something with --review.\n")
    return 2
  }

  const write = (line: string): void => {
    stdout.write(redactSecrets(line))
  }

  let workingDirectory: string
  try {
    workingDirectory = realpathSync(options.cwd)
  } catch {
    process.stderr.write(`not a directory: ${options.cwd}\n`)
    return 2
  }

  const controller = new AbortController()
  const onSigint = (): void => {
    controller.abort()
  }
  process.on("SIGINT", onSigint)

  // A provider is chosen here and nowhere else; the loop and tools never see a
  // wire format (invariant I1). A missing key fails here, before any UI starts.
  let provider
  try {
    provider = createProvider({
      id: options.providerId,
      ...(options.model !== undefined ? { model: options.model } : {}),
    })
  } catch (error) {
    process.stderr.write(`${redactSecrets(messageOf(error))}\n`)
    return 2
  }

  const readline = createInterface({ input: stdin, output: stdout })
  const sessionRuleStore = new InMemoryRuleStore()
  const prompt = new PromptApprovalResolver({
    // The default terminal prompt, wired to this CLI's own readline so the
    // approval question and the conversation share one input stream.
    prompt: {
      ask: (question: string) =>
        new Promise<string>((resolveAnswer) => {
          readline.question(question, (answer) => resolveAnswer(answer))
        }),
      close: () => {},
    },
    // Full text, never elided (§15.5).
    describe: (facts, ask) => describePermissionRequest(facts, ask, workingDirectory),
    ruleStore: sessionRuleStore,
    onRuleSaved: (rule) => {
      write(`  remembered rule ${rule.id}\n`)
    },
  })

  // `--hunt` composes the threat-hunting surface over the synthetic estate.
  // Built BEFORE the session so a wiring fault stops startup rather than
  // producing a session that silently has fewer tools than the user asked for.
  const huntSurface = options.hunt ? await createHuntToolSurface() : undefined

  const session = new SessionManager(
    {
      sessionId: `cli-${Date.now().toString(36)}`,
      model: defaultModelOf(provider),
      workingDirectory,
      profile: options.profile,
      systemBlocks:
        huntSurface === undefined ? SYSTEM_BLOCKS : [...SYSTEM_BLOCKS, HUNT_SYSTEM_BLOCK],
      tools:
        huntSurface === undefined ? builtinTools() : [...builtinTools(), ...huntSurface.tools],
      // NO cap unless asked for by name (L7).
      ...(options.maxTurns !== undefined ? { maxTurns: options.maxTurns } : {}),
      approvalResolver: prompt,
      ruleStore: sessionRuleStore,
    },
    provider,
    controller.signal,
  )

  const oneShot = options.prompt !== undefined
  const exitCode = { value: 0 }

  const runTurn = async (text: string): Promise<void> => {
    const message: InternalMessage = {
      seq: 0, // the transcript assigns the real one
      uuid: `cli-${Math.random().toString(36).slice(2)}`,
      role: "USER",
      origin: "NATIVE",
      visibility: "MODEL",
      timestamp: new Date().toISOString(),
      content: [{ type: "text", text }],
    }

    const result = await session.run([message], {
      signal: controller.signal,
      onEvent: (event) => renderEvent(event, write),
    })

    if (result.transition === "ERROR") {
      write(`\n⚠ stopped: ${result.reason ?? "error"}`)
      exitCode.value = 1
    } else if (result.transition === "ABORT") {
      write("\naborted.")
      exitCode.value = 130
    }
    write("\n")
  }

  try {
    if (oneShot) {
      await runTurn(options.prompt as string)
      return exitCode.value
    }

    write(`splunkth — profile "${options.profile}", workspace ${workingDirectory}\n`)
    write(`provider "${provider.id}", model "${defaultModelOf(provider)}"\n`)
    write("Type a request, or /exit to quit.\n")

    for await (const line of readline) {
      const trimmed = line.trim()
      if (trimmed === "/exit" || trimmed === "/quit") break
      if (trimmed === "") continue
      await runTurn(trimmed)
    }
    return exitCode.value
  } catch (error) {
    // The top-level catch is the last place a secret could leak into a stack
    // trace, so it is redacted like everything else.
    process.stderr.write(`fatal: ${redactSecrets(messageOf(error))}\n`)
    return 1
  } finally {
    readline.close()
    process.off("SIGINT", onSigint)
  }
}

function messageOf(error: unknown): string {
  if (error instanceof Error) return error.message
  return String(error)
}

/**
 * The model id recorded on messages and used for requests. Both the DeepSeek
 * adapter and the fake expose a `defaultModel`; the `Provider` interface itself
 * does not, because a provider may have no single default.
 */
function defaultModelOf(provider: Provider): string {
  const candidate = (provider as { defaultModel?: unknown }).defaultModel
  return typeof candidate === "string" ? candidate : "unknown"
}

if (import.meta.main) {
  const code = await main()
  process.exitCode = code
}
