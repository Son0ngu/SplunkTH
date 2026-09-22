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
import { realpathSync } from "node:fs"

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
import { describePermissionRequest } from "./prompt-render.ts"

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
  -h, --help         show this message
`

interface CliOptions {
  profile: ProfileName
  model?: string
  providerId: string
  cwd: string
  maxTurns?: number
  prompt?: string
  help: boolean
}

function parseArgs(argv: readonly string[]): CliOptions {
  const options: CliOptions = {
    profile: "ask",
    providerId: "deepseek",
    cwd: process.cwd(),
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

  const session = new SessionManager(
    {
      sessionId: `cli-${Date.now().toString(36)}`,
      model: defaultModelOf(provider),
      workingDirectory,
      profile: options.profile,
      systemBlocks: SYSTEM_BLOCKS,
      tools: builtinTools(),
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
