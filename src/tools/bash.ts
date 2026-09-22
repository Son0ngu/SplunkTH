/**
 * `Bash` — run a command (design/TOOLS.md §7, PERMISSIONS.md §15).
 *
 * Its permission facts are `{process, execute}` and NOTHING ELSE. A path
 * appearing inside the command text is shell semantics, not a structured
 * resource, so the tool must not claim it (§5.2) — otherwise a rule that looks
 * like it guards writes would appear to cover Bash, and it does not.
 *
 * `pathPattern` rules therefore never match Bash (§15.6), deliberately.
 */

import { spawn } from "node:child_process"

import type { JsonSchema, JsonValue } from "../types/json.ts"
import { isJsonObject } from "../types/json.ts"
import type { RegisteredTool, ToolContext, ToolDescriptor, ToolOutput, ValidationResult } from "../types/tools.ts"
import {
  detectShellSyntax,
  firstToken,
  normalizeCommandText,
} from "../permissions/command.ts"

export interface BashInput {
  command: string
  timeout_ms?: number
}

const DEFAULT_TIMEOUT_MS = 120_000
const MAX_TIMEOUT_MS = 600_000
const MAX_OUTPUT_BYTES = 256 * 1024

const inputSchema: JsonSchema = {
  type: "object",
  properties: {
    command: { type: "string", description: "Shell command to run in the working directory." },
    timeout_ms: {
      type: "integer",
      description: `Timeout in milliseconds. Default ${DEFAULT_TIMEOUT_MS}, max ${MAX_TIMEOUT_MS}.`,
    },
  },
  required: ["command"],
  additionalProperties: false,
}

function validateInput(input: unknown): ValidationResult {
  if (!isJsonObject(input as JsonValue)) return { ok: false, message: "input must be an object" }
  const raw = input as Record<string, unknown>

  const command = raw["command"]
  if (typeof command !== "string" || command.trim() === "") {
    return { ok: false, message: "command must be a non-empty string", path: "command" }
  }
  const timeout = raw["timeout_ms"]
  if (
    timeout !== undefined &&
    (typeof timeout !== "number" || !Number.isInteger(timeout) || timeout < 1 || timeout > MAX_TIMEOUT_MS)
  ) {
    return {
      ok: false,
      message: `timeout_ms must be an integer between 1 and ${MAX_TIMEOUT_MS}`,
      path: "timeout_ms",
    }
  }

  const value: BashInput = { command }
  if (typeof timeout === "number") value.timeout_ms = timeout
  return { ok: true, value: value as unknown as JsonValue }
}

interface RunResult {
  exitCode: number | null
  signal: NodeJS.Signals | null
  stdout: string
  stderr: string
  stdoutTruncated: boolean
  stderrTruncated: boolean
  timedOut: boolean
}

function run(command: string, cwd: string, timeoutMs: number, signal: AbortSignal): Promise<RunResult> {
  return new Promise((resolve) => {
    const child = spawn(command, {
      cwd,
      shell: true,
      // Own process group, so a timeout kills the whole tree rather than
      // leaving orphaned children holding the pipes open.
      detached: true,
    })

    let stdout = ""
    let stderr = ""
    let stdoutTruncated = false
    let stderrTruncated = false
    let timedOut = false

    const append = (target: "out" | "err", chunk: Buffer): void => {
      const text = chunk.toString("utf8")
      if (target === "out") {
        if (stdout.length >= MAX_OUTPUT_BYTES) {
          stdoutTruncated = true
          return
        }
        stdout += text
      } else {
        if (stderr.length >= MAX_OUTPUT_BYTES) {
          stderrTruncated = true
          return
        }
        stderr += text
      }
    }

    child.stdout?.on("data", (chunk: Buffer) => append("out", chunk))
    child.stderr?.on("data", (chunk: Buffer) => append("err", chunk))

    const killTree = (): void => {
      if (child.pid === undefined) return
      try {
        process.kill(-child.pid, "SIGKILL")
      } catch {
        child.kill("SIGKILL")
      }
    }

    const timer = setTimeout(() => {
      timedOut = true
      killTree()
    }, timeoutMs)

    const onAbort = (): void => killTree()
    signal.addEventListener("abort", onAbort, { once: true })

    const finish = (exitCode: number | null, termSignal: NodeJS.Signals | null): void => {
      clearTimeout(timer)
      signal.removeEventListener("abort", onAbort)
      resolve({
        exitCode,
        signal: termSignal,
        stdout,
        stderr,
        stdoutTruncated,
        stderrTruncated,
        timedOut,
      })
    }

    child.on("error", (error) => {
      stderr += `\n${error.message}`
      finish(null, null)
    })
    child.on("close", (code, termSignal) => finish(code, termSignal))
  })
}

export const bashTool: ToolDescriptor<BashInput> = {
  name: "Bash",
  description:
    "Run a shell command in the working directory. stdout and stderr are returned separately, " +
    "along with the exit code.",
  inputSchema,

  isReadOnly: () => false,
  isConcurrencySafe: () => false,
  isEnabled: () => true,

  validateInput,

  async execute(input, context: ToolContext, signal: AbortSignal): Promise<ToolOutput> {
    const timeoutMs = input.timeout_ms ?? DEFAULT_TIMEOUT_MS

    context.emit({
      kind: "progress",
      toolUseId: "",
      message: `$ ${normalizeCommandText(input.command)}`,
    })

    const result = await run(input.command, context.workingDirectory, timeoutMs, signal)

    if (result.timedOut) {
      return {
        kind: "error",
        message: `command timed out after ${timeoutMs} ms`,
        detail: result.stdout,
      }
    }
    if (signal.aborted) {
      return { kind: "error", message: "command aborted" }
    }

    const parts: string[] = []
    parts.push(`exit code: ${result.exitCode ?? "none"}${result.signal ? ` (signal ${result.signal})` : ""}`)
    if (result.stdout !== "") {
      parts.push(`stdout${result.stdoutTruncated ? " (truncated)" : ""}:\n${result.stdout}`)
    }
    if (result.stderr !== "") {
      parts.push(`stderr${result.stderrTruncated ? " (truncated)" : ""}:\n${result.stderr}`)
    }
    if (result.stdout === "" && result.stderr === "") parts.push("(no output)")

    const text = parts.join("\n\n")
    return result.exitCode === 0
      ? { kind: "text", text }
      : { kind: "error", message: `command failed with exit code ${result.exitCode ?? "none"}`, detail: text }
  },

  resultSizeLimit: 512 * 1024,
}

export const bashPermission: RegisteredTool["permission"] = {
  async deriveFacts(validatedInput) {
    const input = validatedInput as unknown as BashInput
    const exactText = normalizeCommandText(input.command)
    const executable = firstToken(input.command)

    return {
      toolName: "Bash",
      readOnly: false,
      // ⛔ Bash does NOT declare a path, even when the command text contains
      // one. It is process/execute, nothing more.
      resources: [{ kind: "process", operation: "execute" }],
      command: {
        exactText,
        ...(executable !== undefined ? { executable } : {}),
        shellSyntaxDetected: detectShellSyntax(input.command),
      },
    }
  },
  // No permissionHint: the rules decide. Bash is exactly the case where a
  // blanket "requiresPermission: false" would be dangerous.
}

export const bashRegisteredTool: RegisteredTool = {
  descriptor: bashTool,
  permission: bashPermission,
}
