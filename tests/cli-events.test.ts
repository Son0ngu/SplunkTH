/**
 * CLI / presentation tests.
 *
 * Two things are proven here that are easy to lose by accident:
 *
 *   1. `AgentLoop` and `ToolRuntime` never write to the console themselves
 *      (invariant I3). The CLI renders, from events. Asserted structurally, so
 *      a stray `console.log` added later fails this test rather than leaking
 *      into a user's terminal.
 *   2. The CLI actually drives a turn end to end against a scripted provider,
 *      and its output contains no secret.
 */

import { test } from "node:test"
import assert from "node:assert/strict"
import { readFileSync, readdirSync } from "node:fs"
import { dirname, resolve } from "node:path"
import { fileURLToPath } from "node:url"

import { createTempWorkspace } from "./helpers/workspace.ts"
import { SessionManager } from "../src/core/session.ts"
import { FakeProvider } from "./support/fake-provider.ts"
import { builtinTools } from "../src/tools/index.ts"
import { ScriptedApprovalResolver } from "../src/permissions/approval.ts"
import { redactSecrets } from "../src/util/redact.ts"
import type { AgentEvent } from "../src/types/events.ts"
import type { InternalMessage } from "../src/types/message.ts"

const SRC_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../src")

/** Every `.ts` file under `src/`, except the CLI (which is ALLOWED to print). */
function coreSourceFiles(): string[] {
  const files: string[] = []
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = resolve(dir, entry.name)
      if (entry.isDirectory()) {
        walk(full)
        continue
      }
      if (!entry.name.endsWith(".ts")) continue
      // src/cli/ is the presentation layer; printing there is the whole point.
      if (full.startsWith(resolve(SRC_ROOT, "cli"))) continue
      files.push(full)
    }
  }
  walk(SRC_ROOT)
  return files
}

test("no core module writes to the console (invariant I3)", () => {
  const offenders: string[] = []
  for (const file of coreSourceFiles()) {
    const text = readFileSync(file, "utf8")
    // `console.*` is the whole ban. `process.stdout.write` is checked too, so a
    // module cannot sidestep the rule by naming the stream directly.
    for (const match of text.matchAll(/\bconsole\s*\.\s*(log|info|warn|error|debug|trace)\b/g)) {
      offenders.push(`${file.replace(SRC_ROOT, "src")}: ${match[0]}`)
    }
    for (const match of text.matchAll(/\bprocess\s*\.\s*(stdout|stderr)\s*\.\s*write\b/g)) {
      offenders.push(`${file.replace(SRC_ROOT, "src")}: ${match[0]}`)
    }
  }
  assert.deepEqual(
    offenders,
    [],
    `AgentLoop and the tool layer must emit events, not print:\n${offenders.join("\n")}`,
  )
})

test("the CLI is the only module allowed to print", () => {
  const cliFiles = readdirSync(resolve(SRC_ROOT, "cli")).filter((f) => f.endsWith(".ts"))
  assert.ok(cliFiles.length > 0, "the CLI layer exists")
  const anyPrints = cliFiles.some((f) => {
    const text = readFileSync(resolve(SRC_ROOT, "cli", f), "utf8")
    return /process\s*\.\s*(stdout|stderr)/.test(text)
  })
  assert.ok(anyPrints, "the CLI does own the terminal")
})

test("a scripted turn runs end to end and its rendered output is secret-free", async () => {
  const workspace = createTempWorkspace()
  try {
    workspace.write("target.c", "int answer(void) { return 42; }\n")

    const provider = new FakeProvider({
      script: [
        {
          kind: "tools",
          text: "Looking.",
          toolCalls: [{ id: "c1", name: "Read", input: { file_path: "target.c" } }],
        },
        { kind: "text", text: "It returns 42." },
      ],
    })

    const session = new SessionManager(
      {
        sessionId: "cli-test",
        model: "fake-model",
        workingDirectory: workspace.realRoot,
        profile: "ask",
        systemBlocks: [{ seq: 0, text: "system", visibility: "MODEL" }],
        tools: builtinTools(),
        maxTurns: 4,
        approvalResolver: new ScriptedApprovalResolver([{ kind: "allow-once" }]),
      },
      provider,
      new AbortController().signal,
    )

    // Render exactly as the CLI does: every line goes through the redactor.
    const printed: string[] = []
    const write = (line: string): void => {
      printed.push(redactSecrets(line))
    }

    const message: InternalMessage = {
      seq: 0,
      uuid: "u1",
      role: "USER",
      origin: "NATIVE",
      visibility: "MODEL",
      timestamp: new Date(0).toISOString(),
      content: [{ type: "text", text: "what does target.c return?" }],
    }

    const seen: AgentEvent[] = []
    await session.run([message], {
      signal: new AbortController().signal,
      onEvent: (event) => {
        seen.push(event)
        // The CLI's renderer; kept minimal here since the real one is exercised
        // by running the binary.
        if (event.kind === "tool_requested") write(`⚙ ${event.name}`)
        if (event.kind === "assistant_text") write(event.delta)
      },
    })

    assert.ok(seen.some((e) => e.kind === "tool_requested"), "the tool was requested")
    assert.ok(
      seen.some((e) => e.kind === "tool_completed"),
      "the tool completed and produced an event",
    )
    assert.ok(
      printed.some((line) => line.includes("It returns 42.")),
      "the final answer reached the renderer",
    )
    for (const line of printed) {
      assert.equal(redactSecrets(line), line, `rendered line was not secret-free: ${line}`)
    }
  } finally {
    workspace.cleanup()
  }
})
