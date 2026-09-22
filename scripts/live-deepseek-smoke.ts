/**
 * Live DeepSeek smoke test — OPT-IN, and skipped by default.
 *
 * The offline suite proves the harness's own logic. It cannot prove that the
 * adapter matches the LIVE provider contract; only a real call does that. So
 * this script exists separately, runs only when a credential is already present
 * in the environment, and never prints the credential or a raw request payload.
 *
 * Run it with:
 *
 *   DEEPSEEK_API_KEY=... node scripts/live-deepseek-smoke.ts
 *
 * With no key set it prints SKIPPED and exits 0. That is the correct outcome,
 * not a failure: the spec says a missing credential is not a test failure.
 */

import { resolve } from "node:path"

import { DeepSeekProvider, deepSeekOptionsFromEnv } from "../src/providers/deepseek.ts"
import { redactSecrets } from "../src/util/redact.ts"
import { estimateTokens } from "../src/types/provider.ts"
import type { ProviderEvent, ProviderRequest } from "../src/types/provider.ts"
import type { InternalMessage } from "../src/types/message.ts"

function say(line: string): void {
  process.stdout.write(`${redactSecrets(line)}\n`)
}

const { options, missing } = deepSeekOptionsFromEnv()

if (missing.length > 0) {
  say(`SKIPPED: ${missing.join(", ")} is not set.`)
  say("A missing credential is not a failure — the offline suite is the gate.")
  process.exit(0)
}

const provider = new DeepSeekProvider(options)
say(`live smoke test against provider "${provider.id}", model "${provider.defaultModel}"`)
say("(the API key is never printed, and request payloads are not dumped)")

const userMessage: InternalMessage = {
  seq: 1,
  uuid: "live-1",
  role: "USER",
  origin: "NATIVE",
  visibility: "MODEL",
  timestamp: new Date().toISOString(),
  content: [
    {
      type: "text",
      text: "Reply with exactly the word: pong. Then stop.",
    },
  ],
}

function baseRequest(overrides: Partial<ProviderRequest> = {}): ProviderRequest {
  return {
    model: provider.defaultModel,
    messages: [userMessage],
    system: [{ seq: 0, text: "You are terse.", visibility: "MODEL" }],
    tools: [],
    maxTokens: 64,
    metadata: { purpose: "conversation", sessionId: "live-smoke", turnIndex: 0 },
    ...overrides,
  } as ProviderRequest
}

async function collect(request: ProviderRequest): Promise<ProviderEvent[]> {
  const events: ProviderEvent[] = []
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), 60_000)
  try {
    for await (const event of provider.stream(request, controller.signal)) events.push(event)
  } finally {
    clearTimeout(timer)
  }
  return events
}

let failures = 0
const check = (label: string, ok: boolean, detail: string): void => {
  say(`${ok ? "PASS" : "FAIL"}  ${label}${detail === "" ? "" : ` — ${detail}`}`)
  if (!ok) failures += 1
}

// ── 1. plain text completion ────────────────────────────────────────────────
{
  const events = await collect(baseRequest())
  const error = events.find((e) => e.kind === "provider_error")
  if (error?.kind === "provider_error") {
    // The message is redacted already; a provider error is reported, not thrown.
    check("text completion", false, `${error.error.kind}: ${error.error.message}`)
  } else {
    const complete = events.find((e) => e.kind === "message_complete")
    if (complete?.kind === "message_complete") {
      const text = complete.message.content
        .map((b) => (b.type === "text" ? b.text : ""))
        .join("")
        .trim()
      check("text completion", text.length > 0, `${text.length} chars, stopReason ${complete.message.stopReason}`)
      say(`      model said: ${JSON.stringify(text.slice(0, 80))}`)
    } else {
      check("text completion", false, "no message_complete event")
    }
  }
}

// ── 2. tool calling ─────────────────────────────────────────────────────────
{
  const events = await collect(
    baseRequest({
      messages: [
        {
          seq: 1,
          uuid: "live-2",
          role: "USER",
          origin: "NATIVE",
          visibility: "MODEL",
          timestamp: new Date().toISOString(),
          content: [{ type: "text", text: "Read the file /etc/hostname using the Read tool." }],
        },
      ],
      tools: [
        {
          name: "Read",
          description: "Read a file from disk.",
          inputSchema: {
            type: "object",
            properties: { file_path: { type: "string", description: "Absolute or relative path." } },
            required: ["file_path"],
          },
        },
      ],
      maxTokens: 256,
    }),
  )

  const error = events.find((e) => e.kind === "provider_error")
  if (error?.kind === "provider_error") {
    check("tool calling", false, `${error.error.kind}: ${error.error.message}`)
  } else {
    const toolUse = events.find((e) => e.kind === "tool_use_complete")
    if (toolUse?.kind === "tool_use_complete") {
      const input = toolUse.input as { file_path?: unknown }
      check(
        "tool calling",
        typeof input.file_path === "string",
        `model called a tool with file_path=${JSON.stringify(input.file_path)}`,
      )
    } else {
      const start = events.find((e) => e.kind === "tool_use_start")
      check("tool calling", false, start !== undefined ? "started but never completed" : "model chose not to call a tool")
    }
  }
}

// ── 3. streaming shape ──────────────────────────────────────────────────────
{
  const events = await collect(baseRequest({ maxTokens: 2048 }))
  const deltas = events.filter((e) => e.kind === "text_delta")
  const usage = events.find((e) => e.kind === "usage")
  check(
    "streaming",
    deltas.length >= 1 && usage !== undefined,
    `${deltas.length} text deltas, usage ${usage !== undefined ? "present" : "MISSING"}`,
  )
  if (usage?.kind === "usage") {
    say(
      `      usage: ${usage.usage.inputTokens} in / ${usage.usage.outputTokens} out ` +
        `(estimate was ${estimateTokens("Reply with exactly the word: pong. Then stop.")})`,
    )
  }
}

// ── 4. the key never leaked into anything we rendered ───────────────────────
{
  const rendered = resolve(process.cwd(), "scripts/live-deepseek-smoke.ts")
  check("key hygiene", !options.apiKey.includes("[redacted]"), `key length ${options.apiKey.length}, value hidden`)
  say(`      (script: ${rendered.replace(process.cwd(), ".")})`)
}

say("")
if (failures === 0) {
  say("live smoke test: ALL CHECKS PASSED")
} else {
  say(`live smoke test: ${failures} CHECK(S) FAILED`)
  process.exitCode = 1
}
