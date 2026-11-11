/**
 * DeepSeek adapter tests — offline, against an injected `fetch`.
 *
 * The adapter is the boundary where the harness's types become someone else's
 * JSON, so it is worth testing precisely: a wire field renamed upstream must
 * fail here rather than silently in production.
 *
 * Invariant I1 is also asserted structurally: no wire type may appear in the
 * module's exports, and nothing outside the adapter may import a `Wire*` shape.
 */

import { test } from "node:test"
import assert from "node:assert/strict"
import { readFileSync, readdirSync } from "node:fs"
import { dirname, resolve } from "node:path"
import { fileURLToPath } from "node:url"

import { DeepSeekProvider, deepSeekOptionsFromEnv } from "../src/providers/deepseek.ts"
import { createProvider } from "../src/providers/index.ts"
import type { ProviderEvent, ProviderRequest } from "../src/types/provider.ts"
import type { InternalMessage } from "../src/types/message.ts"

const ADAPTER_PATH = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "../src/providers/deepseek.ts",
)

/** Build a streaming Response from raw SSE lines. */
function sseResponse(lines: readonly string[]): Response {
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      const encoder = new TextEncoder()
      for (const line of lines) controller.enqueue(encoder.encode(`${line}\n`))
      controller.close()
    },
  })
  return new Response(body, { status: 200, headers: { "content-type": "text/event-stream" } })
}

function chunk(delta: Record<string, unknown>, extra: Record<string, unknown> = {}): string {
  return `data: ${JSON.stringify({ id: "c1", choices: [{ index: 0, delta, ...extra }] })}`
}

function request(overrides: Partial<ProviderRequest> = {}): ProviderRequest {
  return {
    model: "deepseek-v4-pro",
    messages: [userMessage("hello")],
    system: [{ seq: 0, text: "be helpful", visibility: "MODEL" }],
    tools: [],
    maxTokens: 1024,
    metadata: { purpose: "conversation", sessionId: "s", turnIndex: 0 },
    ...overrides,
  } as ProviderRequest
}

function userMessage(text: string): InternalMessage {
  return {
    seq: 1,
    uuid: "u1",
    role: "USER",
    origin: "NATIVE",
    visibility: "MODEL",
    timestamp: new Date(0).toISOString(),
    content: [{ type: "text", text }],
  }
}

async function collect(
  provider: DeepSeekProvider,
  req: ProviderRequest,
  signal = new AbortController().signal,
): Promise<ProviderEvent[]> {
  const events: ProviderEvent[] = []
  for await (const event of provider.stream(req, signal)) events.push(event)
  return events
}

test("a text stream yields deltas and a final message with END_TURN", async () => {
  const seen: { url: string; init: RequestInit }[] = []
  const provider = new DeepSeekProvider({
    apiKey: "test-key-not-real",
    fetchImpl: (async (url: string, init: RequestInit) => {
      seen.push({ url, init })
      return sseResponse([
        chunk({ role: "assistant", content: "" }),
        chunk({ content: "Hello" }),
        chunk({ content: " world" }),
        chunk({}, { finish_reason: "stop" }),
        "data: [DONE]",
      ])
    }) as unknown as typeof fetch,
  })

  const events = await collect(provider, request())
  const deltas = events.filter((e) => e.kind === "text_delta")
  assert.deepEqual(
    deltas.map((e) => (e.kind === "text_delta" ? e.text : "")),
    ["Hello", " world"],
    "text arrives as separate deltas, not one lump",
  )

  const complete = events.at(-1)
  assert.equal(complete?.kind, "message_complete")
  if (complete?.kind === "message_complete") {
    assert.equal(complete.message.stopReason, "END_TURN")
    assert.deepEqual(complete.message.content, [{ type: "text", text: "Hello world" }])
  }

  // The key went in the header, never the URL.
  assert.equal(seen[0]?.url, "https://api.deepseek.com/chat/completions")
  assert.ok(!seen[0]?.url.includes("test-key"))
  const headers = seen[0]?.init.headers as Record<string, string>
  assert.equal(headers.authorization, "Bearer test-key-not-real")
})

test("a streaming tool call is reassembled from index-carrying argument fragments", async () => {
  const provider = new DeepSeekProvider({
    apiKey: "k",
    fetchImpl: (async () =>
      sseResponse([
        chunk({
          tool_calls: [
            { index: 0, id: "call_abc", type: "function", function: { name: "Read", arguments: "" } },
          ],
        }),
        chunk({ tool_calls: [{ index: 0, function: { arguments: '{"file_' } }] }),
        chunk({ tool_calls: [{ index: 0, function: { arguments: 'path":"a.c"}' } }] }),
        chunk({}, { finish_reason: "tool_calls" }),
        "data: [DONE]",
      ])) as unknown as typeof fetch,
  })

  const events = await collect(provider, request())
  const starts = events.filter((e) => e.kind === "tool_use_start")
  assert.equal(starts.length, 1, "one start event per tool call, not one per fragment")

  const done = events.find((e) => e.kind === "tool_use_complete")
  assert.equal(done?.kind, "tool_use_complete")
  if (done?.kind === "tool_use_complete") {
    assert.equal(done.id, "call_abc")
    assert.deepEqual(done.input, { file_path: "a.c" }, "fragments joined then parsed")
  }

  const complete = events.at(-1)
  if (complete?.kind === "message_complete") {
    assert.equal(complete.message.stopReason, "TOOL_USE")
    const toolUse = complete.message.content.find((b) => b.type === "tool_use")
    assert.ok(toolUse !== undefined, "the tool_use is in the assembled message")
  }
})

test("parallel tool calls are kept apart by index and in order", async () => {
  const provider = new DeepSeekProvider({
    apiKey: "k",
    fetchImpl: (async () =>
      sseResponse([
        chunk({
          tool_calls: [
            { index: 1, id: "second", type: "function", function: { name: "Read", arguments: "{}" } },
            { index: 0, id: "first", type: "function", function: { name: "Glob", arguments: "{}" } },
          ],
        }),
        chunk({}, { finish_reason: "tool_calls" }),
        "data: [DONE]",
      ])) as unknown as typeof fetch,
  })

  const events = await collect(provider, request())
  const ids = events
    .filter((e) => e.kind === "tool_use_start")
    .map((e) => (e.kind === "tool_use_start" ? e.id : ""))
  assert.deepEqual(ids, ["second", "first"], "arrival order is preserved verbatim")
})

test("unparseable tool arguments become a retryable error, not a bogus call", async () => {
  const provider = new DeepSeekProvider({
    apiKey: "k",
    fetchImpl: (async () =>
      sseResponse([
        chunk({
          tool_calls: [
            { index: 0, id: "c", type: "function", function: { name: "Read", arguments: "{not json" } },
          ],
        }),
        chunk({}, { finish_reason: "tool_calls" }),
        "data: [DONE]",
      ])) as unknown as typeof fetch,
  })

  const events = await collect(provider, request())
  const error = events.find((e) => e.kind === "provider_error")
  assert.equal(error?.kind, "provider_error")
  if (error?.kind === "provider_error") {
    assert.equal(error.error.kind, "SERVER_ERROR")
    assert.equal(error.error.retryable, true)
  }
  assert.ok(
    !events.some((e) => e.kind === "tool_use_complete"),
    "no tool call is emitted with invented input",
  )
})

test("an HTTP error maps onto the harness's error vocabulary, never echoing the key", async () => {
  const cases: readonly [number, string][] = [
    [401, "AUTH"],
    [402, "BILLING"],
    [429, "RATE_LIMITED"],
    [400, "INVALID_REQUEST"],
    [404, "MODEL_NOT_FOUND"],
    [500, "SERVER_ERROR"],
  ]

  for (const [status, expected] of cases) {
    const provider = new DeepSeekProvider({
      apiKey: "super-secret-key",
      fetchImpl: (async () =>
        new Response(`upstream said no (status ${status})`, { status })) as unknown as typeof fetch,
    })
    const events = await collect(provider, request())
    const error = events.find((e) => e.kind === "provider_error")
    assert.equal(error?.kind, "provider_error", `status ${status} produced no error event`)
    if (error?.kind === "provider_error") {
      assert.equal(error.error.kind, expected, `status ${status} mapped wrongly`)
      assert.ok(
        !error.error.message.includes("super-secret-key"),
        "the API key must never appear in an error message",
      )
    }
  }
})

test("the request body matches the documented contract", async () => {
  let body: Record<string, unknown> = {}
  const provider = new DeepSeekProvider({
    apiKey: "k",
    fetchImpl: (async (_url: string, init: RequestInit) => {
      body = JSON.parse(String(init.body)) as Record<string, unknown>
      return sseResponse([chunk({ content: "x" }), chunk({}, { finish_reason: "stop" }), "data: [DONE]"])
    }) as unknown as typeof fetch,
  })

  await collect(
    provider,
    request({
      tools: [
        {
          name: "Read",
          description: "read a file",
          inputSchema: { type: "object", properties: { file_path: { type: "string" } } },
        },
      ],
    }),
  )

  assert.equal(body.model, "deepseek-v4-pro")
  assert.equal(body.stream, true)
  assert.deepEqual(
    body.stream_options,
    { include_usage: true },
    "include_usage must accompany stream: true or the API returns 400",
  )
  assert.equal(body.max_tokens, 1024)

  const messages = body.messages as { role: string; content: string }[]
  assert.equal(messages[0]?.role, "system")
  assert.equal(messages[1]?.role, "user")

  const tools = body.tools as { type: string; function: { name: string } }[]
  assert.equal(tools[0]?.type, "function")
  assert.equal(tools[0]?.function.name, "Read")
  assert.equal(body.tool_choice, "auto")
})

test("usage is read from the documented field names", async () => {
  const provider = new DeepSeekProvider({
    apiKey: "k",
    fetchImpl: (async () =>
      sseResponse([
        chunk({ content: "hi" }),
        `data: ${JSON.stringify({
          id: "c1",
          choices: [{ index: 0, delta: {}, finish_reason: "stop" }],
          usage: {
            prompt_tokens: 11,
            completion_tokens: 7,
            prompt_cache_hit_tokens: 3,
            prompt_cache_miss_tokens: 8,
            completion_tokens_details: { reasoning_tokens: 2 },
          },
        })}`,
        "data: [DONE]",
      ])) as unknown as typeof fetch,
  })

  const events = await collect(provider, request())
  const usage = events.find((e) => e.kind === "usage")
  assert.equal(usage?.kind, "usage")
  if (usage?.kind === "usage") {
    assert.equal(usage.usage.inputTokens, 11)
    assert.equal(usage.usage.outputTokens, 7)
    assert.equal(usage.usage.cacheReadTokens, 3)
    assert.equal(usage.usage.cacheWriteTokens, 8)
    assert.equal(usage.usage.reasoningTokens, 2)
  }
})

test("thinking content is emitted separately from answer text", async () => {
  const provider = new DeepSeekProvider({
    apiKey: "k",
    fetchImpl: (async () =>
      sseResponse([
        chunk({ reasoning_content: "let me think" }),
        chunk({ content: "the answer" }),
        chunk({}, { finish_reason: "stop" }),
        "data: [DONE]",
      ])) as unknown as typeof fetch,
  })

  const events = await collect(provider, request())
  assert.equal(events.filter((e) => e.kind === "thinking_delta").length, 1)
  assert.equal(events.filter((e) => e.kind === "text_delta").length, 1)

  const complete = events.at(-1)
  if (complete?.kind === "message_complete") {
    assert.deepEqual(complete.message.content, [
      { type: "thinking", text: "let me think" },
      { type: "text", text: "the answer" },
    ])
  }
})

test("an aborted request reports ABORTED and is not retryable", async () => {
  const controller = new AbortController()
  const provider = new DeepSeekProvider({
    apiKey: "k",
    fetchImpl: (async () => {
      controller.abort()
      throw new Error("aborted")
    }) as unknown as typeof fetch,
  })

  const events = await collect(provider, request(), controller.signal)
  const error = events.find((e) => e.kind === "provider_error")
  if (error?.kind === "provider_error") {
    assert.equal(error.error.kind, "ABORTED")
    assert.equal(error.error.retryable, false)
  } else {
    assert.fail("expected a provider_error for an aborted request")
  }
})

test("a non-JSON stream chunk is a retryable server error, not a crash", async () => {
  const provider = new DeepSeekProvider({
    apiKey: "k",
    fetchImpl: (async () =>
      sseResponse(["data: {this is not json", "data: [DONE]"])) as unknown as typeof fetch,
  })

  const events = await collect(provider, request())
  const error = events.find((e) => e.kind === "provider_error")
  if (error?.kind === "provider_error") {
    assert.equal(error.error.retryable, true)
  } else {
    assert.fail("expected a provider_error for a malformed chunk")
  }
})

test("no wire type escapes the adapter module (invariant I1)", () => {
  const source = readFileSync(ADAPTER_PATH, "utf8")

  // 1. The Wire* interfaces are declared here and exported nowhere.
  const exports = [...source.matchAll(/^export\s+(?:interface|type|class)\s+(\w+)/gm)].map(
    (m) => m[1],
  )
  for (const name of exports) {
    assert.ok(
      name !== undefined && !name.startsWith("Wire"),
      `"${String(name)}" must not be exported: wire types stay private to the adapter`,
    )
  }
  assert.ok(source.includes("interface WireChunk"), "sanity: the wire types live in this module")

  // 2. Nothing ELSE in the repo may mention a Wire* shape, or the boundary is
  //    decorative. Read every other source file and look.
  const srcRoot = resolve(dirname(fileURLToPath(import.meta.url)), "../src")
  const offenders: string[] = []
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = resolve(dir, entry.name)
      if (entry.isDirectory()) {
        walk(full)
        continue
      }
      if (!entry.name.endsWith(".ts")) continue
      if (full === ADAPTER_PATH) continue
      const text = readFileSync(full, "utf8")
      for (const match of text.matchAll(/\bWire[A-Z]\w*/g)) {
        offenders.push(`${full.replace(srcRoot, "src")}: ${match[0]}`)
      }
    }
  }
  walk(srcRoot)
  assert.deepEqual(offenders, [], `wire types leaked outside the adapter:\n${offenders.join("\n")}`)
})

test("a missing API key names the variable and never a value", () => {
  const { options, missing } = deepSeekOptionsFromEnv({})
  assert.deepEqual(missing, ["DEEPSEEK_API_KEY"])
  assert.equal(options.apiKey, "")

  const configured = deepSeekOptionsFromEnv({
    DEEPSEEK_API_KEY: "present",
    DEEPSEEK_MODEL: "deepseek-flash",
    DEEPSEEK_BASE_URL: "https://example.test",
  })
  assert.deepEqual(configured.missing, [])
  assert.equal(configured.options.model, "deepseek-flash")
  assert.equal(configured.options.baseUrl, "https://example.test")
})

test("createProvider refuses deepseek without a key, and its message is safe", () => {
  assert.throws(
    () => createProvider({ id: "deepseek", env: {} }),
    (error: Error) => {
      assert.match(error.message, /DEEPSEEK_API_KEY/)
      assert.ok(!error.message.includes("sk-"), "the error must not carry a key")
      return true
    },
  )

  assert.throws(() => createProvider({ id: "nope", env: {} }), /unknown provider/)
})
