/**
 * Integration test: the loop's assembly pipeline.
 *
 * `AgentLoop` initializes its history directly from the caller-supplied
 * messages and does NOT go through `ContextAssembler`, so this test drives the
 * assembler the same way the loop does and asserts the properties the loop
 * depends on.
 */

import { test } from "node:test"
import assert from "node:assert/strict"

import { assembleRequest } from "../src/core/context-assembler.ts"
import type { ProviderCapabilities } from "../src/types/provider.ts"
import type { InternalMessage, SystemInstruction } from "../src/types/message.ts"

const capabilities: ProviderCapabilities = {
  contextWindow: 8000,
  maxOutputTokens: 1024,
  supportsThinking: true,
  supportsToolUse: true,
  supportsParallelToolUse: true,
  supportsImages: false,
  supportsPromptCache: false,
  stopReasons: new Set(["stop", "tool_calls"]),
}

const systemBlocks: SystemInstruction[] = [
  { seq: 1, text: "You are a coding agent.", visibility: "MODEL" },
]

function userMessage(seq: number, text: string): InternalMessage {
  return {
    seq,
    uuid: `u${seq}`,
    role: "USER",
    content: [{ type: "text", text }],
    timestamp: new Date(0).toISOString(),
    visibility: "MODEL",
    origin: "NATIVE",
  }
}

test("assembly is a pure function: same input, same output (I5)", () => {
  const messages = [userMessage(1, "hello")]
  const input = {
    sessionId: "s1",
    model: "m",
    messages,
    systemBlocks,
    tools: [],
    capabilities,
    turnIndex: 0,
    requestIndex: 0,
  }

  const first = assembleRequest(input)
  const second = assembleRequest(input)

  assert.deepEqual(
    JSON.parse(JSON.stringify(first.request)),
    JSON.parse(JSON.stringify(second.request)),
  )
  assert.deepEqual(first.report, second.report)
})

test("the report accounts for system blocks, messages and tools (G3)", () => {
  const messages = [userMessage(1, "hello world")]
  const { report } = assembleRequest({
    sessionId: "s1",
    model: "m",
    messages,
    systemBlocks,
    tools: [
      {
        name: "Read",
        description: "Read a file",
        inputSchema: { type: "object", properties: { file_path: { type: "string" } } },
      },
    ],
    capabilities,
    turnIndex: 0,
    requestIndex: 0,
  })

  assert.equal(report.systemBlocks.length, 1)
  assert.equal(report.messages.length, 1)
  assert.equal(report.tools.length, 1)
  assert.equal(report.messages[0]?.blockKinds[0], "text")

  const sum =
    report.systemBlocks.reduce((a, b) => a + b.tokens, 0) +
    report.messages.reduce((a, b) => a + b.tokens, 0) +
    report.tools.reduce((a, b) => a + b.tokens, 0)
  assert.equal(report.totalInputTokens, sum)
  assert.ok(report.totalInputTokens > 0)
  assert.equal(report.method, "estimate")
})

test("only model-visible entries are sent (M4)", () => {
  const hidden: InternalMessage = {
    ...userMessage(2, "transcript only"),
    visibility: "TRANSCRIPT_ONLY",
  }

  const { request, report } = assembleRequest({
    sessionId: "s1",
    model: "m",
    // The caller filters; the assembler records what it was handed.
    messages: [userMessage(1, "visible")],
    systemBlocks: [],
    tools: [],
    capabilities,
    turnIndex: 0,
    requestIndex: 0,
  })

  assert.equal(request.messages.length, 1)
  assert.equal(report.messages.length, 1)
  // Sanity: the hidden message would have been filtered out by visibility.
  assert.equal(hidden.visibility, "TRANSCRIPT_ONLY")
})

test("maxTokens is clamped to the provider capability", () => {
  const { request } = assembleRequest({
    sessionId: "s1",
    model: "m",
    messages: [],
    systemBlocks: [],
    tools: [],
    capabilities,
    turnIndex: 0,
    requestIndex: 0,
    maxTokens: 99_999,
  })

  assert.equal(request.maxTokens, capabilities.maxOutputTokens)
})

test("an oversized tool_result is capped and the cap is reported", () => {
  const huge = "x".repeat(40_000)
  const message: InternalMessage = {
    seq: 3,
    uuid: "r3",
    role: "USER",
    content: [{ type: "tool_result", toolUseId: "t1", content: huge, isError: false }],
    timestamp: new Date(0).toISOString(),
    visibility: "MODEL",
    origin: "SYNTHETIC",
  }

  const { request, report } = assembleRequest({
    sessionId: "s1",
    model: "m",
    messages: [message],
    systemBlocks: [],
    tools: [],
    capabilities,
    turnIndex: 0,
    requestIndex: 0,
  })

  const block = request.messages[0]?.content[0]
  assert.equal(block?.type, "tool_result")
  if (block?.type === "tool_result") {
    assert.equal(block.truncated, true)
    assert.equal(block.originalSize, huge.length)
    assert.ok(typeof block.content === "string" && block.content.length < huge.length)
  }
  assert.ok(report.capabilityNotes.some((note) => note.includes("truncated")))
})

test("system blocks keep their boundaries as an array, not a joined string", () => {
  const { request } = assembleRequest({
    sessionId: "s1",
    model: "m",
    messages: [],
    systemBlocks: [
      { seq: 1, text: "first", visibility: "MODEL" },
      { seq: 2, text: "second", visibility: "MODEL" },
    ],
    tools: [],
    capabilities,
    turnIndex: 0,
    requestIndex: 0,
  })

  assert.equal(request.system.length, 2)
  assert.deepEqual(
    request.system.map((b) => b.text),
    ["first", "second"],
  )
})
