/**
 * The deterministic multi-turn lifecycle test — the harness's central claim.
 *
 * This is the one test that exercises every layer TOGETHER, offline:
 *
 *   FakeProvider → AgentLoop → ToolRuntime → PermissionCoordinator → Read
 *       → tool_result → back into the NEXT provider request → final answer
 *
 * It is deterministic by construction (invariant P2): the provider is scripted,
 * the approval resolver is scripted, and there is no clock, no network, and no
 * filesystem beyond the temp workspace.
 *
 * Two assertions here are the ones the design leans on hardest:
 *
 *   - **The tool_result actually reaches the SECOND provider request.** It is
 *     not enough for the loop to produce a result; the next request must carry
 *     it, or the model is answering blind (design/MESSAGE-MODEL.md §3.1).
 *   - **The loop returns a final answer** rather than dangling on the tool call
 *     (invariant L1).
 */

import { test } from "node:test"
import assert from "node:assert/strict"
import { statSync } from "node:fs"

import { createTempWorkspace } from "./helpers/workspace.ts"
import { SessionManager } from "../src/core/session.ts"
import { FakeProvider } from "./support/fake-provider.ts"
import { ScriptedApprovalResolver } from "../src/permissions/approval.ts"
import { builtinTools } from "../src/tools/index.ts"
import {
  firstTranscriptOrderViolation,
  isToolResultBlock,
  isToolUseBlock,
  toolResultText,
} from "../src/types/message.ts"
import type { AgentEvent } from "../src/types/events.ts"
import type { InternalMessage, SystemInstruction } from "../src/types/message.ts"

const SYSTEM: readonly SystemInstruction[] = [
  { seq: 0, text: "You are a test harness. Use tools when asked.", visibility: "MODEL", cacheHint: { scope: "session" } },
]

/**
 * A user turn as the CLI would hand it to `SessionManager`. `seq` is a
 * placeholder — the transcript assigns the real one when it commits.
 */
let userSeq = 1
function userMessage(text: string): InternalMessage {
  return {
    seq: userSeq++,
    uuid: `test-user-${userSeq}`,
    role: "USER",
    origin: "NATIVE",
    visibility: "MODEL",
    timestamp: new Date(0).toISOString(),
    content: [{ type: "text", text }],
  }
}

function sessionFor(
  workspaceRoot: string,
  provider: FakeProvider,
  options: {
    approvals?: readonly { kind: "allow-once" | "allow-session" | "deny" }[]
    profile?: "ask" | "allow-edits" | "trusted"
    maxTurns?: number
  } = {},
) {
  return new SessionManager(
    {
      sessionId: "multi-turn-session",
      model: "fake-model",
      workingDirectory: workspaceRoot,
      profile: options.profile ?? "ask",
      systemBlocks: SYSTEM,
      tools: builtinTools(),
      maxTurns: options.maxTurns ?? 6,
      approvalResolver: new ScriptedApprovalResolver(
        (options.approvals ?? [{ kind: "allow-once" }]) as never,
      ),
    },
    provider,
    new AbortController().signal,
  )
}

test("a tool_use round trip: Read executes, its result reaches the next request, loop finishes", async () => {
  const workspace = createTempWorkspace()
  try {
    workspace.write("target.c", "int answer(void) { return 42; }\n")

    const provider = new FakeProvider({
      script: [
        {
          kind: "tools",
          text: "Let me look at that file.",
          toolCalls: [{ id: "call_1", name: "Read", input: { file_path: "target.c" } }],
          usage: { inputTokens: 100, outputTokens: 20 },
        },
        {
          kind: "text",
          text: "The file returns 42.",
          usage: { inputTokens: 140, outputTokens: 10 },
        },
      ],
    })

    const session = sessionFor(workspace.realRoot, provider)
    const events: AgentEvent[] = []

    const result = await session.run(
      [userMessage("What does target.c return?")],
      { signal: new AbortController().signal, onEvent: (event) => events.push(event) },
    )

    // ── the loop reached a final answer, not a dangling tool call (L1) ──────
    assert.equal(result.transition, "COMPLETE")
    assert.equal(result.turnCount, 1, "exactly one tool_use turn occurred")

    // ── there really were two provider requests ─────────────────────────────
    assert.equal(provider.streamCallCount, 2, "one request before the tool, one after")
    assert.equal(provider.requests.length, 2)

    // ── the tool_result is IN the second request (the central assertion) ────
    const second = provider.requests[1]
    assert.ok(second !== undefined)
    const secondBlocks = second.messages.flatMap((message) => [...message.content])

    const toolUses = secondBlocks.filter(isToolUseBlock)
    const toolResults = secondBlocks.filter(isToolResultBlock)

    assert.equal(toolUses.length, 1, "the assistant's tool_use is echoed back")
    assert.equal(toolResults.length, 1, "exactly one tool_result accompanies it")
    assert.equal(
      toolResults[0]?.toolUseId,
      toolUses[0]?.toolUseId,
      "the result is paired to the call by id",
    )
    assert.equal(toolResults[0]?.isError, false)

    // The content is the REAL file content, read off the real filesystem —
    // proof the whole tool stack ran rather than a stub returning a fixture.
    const text = toolResultText(toolResults[0] as never)
    assert.match(text, /return 42/, "the result carries the file's actual contents")
    assert.match(text, /target\.c/, "and identifies the file it came from")

    // ── the final answer is the model's second turn ─────────────────────────
    assert.equal(result.assistantMessages.length, 2)
    assert.deepEqual(
      result.assistantMessages[1]?.content,
      [{ type: "text", text: "The file returns 42." }],
    )

    // ── usage ACCUMULATES across both requests and is never reset (L6) ──────
    assert.equal(result.usage.inputTokens, 240)
    assert.equal(result.usage.outputTokens, 30)
    assert.equal(result.usage.requestCount, 2)

    // ── the committed transcript is CAUSALLY ordered (T1) ───────────────────
    // The loop never writes here; `SessionManager` commits at its boundary from
    // the loop's causal commit stream. The order below is the whole point of
    // that design: the prompt the run was given, then the assistant's tool_use,
    // then the tool_result message, then the assistant turn that was generated
    // from it. A `tool_result` landing after the answer it produced would mean
    // the model answered a question it had not yet been given the answer to.
    const entries = session.state.transcript.entries()
    assert.deepEqual(
      entries.map((entry) => entry.role),
      ["USER", "ASSISTANT", "USER", "ASSISTANT"],
    )
    assert.deepEqual(
      entries.map((entry) => entry.content.map((block) => block.type)),
      [["text"], ["text", "tool_use"], ["tool_result"], ["text"]],
    )
    // The invariant itself, asserted as a property rather than as a shape, so it
    // holds for every transcript this suite produces, not just this one.
    assert.equal(
      firstTranscriptOrderViolation(entries),
      undefined,
      "the committed transcript satisfies the causal ordering invariant",
    )

    // The committed tool_result is the one paired with the call, and it is not
    // marked as an error. It sits BETWEEN the call and the answer.
    const committedResult = entries[2]?.content[0]
    assert.ok(isToolResultBlock(committedResult as never))
    assert.equal((committedResult as { toolUseId: string }).toolUseId, "call_1")
    const committedUse = entries[1]?.content.find(isToolUseBlock)
    assert.ok(committedUse !== undefined, "the assistant's tool_use is committed")
    assert.equal(committedUse.toolUseId, "call_1")

    // Sequence numbers are monotonic and assigned by the transcript, not by the
    // caller (the loop's messages carry no meaningful `seq`).
    assert.deepEqual(
      entries.map((entry) => entry.seq),
      [1, 2, 3, 4],
    )
  } finally {
    workspace.cleanup()
  }
})

test("a DENIED tool still closes the pairing, and the loop keeps going (T4/L1)", async () => {
  const workspace = createTempWorkspace()
  try {
    const provider = new FakeProvider({
      script: [
        {
          kind: "tools",
          toolCalls: [
            { id: "call_denied", name: "Write", input: { file_path: "new.c", content: "x" } },
          ],
        },
        { kind: "text", text: "I could not write that file." },
      ],
    })

    // The user says NO to the Write prompt.
    const session = sessionFor(workspace.realRoot, provider, { approvals: [{ kind: "deny" }] })

    const result = await session.run(
      [userMessage("Create new.c")],
      { signal: new AbortController().signal },
    )

    // The denial is reported as a tool_result with isError, never as a crash
    // and never as a missing block.
    const second = provider.requests[1]
    assert.ok(second !== undefined)
    const results = second.messages.flatMap((m) => [...m.content]).filter(isToolResultBlock)

    assert.equal(results.length, 1, "a denied call still yields exactly one tool_result")
    assert.equal(results[0]?.toolUseId, "call_denied")
    assert.equal(results[0]?.isError, true)
    assert.match(toolResultText(results[0] as never), /denied/i)

    // The model gets to react to the denial and finishes the turn.
    assert.equal(result.transition, "COMPLETE")
    assert.equal(result.assistantMessages.length, 2)

    // And nothing was written — the denial was real, not cosmetic.
    assert.equal(workspace.path("new.c") && fileExists(workspace.path("new.c")), false)
  } finally {
    workspace.cleanup()
  }
})

test("the loop is deterministic: the same script yields identical requests", async () => {
  const workspace = createTempWorkspace()
  try {
    workspace.write("a.c", "alpha\n")

    const build = () =>
      new FakeProvider({
        script: [
          { kind: "tools", toolCalls: [{ name: "Read", input: { file_path: "a.c" } }] },
          { kind: "text", text: "done" },
        ],
      })

    const runOnce = async () => {
      const provider = build()
      const session = sessionFor(workspace.realRoot, provider)
      await session.run([userMessage("read a.c")], { signal: new AbortController().signal })
      return JSON.stringify(provider.requests)
    }

    // The comparison is on the wire content the provider saw. `seq`/`uuid` are
    // transcript-assigned identity, not wire content, so they are normalised
    // away — the point of P2 is that no clock, socket or RNG reaches the request.
    const normalize = (json: string) => json.replace(/"(seq|uuid|timestamp)":[^,}]*/g, '"$1":null')

    const first = normalize(await runOnce())
    const second = normalize(await runOnce())
    assert.equal(first, second, "invariant P2: no ambient nondeterminism")
  } finally {
    workspace.cleanup()
  }
})

test("maxTurns stops the loop but leaves it in a reportable state (L7)", async () => {
  const workspace = createTempWorkspace()
  try {
    workspace.write("a.c", "alpha\n")

    // A script that would tool-call forever; without a cap it never ends.
    const provider = new FakeProvider({
      script: [
        { kind: "tools", toolCalls: [{ name: "Read", input: { file_path: "a.c" } }] },
      ],
    })

    const session = sessionFor(workspace.realRoot, provider, { maxTurns: 2 })
    const result = await session.run(
      [userMessage("loop")],
      { signal: new AbortController().signal },
    )

    assert.equal(result.turnCount, 2, "the cap was honoured")
    // Hitting the cap is a CLEAN stop, not an error: the loop stopped while the
    // model still wanted to call tools, and says so via `reason` (L7).
    assert.equal(result.transition, "COMPLETE")
    assert.equal(result.reason, "max_turns")
    assert.equal(provider.streamCallCount, 2, "no third request was issued")
  } finally {
    workspace.cleanup()
  }
})

/** Local, so the test does not pull `node:fs` in for a single call. */
function fileExists(path: string): boolean {
  try {
    return statSync(path).isFile()
  } catch {
    return false
  }
}
