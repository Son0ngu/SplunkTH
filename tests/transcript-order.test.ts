/**
 * Causal transcript ordering (design/MESSAGE-MODEL.md §3.1).
 *
 * THE INVARIANT, for every tool use:
 *
 *   `AssistantMessage(tool_use)` MUST precede `UserMessage(tool_result)`, and
 *   the corresponding `ToolResultBlock` MUST precede any later
 *   `AssistantMessage` produced from the provider request that consumed it.
 *
 * Canonical shape:
 *
 *   UserMessage(prompt)
 *   AssistantMessage(ToolUseBlock(id="read-1"))
 *   UserMessage(ToolResultBlock(toolUseId="read-1"))
 *   AssistantMessage(TextBlock("final answer"))
 *
 * The defect these tests exist to prevent: `SessionManager` used to commit
 * assistant turns as they streamed past (inside the event callback) and append
 * `result.toolResultMessages` only after `loop.run` resolved. The transcript
 * therefore read `assistant / assistant / tool_result` — the model's answer
 * stored ahead of the answer it answered. The wire request was always correct,
 * which is what made it easy to miss: only the persisted transcript was lying.
 *
 * These tests drive the real `SessionManager` against the scripted provider, so
 * they pin the behaviour of the code path the CLI actually runs.
 */

import { test } from "node:test"
import assert from "node:assert/strict"

import { createTempWorkspace } from "./helpers/workspace.ts"
import { SessionManager } from "../src/core/session.ts"
import { Transcript, TranscriptOrderError } from "../src/core/transcript.ts"
import { FakeProvider } from "./support/fake-provider.ts"
import { ScriptedApprovalResolver } from "../src/permissions/approval.ts"
import { builtinTools } from "../src/tools/index.ts"
import {
  firstTranscriptOrderViolation,
  isToolResultBlock,
  isToolUseBlock,
  isCausallyOrdered,
} from "../src/types/message.ts"
import type { InternalMessage, SystemInstruction } from "../src/types/message.ts"
import type { FakeTurn } from "./support/fake-provider.ts"

const SYSTEM: readonly SystemInstruction[] = [
  { seq: 0, text: "You are a test harness.", visibility: "MODEL" },
]

let userSeq = 1
function userMessage(text: string): InternalMessage {
  return {
    seq: userSeq++,
    uuid: `order-user-${userSeq}`,
    role: "USER",
    origin: "NATIVE",
    visibility: "MODEL",
    timestamp: new Date(0).toISOString(),
    content: [{ type: "text", text }],
  }
}

function sessionFor(
  workspaceRoot: string,
  script: FakeTurn[],
  options: {
    approvals?: readonly { kind: "allow-once" | "allow-session" | "deny" }[]
    profile?: "ask" | "allow-edits" | "trusted"
  } = {},
) {
  const provider = new FakeProvider({ script })
  const session = new SessionManager(
    {
      sessionId: "transcript-order-session",
      model: "fake-model",
      workingDirectory: workspaceRoot,
      profile: options.profile ?? "ask",
      systemBlocks: SYSTEM,
      tools: builtinTools(),
      maxTurns: 6,
      approvalResolver: new ScriptedApprovalResolver(
        (options.approvals ?? [{ kind: "allow-once" }]) as never,
      ),
    },
    provider,
    new AbortController().signal,
  )
  return { session, provider }
}

/**
 * T6, asserted as a PROPERTY rather than as an expected shape.
 *
 * `firstTranscriptOrderViolation` only catches a `tool_result` that appears
 * before its `tool_use`. The stronger claim this test makes is about what sits
 * BETWEEN them: nothing. In particular no assistant message — a tool_use is
 * unanswered until its result is committed, so a later assistant turn appearing
 * in that gap would mean the model was answered by a result it had not yet been
 * given. This walks the transcript and enforces the gap directly, which would
 * still hold if the ordering rule were ever relaxed.
 */
function assertNoAssistantTurnBetweenCallAndResult(
  entries: readonly InternalMessage[],
): void {
  const pending = new Set<string>()
  for (const entry of entries) {
    // Checked BEFORE this entry's blocks are applied: the question is whether
    // any call was still unanswered when this assistant turn was committed. A
    // turn that carries the result answering a call is fine — the result is in
    // the same message. A turn that carries neither the call nor its result,
    // while one is outstanding, is the defect.
    if (entry.role === "ASSISTANT" && pending.size > 0) {
      assert.fail(
        `assistant turn at seq ${entry.seq} appeared while tool call(s) ` +
          `${[...pending].join(", ")} were still unanswered`,
      )
    }
    for (const block of entry.content) {
      if (isToolUseBlock(block)) {
        pending.add(block.toolUseId)
        continue
      }
      if (!isToolResultBlock(block)) continue
      pending.delete(block.toolUseId)
    }
  }
}

/** Every T1–T6 assertion that holds for ANY transcript this suite produces. */
function assertCausal(entries: readonly InternalMessage[]): void {
  const violation = firstTranscriptOrderViolation(entries)
  assert.equal(violation, undefined, `transcript order violated: ${violation}`)
  assertNoAssistantTurnBetweenCallAndResult(entries)

  // Monotonic, gapless `seq` — assigned by the transcript, not by the caller.
  entries.forEach((entry, index) => {
    assert.equal(entry.seq, index + 1, `seq must be 1-based and gapless at index ${index}`)
  })

  // Every committed tool_result is answered exactly once.
  const results = entries.flatMap((e) => e.content).filter(isToolResultBlock)
  const ids = results.map((block) => block.toolUseId)
  assert.equal(new Set(ids).size, ids.length, "no tool call is answered twice")
}

// ── T1 ───────────────────────────────────────────────────────────────────────
test("T1 a single tool call commits user / assistant(tool_use) / user(tool_result) / assistant(text)", async () => {
  const workspace = createTempWorkspace()
  try {
    workspace.write("a.c", "alpha\n")
    const { session } = sessionFor(workspace.realRoot, [
      { kind: "tools", toolCalls: [{ name: "Read", input: { file_path: "a.c" } }] },
      { kind: "text", text: "It contains alpha." },
    ])

    // The user prompt is handed to `run`, and the loop prepends it to history —
    // so it is the first message of the causal stream and lands at seq 1.
    await session.run([userMessage("Read a.c")], { signal: new AbortController().signal })

    const entries = session.state.transcript.entries()
    assert.deepEqual(
      entries.map((entry) => entry.role),
      ["USER", "ASSISTANT", "USER", "ASSISTANT"],
    )
    assert.deepEqual(
      entries.map((entry) => entry.content.map((block) => block.type)),
      [["text"], ["tool_use"], ["tool_result"], ["text"]],
    )

    // The pairing is by id, and the result sits strictly between the call and
    // the answer that consumed it.
    const use = entries[1]?.content.find(isToolUseBlock)
    const result = entries[2]?.content.find(isToolResultBlock)
    assert.ok(use !== undefined && result !== undefined)
    assert.equal(result.toolUseId, use.toolUseId)
    assert.equal(result.isError, false)

    assertCausal(entries)
  } finally {
    workspace.cleanup()
  }
})

// ── T2 ───────────────────────────────────────────────────────────────────────
test("T2 a DENIED tool keeps the same shape, with tool_result isError=true", async () => {
  const workspace = createTempWorkspace()
  try {
    const { session, provider } = sessionFor(
      workspace.realRoot,
      [
        {
          kind: "tools",
          toolCalls: [{ name: "Write", input: { file_path: "nope.c", content: "x" } }],
        },
        { kind: "text", text: "I was not allowed to write that." },
      ],
      { approvals: [{ kind: "deny" }] },
    )

    await session.run([userMessage("Create nope.c")], { signal: new AbortController().signal })

    const entries = session.state.transcript.entries()
    assert.deepEqual(
      entries.map((entry) => entry.role),
      ["USER", "ASSISTANT", "USER", "ASSISTANT"],
    )

    const result = entries[2]?.content[0]
    assert.ok(isToolResultBlock(result as never))
    assert.equal((result as { isError: boolean }).isError, true)

    // A DENIAL is still an ANSWER. The model must receive it, or it would retry
    // the same call forever believing the tool had never run (invariant L1).
    assert.equal(provider.requests.length, 2)
    assertCausal(entries)
  } finally {
    workspace.cleanup()
  }
})

// ── T3 ───────────────────────────────────────────────────────────────────────
test("T3 two tool uses in one assistant turn keep order: results answered in call order, before the next turn", async () => {
  const workspace = createTempWorkspace()
  try {
    workspace.write("a.c", "alpha\n")
    workspace.write("b.c", "beta\n")
    const { session } = sessionFor(workspace.realRoot, [
      {
        kind: "tools",
        toolCalls: [
          { id: "multi-1", name: "Read", input: { file_path: "a.c" } },
          { id: "multi-2", name: "Read", input: { file_path: "b.c" } },
        ],
      },
      { kind: "text", text: "Both files were read." },
    ])

    await session.run([userMessage("Read both")], { signal: new AbortController().signal })

    const entries = session.state.transcript.entries()
    // The batch is ONE user message carrying both results, not two messages —
    // that is the message representation the loop builds (design §3.1).
    assert.deepEqual(
      entries.map((entry) => entry.role),
      ["USER", "ASSISTANT", "USER", "ASSISTANT"],
    )
    assert.deepEqual(
      entries.map((entry) => entry.content.map((block) => block.type)),
      [["text"], ["tool_use", "tool_use"], ["tool_result", "tool_result"], ["text"]],
    )

    // Deterministic ordering (G2): results come back in the order the tool uses
    // were declared, not in completion order.
    const uses = entries[1]?.content.filter(isToolUseBlock).map((b) => b.toolUseId)
    const results = entries[2]?.content.filter(isToolResultBlock).map((b) => b.toolUseId)
    assert.deepEqual(uses, ["multi-1", "multi-2"])
    assert.deepEqual(results, ["multi-1", "multi-2"])

    assertCausal(entries)
  } finally {
    workspace.cleanup()
  }
})

// ── T4 ───────────────────────────────────────────────────────────────────────
test("T4 a provider error after a tool result leaves the already-committed history valid", async () => {
  const workspace = createTempWorkspace()
  try {
    workspace.write("a.c", "alpha\n")
    const { session } = sessionFor(workspace.realRoot, [
      { kind: "tools", toolCalls: [{ name: "Read", input: { file_path: "a.c" } }] },
      // The second turn dies at the provider, AFTER the tool result was
      // produced. `INVALID_REQUEST` is not retryable, so it is fatal at once.
      { kind: "error", error: { kind: "INVALID_REQUEST", message: "bad request", retryable: false } },
    ])

    const result = await session.run([userMessage("Read a.c")], {
      signal: new AbortController().signal,
    })
    assert.equal(result.transition, "ERROR")

    const entries = session.state.transcript.entries()
    // The prompt, the call and its result were all genuinely produced and were
    // all sent to the provider, so they stay. Nothing partial is committed: the
    // failed turn contributed NO assistant message.
    assert.deepEqual(
      entries.map((entry) => entry.role),
      ["USER", "ASSISTANT", "USER"],
    )
    assert.deepEqual(
      entries.map((entry) => entry.content.map((block) => block.type)),
      [["text"], ["tool_use"], ["tool_result"]],
    )

    // The history is still valid — a resumed session could replay it.
    assertCausal(entries)
  } finally {
    workspace.cleanup()
  }
})

// ── T5 ───────────────────────────────────────────────────────────────────────
test("T5 every ToolResultBlock references a ToolUseBlock that precedes it", async () => {
  const workspace = createTempWorkspace()
  try {
    workspace.write("a.c", "alpha\n")
    const { session } = sessionFor(workspace.realRoot, [
      { kind: "tools", toolCalls: [{ name: "Read", input: { file_path: "a.c" } }] },
      { kind: "tools", toolCalls: [{ name: "Read", input: { file_path: "a.c" } }] },
      { kind: "text", text: "Done." },
    ])

    await session.run([userMessage("Read twice")], { signal: new AbortController().signal })

    const entries = session.state.transcript.entries()
    // Two separate turns, so `tool_use`/`tool_result` pairs appear twice — the
    // id set is what makes this a real check rather than a count.
    const seenUses: string[] = []
    let results = 0
    for (const entry of entries) {
      for (const block of entry.content) {
        if (isToolUseBlock(block)) {
          seenUses.push(block.toolUseId)
          continue
        }
        if (!isToolResultBlock(block)) continue
        results += 1
        assert.ok(
          seenUses.includes(block.toolUseId),
          `tool_result ${block.toolUseId} must reference an earlier tool_use`,
        )
      }
    }
    assert.equal(seenUses.length, 2)
    assert.equal(results, 2)
    assert.notEqual(seenUses[0], seenUses[1], "each turn mints a distinct call id")

    assertCausal(entries)
  } finally {
    workspace.cleanup()
  }
})

// ── T6 ───────────────────────────────────────────────────────────────────────
test("T6 no assistant provider turn appears between a tool_use and its required tool_result", async () => {
  const workspace = createTempWorkspace()
  try {
    workspace.write("a.c", "alpha\n")
    const { session } = sessionFor(workspace.realRoot, [
      { kind: "tools", toolCalls: [{ name: "Read", input: { file_path: "a.c" } }] },
      {
        kind: "tools",
        toolCalls: [{ name: "Read", input: { file_path: "a.c" } }],
      },
      { kind: "text", text: "Done." },
    ])

    await session.run([userMessage("Read twice")], { signal: new AbortController().signal })

    const entries = session.state.transcript.entries()
    // Four assistant turns are NOT expected — this asserts the gap property on
    // a transcript that has several call/result pairs to get wrong.
    assertNoAssistantTurnBetweenCallAndResult(entries)
    assertCausal(entries)

    // And the same property expressed the other way round: for each result, its
    // use is the nearest preceding message.
    entries.forEach((entry, index) => {
      for (const block of entry.content) {
        if (!isToolResultBlock(block)) continue
        const previous = entries[index - 1]
        const use = previous?.content.find(
          (b) => isToolUseBlock(b) && b.toolUseId === block.toolUseId,
        )
        assert.ok(use !== undefined, "the tool_use is the message immediately before its result")
      }
    })
  } finally {
    workspace.cleanup()
  }
})

// ── the invariant is ENFORCED at the commit point, not merely observed ───────
test("the transcript REFUSES a tool_result whose tool_use was never committed", () => {
  const transcript = new Transcript()
  transcript.append({
    uuid: "u1",
    role: "USER",
    origin: "NATIVE",
    visibility: "MODEL",
    timestamp: new Date(0).toISOString(),
    content: [{ type: "text", text: "hi" }],
  })

  assert.throws(
    () =>
      transcript.append({
        uuid: "u2",
        role: "USER",
        origin: "SYNTHETIC",
        visibility: "MODEL",
        timestamp: new Date(0).toISOString(),
        content: [{ type: "tool_result", toolUseId: "ghost", content: "x", isError: false }],
      }),
    (error: unknown) => {
      assert.ok(error instanceof TranscriptOrderError)
      assert.match(error.violation, /no earlier tool_use/)
      return true
    },
    "an unanswered tool_result must not be storable at all",
  )

  // The failed append left no trace — the transcript is not half-written.
  assert.equal(transcript.length, 1)
  assert.equal(transcript.nextSeq, 2)
})

test("the transcript REFUSES to answer the same tool call twice", () => {
  const transcript = new Transcript()
  const base = {
    uuid: "u",
    origin: "NATIVE" as const,
    visibility: "MODEL" as const,
    timestamp: new Date(0).toISOString(),
  }
  transcript.append({
    ...base,
    role: "ASSISTANT",
    model: "m",
    stopReason: "TOOL_USE",
    content: [{ type: "tool_use", toolUseId: "t1", name: "Read", input: {}, rawInput: "{}" }],
  })
  transcript.append({
    ...base,
    role: "USER",
    origin: "SYNTHETIC",
    content: [{ type: "tool_result", toolUseId: "t1", content: "ok", isError: false }],
  })
  assert.equal(isCausallyOrdered(transcript.entries()), true)

  assert.throws(
    () =>
      transcript.append({
        ...base,
        role: "USER",
        origin: "SYNTHETIC",
        content: [{ type: "tool_result", toolUseId: "t1", content: "ok again", isError: false }],
      }),
    TranscriptOrderError,
    "one call, one answer",
  )
})

test("the violation message names the offending id and seq, so a failure is diagnosable", () => {
  const violation = firstTranscriptOrderViolation([
    {
      seq: 7,
      uuid: "u",
      role: "USER",
      origin: "SYNTHETIC",
      visibility: "MODEL",
      timestamp: new Date(0).toISOString(),
      content: [{ type: "tool_result", toolUseId: "call_x", content: "x", isError: false }],
    },
  ])
  assert.ok(violation !== undefined)
  assert.match(violation, /call_x/)
  assert.match(violation, /seq 7/)
})
