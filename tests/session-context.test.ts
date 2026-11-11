/**
 * What the session actually sends to the provider.
 *
 * Two facts about a conversation that are easy to lose without anything
 * failing: the configured system blocks, and the turns that came before. Both
 * were dropped — the system prompt was replaced with `[]`, and each `run()`
 * started from only the new messages — so every offline test that drove a
 * single turn stayed green while the CLI behaved as a stateless one-shot.
 */

import { test } from "node:test"
import assert from "node:assert/strict"

import { createTempWorkspace } from "./helpers/workspace.ts"
import { SessionManager } from "../src/core/session.ts"
import { FakeProvider } from "./support/fake-provider.ts"
import type { InternalMessage, SystemInstruction } from "../src/types/message.ts"

const SYSTEM: readonly SystemInstruction[] = [
  { seq: 0, text: "SYSTEM-BLOCK-SENTINEL", visibility: "MODEL" },
]

let userSeq = 1
function userMessage(text: string): InternalMessage {
  return {
    seq: userSeq++,
    uuid: `session-test-user-${userSeq}`,
    role: "USER",
    origin: "NATIVE",
    visibility: "MODEL",
    timestamp: new Date(0).toISOString(),
    content: [{ type: "text", text }],
  }
}

function sessionFor(workspaceRoot: string, provider: FakeProvider): SessionManager {
  return new SessionManager(
    {
      sessionId: "session-context",
      model: "fake",
      workingDirectory: workspaceRoot,
      profile: "ask",
      systemBlocks: SYSTEM,
      tools: [],
    },
    provider,
    new AbortController().signal,
  )
}

test("the configured system blocks reach the provider", async () => {
  const workspace = createTempWorkspace()
  try {
    const provider = new FakeProvider({ script: [{ kind: "text", text: "ok" }] })
    const session = sessionFor(workspace.root, provider)

    await session.run([userMessage("hello")], { signal: new AbortController().signal })

    assert.equal(provider.requests.length, 1)
    assert.equal(provider.requests[0]!.system.length, 1)
    assert.match(JSON.stringify(provider.requests[0]!.system), /SYSTEM-BLOCK-SENTINEL/)
  } finally {
    workspace.cleanup()
  }
})

test("a second run replays the first turn to the provider", async () => {
  const workspace = createTempWorkspace()
  try {
    const provider = new FakeProvider({
      script: [
        { kind: "text", text: "first answer" },
        { kind: "text", text: "second answer" },
      ],
    })
    const session = sessionFor(workspace.root, provider)

    await session.run([userMessage("first question")], {
      signal: new AbortController().signal,
    })
    await session.run([userMessage("second question")], {
      signal: new AbortController().signal,
    })

    assert.equal(provider.requests.length, 2)
    const second = JSON.stringify(provider.requests[1]!.messages)
    assert.match(second, /first question/)
    assert.match(second, /first answer/)
    assert.match(second, /second question/)
  } finally {
    workspace.cleanup()
  }
})
