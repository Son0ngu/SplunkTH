/**
 * `ToolRuntime` tests — the invariants that keep the tool_use/tool_result pairing
 * intact (design/TOOLS.md §8, design/MESSAGE-MODEL.md §3.1).
 *
 * T1/T3/T4 are the ones that matter: a dangling pair is unreconstructable state,
 * so the runtime must produce exactly one result per call no matter what happens.
 */

import { test } from "node:test"
import assert from "node:assert/strict"
import { existsSync, readFileSync } from "node:fs"

import { createTempWorkspace } from "./helpers/workspace.ts"
import { ToolRuntime } from "../src/core/tool-runtime.ts"
import { FileState } from "../src/core/file-state.ts"
import { createPermissionCoordinator } from "../src/permissions/coordinator.ts"
import { compileProfile, getProfile } from "../src/permissions/profiles.ts"
import { defaultHardConstraints } from "../src/permissions/constraints.ts"
import { DenyAllApprovalResolver, ScriptedApprovalResolver } from "../src/permissions/approval.ts"
import { builtinTools } from "../src/tools/index.ts"
import { readRegisteredTool } from "../src/tools/read.ts"
import type { ToolUseBlock } from "../src/types/message.ts"
import type { PermissionPreparationContext } from "../src/types/permission.ts"
import type { RegisteredTool } from "../src/types/tools.ts"
import type { ToolContext } from "../src/types/tools.ts"

function makeContext(workspaceRoot: string, workingDirectory: string): PermissionPreparationContext {
  return {
    workingDirectory,
    workspaceRootRealPath: workspaceRoot,
    sessionId: "test-session",
    toolOrigin: "harness",
    signal: new AbortController().signal,
    rules: compileProfile(getProfile("ask"), [], { workspaceRootRealPath: workspaceRoot }),
    hardConstraints: defaultHardConstraints(),
  }
}

function makeToolContext(workingDirectory: string, signal: AbortSignal): ToolContext {
  return {
    sessionId: "test-session",
    workingDirectory,
    signal,
    permissionState: { profile: "ask", rules: [] },
    emit: () => {},
    fileState: new FileState(),
  }
}

function toolUse(id: string, name: string, input: unknown): ToolUseBlock {
  return {
    type: "tool_use",
    toolUseId: id,
    name,
    input: input as ToolUseBlock["input"],
  }
}

function registryOf(tools: readonly RegisteredTool[]) {
  const map = new Map(tools.map((tool) => [tool.descriptor.name, tool]))
  return (name: string) => map.get(name)
}

test("every tool_use yields exactly one result, in the original order (T1/T4/G2)", async () => {
  const workspace = createTempWorkspace()
  try {
    workspace.write("a.c", "alpha\n")
    workspace.write("b.c", "bravo\n")

    const runtime = new ToolRuntime({
      coordinator: createPermissionCoordinator(),
      approvalResolver: new DenyAllApprovalResolver(),
      preparationContext: makeContext(workspace.realRoot, workspace.root),
    })

    const uses = [
      toolUse("t1", "Read", { file_path: "a.c" }),
      toolUse("t2", "Read", { file_path: "b.c" }),
      toolUse("t3", "Read", { file_path: "missing.c" }),
    ]

    const results = await runtime.executeAll(
      uses,
      makeToolContext(workspace.root, new AbortController().signal),
      registryOf(builtinTools()),
    )

    assert.equal(results.length, 3)
    assert.deepEqual(
      results.map((r) => r.toolUseId),
      ["t1", "t2", "t3"],
      "results must follow the original tool_use order",
    )
    assert.equal(results[0]?.isError, false)
    assert.equal(results[1]?.isError, false)
    assert.equal(results[2]?.isError, true, "a missing file is an error result, not a crash")
  } finally {
    workspace.cleanup()
  }
})

test("a DENIED call still produces a ToolResultBlock with isError (T4)", async () => {
  const workspace = createTempWorkspace()
  try {
    const runtime = new ToolRuntime({
      coordinator: createPermissionCoordinator(),
      // The "deny-prompts" posture: nothing is ever approved.
      approvalResolver: new DenyAllApprovalResolver(),
      preparationContext: {
        ...makeContext(workspace.realRoot, workspace.root),
        rules: compileProfile(getProfile("deny-prompts"), [], {
          workspaceRootRealPath: workspace.realRoot,
        }),
      },
    })

    const results = await runtime.executeAll(
      [toolUse("t1", "Write", { file_path: "new.c", content: "x" })],
      makeToolContext(workspace.root, new AbortController().signal),
      registryOf(builtinTools()),
    )

    assert.equal(results.length, 1)
    assert.equal(results[0]?.toolUseId, "t1")
    assert.equal(results[0]?.isError, true)
    assert.match(String(results[0]?.content), /denied/)
  } finally {
    workspace.cleanup()
  }
})

test("an unknown tool produces an error result rather than throwing", async () => {
  const workspace = createTempWorkspace()
  try {
    const runtime = new ToolRuntime({
      coordinator: createPermissionCoordinator(),
      approvalResolver: new DenyAllApprovalResolver(),
      preparationContext: makeContext(workspace.realRoot, workspace.root),
    })

    const results = await runtime.executeAll(
      [toolUse("t1", "NoSuchTool", {})],
      makeToolContext(workspace.root, new AbortController().signal),
      registryOf(builtinTools()),
    )

    assert.equal(results.length, 1)
    assert.equal(results[0]?.isError, true)
    assert.match(String(results[0]?.content), /unknown or disabled tool/)
  } finally {
    workspace.cleanup()
  }
})

test("a tool that throws is converted into a result, never propagated (T3)", async () => {
  const workspace = createTempWorkspace()
  try {
    const exploding: RegisteredTool = {
      descriptor: {
        name: "Explode",
        description: "always throws",
        inputSchema: { type: "object" },
        isReadOnly: () => true,
        isConcurrencySafe: () => true,
        isEnabled: () => true,
        validateInput: (input: unknown) => ({ ok: true, value: input as never }),
        execute: async () => {
          throw new Error("boom")
        },
      },
      permission: {
        // A read-only declaration, so the trusted hint allows it without a prompt.
        deriveFacts: async () => ({
          toolName: "Explode",
          readOnly: true,
          resources: [{ kind: "filesystem", operation: "read", requestedPath: "." }],
        }),
        permissionHint: () => ({ requiresPermission: false, reason: "test tool" }),
      },
    }

    const runtime = new ToolRuntime({
      coordinator: createPermissionCoordinator(),
      approvalResolver: new DenyAllApprovalResolver(),
      preparationContext: makeContext(workspace.realRoot, workspace.root),
    })

    const results = await runtime.executeAll(
      [toolUse("t1", "Explode", {})],
      makeToolContext(workspace.root, new AbortController().signal),
      registryOf([exploding]),
    )

    assert.equal(results.length, 1)
    assert.equal(results[0]?.isError, true)
    assert.match(String(results[0]?.content), /tool crashed: boom/)
  } finally {
    workspace.cleanup()
  }
})

test("execute receives the EXACT validated input that was evaluated (T9)", async () => {
  const workspace = createTempWorkspace()
  try {
    const prepared = await createPermissionCoordinator().prepare(
      readRegisteredTool,
      { file_path: "a.c" } as never,
      makeContext(workspace.realRoot, workspace.root),
    )

    // The object is frozen, so a tool cannot rewrite it into something else
    // after authorization — AUTHORIZED INPUT == EXECUTED INPUT.
    assert.ok(Object.isFrozen(prepared.validatedInput))
  } finally {
    workspace.cleanup()
  }
})

test("durable prepare suspends ASK without executing and binds approval to a digest", async () => {
  const workspace = createTempWorkspace()
  try {
    const runtime = new ToolRuntime({
      coordinator: createPermissionCoordinator(),
      approvalResolver: new DenyAllApprovalResolver(),
      preparationContext: makeContext(workspace.realRoot, workspace.root),
    })
    const use = toolUse("t-durable", "Write", { file_path: "durable.txt", content: "approved\n" })
    const prepared = await runtime.prepare(use, registryOf(builtinTools()))
    assert.equal(prepared.kind, "approval-required")
    assert.equal(existsSync(workspace.path("durable.txt")), false, "prepare must never execute the tool")
    if (prepared.kind !== "approval-required") return

    const refused = await runtime.executePrepared(
      prepared,
      makeToolContext(workspace.root, new AbortController().signal),
      { kind: "allow-once", requestDigest: "wrong-digest" },
    )
    assert.equal(refused.isError, true)
    assert.equal(existsSync(workspace.path("durable.txt")), false)

    const executed = await runtime.executePrepared(
      prepared,
      makeToolContext(workspace.root, new AbortController().signal),
      { kind: "allow-once", requestDigest: prepared.requestDigest },
    )
    assert.equal(executed.isError, false)
    assert.equal(readFileSync(workspace.path("durable.txt"), "utf8"), "approved\n")
  } finally {
    workspace.cleanup()
  }
})

test("a concurrency-unsafe tool acts as a barrier that splits the batch", async () => {
  const workspace = createTempWorkspace()
  try {
    workspace.write("a.c", "alpha\n")

    const runtime = new ToolRuntime({
      coordinator: createPermissionCoordinator(),
      // Write is ASK under the "ask" profile; answer yes so it actually runs.
      approvalResolver: new ScriptedApprovalResolver([
        { kind: "allow-once" },
        { kind: "allow-once" },
      ]),
      preparationContext: makeContext(workspace.realRoot, workspace.root),
    })

    const uses = [
      toolUse("t1", "Read", { file_path: "a.c" }), // concurrency-safe
      toolUse("t2", "Write", { file_path: "b.c", content: "bravo\n" }), // barrier
      toolUse("t3", "Read", { file_path: "a.c" }), // concurrency-safe
    ]

    const results = await runtime.executeAll(
      uses,
      makeToolContext(workspace.root, new AbortController().signal),
      registryOf(builtinTools()),
    )

    assert.deepEqual(
      results.map((r) => r.toolUseId),
      ["t1", "t2", "t3"],
      "ordering holds even across a barrier split",
    )
    assert.deepEqual(
      results.map((r) => r.isError),
      [false, false, false],
    )
  } finally {
    workspace.cleanup()
  }
})

test("resultSizeLimit truncates a large output and marks it", async () => {
  const workspace = createTempWorkspace()
  try {
    // Read's line limit and its byte limit are independent, and either one can
    // be the binding constraint. To exercise `resultSizeLimit` specifically the
    // read has to be wide rather than tall: 500 lines of ~1.5 KB is ~750 KB,
    // past Read's 512 KiB limit, while staying under MAX_LINE_BYTES (4 MiB).
    workspace.write("wide.txt", `${"X".repeat(1500)}\n`.repeat(500))

    const runtime = new ToolRuntime({
      coordinator: createPermissionCoordinator(),
      approvalResolver: new DenyAllApprovalResolver(),
      preparationContext: makeContext(workspace.realRoot, workspace.root),
    })

    const results = await runtime.executeAll(
      [toolUse("t1", "Read", { file_path: "wide.txt", limit: 500 })],
      makeToolContext(workspace.root, new AbortController().signal),
      registryOf(builtinTools()),
    )

    const block = results[0]
    assert.equal(block?.truncated, true)
    assert.ok((block?.originalSize ?? 0) > 0)
    assert.match(String(block?.content), /bytes truncated/)
  } finally {
    workspace.cleanup()
  }
})
