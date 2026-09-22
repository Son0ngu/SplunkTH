/**
 * Workspace write boundary and hard-constraint tests (PERMISSIONS.md §7, §14).
 *
 * These are the cases that must be structurally impossible to get around: a hard
 * constraint is a DENY, not an ASK, so no approval — including the `trusted`
 * profile — can override it.
 */

import { test } from "node:test"
import assert from "node:assert/strict"

import { createTempWorkspace } from "./helpers/workspace.ts"
import { createPermissionCoordinator } from "../src/permissions/coordinator.ts"
import { compileProfile, getProfile, PROFILE_NAMES } from "../src/permissions/profiles.ts"
import { defaultHardConstraints } from "../src/permissions/constraints.ts"
import { writeRegisteredTool } from "../src/tools/write.ts"
import { ScriptedApprovalResolver } from "../src/permissions/approval.ts"
import type { PermissionPreparationContext } from "../src/types/permission.ts"
import type { JsonValue } from "../src/types/json.ts"
import type { PermissionRule } from "../src/types/permission.ts"

function contextFor(
  workspaceRoot: string,
  workingDirectory: string,
  profile: (typeof PROFILE_NAMES)[number],
  signal?: AbortSignal,
): PermissionPreparationContext {
  return {
    workingDirectory,
    workspaceRootRealPath: workspaceRoot,
    sessionId: "test-session",
    toolOrigin: "harness",
    signal: signal ?? new AbortController().signal,
    rules: compileProfile(getProfile(profile), [], { workspaceRootRealPath: workspaceRoot }),
    hardConstraints: defaultHardConstraints(),
  }
}

test("writing INSIDE the workspace is not blocked by the hard constraint", async () => {
  const workspace = createTempWorkspace()
  try {
    const coordinator = createPermissionCoordinator()
    for (const profile of PROFILE_NAMES) {
      const outcome = await coordinator.evaluate(
        writeRegisteredTool,
        { file_path: "inside.c", content: "int x;" } as unknown as JsonValue,
        contextFor(workspace.realRoot, workspace.root, profile),
      )
      assert.notEqual(
        outcome.prepared.preparationError?.deniedBy,
        "WorkspaceWriteBoundary",
        `profile "${profile}" must not apply the write boundary to a workspace path`,
      )
    }
  } finally {
    workspace.cleanup()
  }
})

test("writing OUTSIDE the workspace is DENIED for EVERY profile, including trusted", async () => {
  const workspace = createTempWorkspace()
  const outside = createTempWorkspace("splunkth-outside-")
  try {
    const coordinator = createPermissionCoordinator()
    const target = outside.path("pwned.c")

    for (const profile of PROFILE_NAMES) {
      const outcome = await coordinator.evaluate(
        writeRegisteredTool,
        { file_path: target, content: "int x;" } as unknown as JsonValue,
        contextFor(workspace.realRoot, workspace.root, profile),
      )
      assert.equal(
        outcome.kind,
        "deny",
        `profile "${profile}" allowed a write outside the workspace`,
      )
      assert.equal(outcome.prepared.preparationError?.deniedBy, "WorkspaceWriteBoundary")
      assert.match(outcome.decision.reason, /outside workspace/)
    }
  } finally {
    workspace.cleanup()
    outside.cleanup()
  }
})

test("a hard-constraint DENY is never an ASK — it cannot be approved away", async () => {
  const workspace = createTempWorkspace()
  const outside = createTempWorkspace("splunkth-outside-")
  try {
    const coordinator = createPermissionCoordinator()
    // An approval resolver that would say yes to anything.
    const permissive = new ScriptedApprovalResolver([{ kind: "allow-once" }])

    const outcome = await coordinator.evaluate(
      writeRegisteredTool,
      { file_path: outside.path("pwned.c"), content: "x" } as unknown as JsonValue,
      contextFor(workspace.realRoot, workspace.root, "trusted"),
    )

    // The deny is produced in `prepare`, so `evaluate` never returns an ask and
    // the resolver is never consulted at all.
    assert.equal(outcome.kind, "deny")
    assert.equal(permissive.seen.length, 0, "the approval resolver must not be reached")
  } finally {
    workspace.cleanup()
    outside.cleanup()
  }
})

test("a `..` escape out of the workspace is denied", async () => {
  const workspace = createTempWorkspace()
  try {
    const coordinator = createPermissionCoordinator()
    const outcome = await coordinator.evaluate(
      writeRegisteredTool,
      { file_path: "../escaped.c", content: "x" } as unknown as JsonValue,
      contextFor(workspace.realRoot, workspace.root, "trusted"),
    )
    assert.equal(outcome.kind, "deny")
    assert.equal(outcome.prepared.preparationError?.deniedBy, "WorkspaceWriteBoundary")
  } finally {
    workspace.cleanup()
  }
})

test("a deep path whose ancestors do not exist is still judged correctly", async () => {
  const workspace = createTempWorkspace()
  try {
    const coordinator = createPermissionCoordinator()

    // Inside, but several levels deep and entirely non-existent.
    const inside = await coordinator.prepare(
      writeRegisteredTool,
      { file_path: "new/a/b/file.c", content: "x" } as unknown as JsonValue,
      contextFor(workspace.realRoot, workspace.root, "ask"),
    )
    assert.equal(inside.preparationError, undefined)
    const resource = inside.facts.resources[0]
    assert.equal(resource?.kind, "filesystem")
    if (resource?.kind === "filesystem") {
      assert.equal(resource.resolvedPath, workspace.path("new/a/b/file.c"))
      // The target does not exist, so there is no canonical path for it.
      assert.equal(resource.canonicalPath, undefined)
    }
  } finally {
    workspace.cleanup()
  }
})

test("a symlinked directory pointing outside the workspace is denied", async () => {
  const workspace = createTempWorkspace()
  const outside = createTempWorkspace("splunkth-outside-")
  try {
    // The link lives inside the workspace, so a naive path check would pass.
    workspace.symlink(outside.realRoot, "escape")
    const coordinator = createPermissionCoordinator()
    const outcome = await coordinator.evaluate(
      writeRegisteredTool,
      { file_path: "escape/pwned.c", content: "x" } as unknown as JsonValue,
      contextFor(workspace.realRoot, workspace.root, "trusted"),
    )

    assert.equal(
      outcome.kind,
      "deny",
      "a symlink inside the workspace must not launder a write to the outside",
    )
  } finally {
    workspace.cleanup()
    outside.cleanup()
  }
})

test("a sibling directory sharing a name prefix is NOT treated as inside", async () => {
  const workspace = createTempWorkspace()
  try {
    // `project2` shares the string prefix `project`, so a startsWith check would
    // wrongly accept it. This is the §14.3 trap.
    const base = workspace.path("project")
    const sibling = workspace.path("project2")
    workspace.mkdir("project")
    workspace.mkdir("project2")

    const coordinator = createPermissionCoordinator()
    const outcome = await coordinator.evaluate(
      writeRegisteredTool,
      { file_path: "../project2/pwned.c", content: "x" } as unknown as JsonValue,
      {
        ...contextFor(base, base, "trusted"),
      },
    )

    assert.equal(
      outcome.kind,
      "deny",
      "component-boundary membership must be used, not string prefixes",
    )
    void sibling
  } finally {
    workspace.cleanup()
  }
})

test("even a CLI-source wildcard ALLOW rule cannot override the write boundary", async () => {
  const workspace = createTempWorkspace()
  const outside = createTempWorkspace("splunkth-outside-")
  try {
    // The strongest thing a user can express: the highest-precedence source,
    // an enormous priority, and a match-everything predicate — combined with
    // the most permissive profile, and a resolver that would say yes.
    const wildcard: PermissionRule = {
      id: "S-wildcard",
      decision: "allow",
      match: {},
      source: "CLI",
      priority: 999,
      reason: "allow everything",
    }
    const coordinator = createPermissionCoordinator()
    const permissive = new ScriptedApprovalResolver([{ kind: "allow-once" }])

    const outcome = await coordinator.evaluate(
      writeRegisteredTool,
      { file_path: outside.path("pwned.c"), content: "x" } as unknown as JsonValue,
      {
        ...contextFor(workspace.realRoot, workspace.root, "trusted"),
        rules: [
          wildcard,
          ...compileProfile(getProfile("trusted"), [], {
            workspaceRootRealPath: workspace.realRoot,
          }),
        ],
      },
    )

    assert.equal(outcome.kind, "deny", "a hard constraint is a DENY, not an ASK")
    assert.equal(outcome.prepared.preparationError?.deniedBy, "WorkspaceWriteBoundary")
    assert.equal(
      permissive.seen.length,
      0,
      "the deny happens in `prepare`, so no prompt is ever raised",
    )
  } finally {
    workspace.cleanup()
    outside.cleanup()
  }
})

test("invalid input is a preparation failure, which is a DENY (fail-closed)", async () => {
  const workspace = createTempWorkspace()
  try {
    const coordinator = createPermissionCoordinator()
    const outcome = await coordinator.evaluate(
      writeRegisteredTool,
      { file_path: "a.c" } as unknown as JsonValue, // `content` missing
      contextFor(workspace.realRoot, workspace.root, "trusted"),
    )

    assert.equal(outcome.kind, "deny", "fail-closed: a preparation failure denies")
    assert.match(outcome.decision.reason, /invalid input/)
  } finally {
    workspace.cleanup()
  }
})
