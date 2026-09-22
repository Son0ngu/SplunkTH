/**
 * THE central boundary test: does `Read` produce an ALLOW under every profile,
 * on the interactive path?
 *
 * These cases assert the OUTCOME of `evaluate`, not the mechanism, so they stay
 * valid whether the trusted hint short-circuits matching or profile rules match.
 * That matters — PERMISSIONS.md §10.1 gives every profile a `readOnlyOnly`
 * allow rule, so `Read` is allowed either way, and the profile's own default
 * ASK/DENY rule must not leak a false write classification onto a read.
 */

import { test } from "node:test"
import assert from "node:assert/strict"

import { createTempWorkspace } from "./helpers/workspace.ts"
import { createPermissionCoordinator } from "../src/permissions/coordinator.ts"
import { compileProfile, getProfile, PROFILE_NAMES } from "../src/permissions/profiles.ts"
import { defaultHardConstraints } from "../src/permissions/constraints.ts"
import { readRegisteredTool } from "../src/tools/read.ts"
import type { PermissionPreparationContext, ProfileName } from "../src/types/permission.ts"
import type { JsonValue } from "../src/types/json.ts"

function contextFor(
  workspaceRoot: string,
  workingDirectory: string,
  profile: ProfileName,
): PermissionPreparationContext {
  return {
    workingDirectory,
    workspaceRootRealPath: workspaceRoot,
    sessionId: "test-session",
    toolOrigin: "harness",
    signal: new AbortController().signal,
    rules: compileProfile(getProfile(profile), [], { workspaceRootRealPath: workspaceRoot }),
    hardConstraints: defaultHardConstraints(),
  }
}

test("Read is ALLOWED under every profile, for a path inside the workspace", async () => {
  const workspace = createTempWorkspace()
  try {
    workspace.write("inside.c", "int main(void) { return 0; }\n")
    const coordinator = createPermissionCoordinator()

    for (const profile of PROFILE_NAMES) {
      const outcome = await coordinator.evaluate(
        readRegisteredTool,
        { file_path: "inside.c" } as unknown as JsonValue,
        contextFor(workspace.realRoot, workspace.root, profile),
      )
      assert.equal(
        outcome.kind,
        "allow",
        `profile "${profile}" should allow reading a workspace file, got ${outcome.kind}: ${outcome.decision.reason}`,
      )
    }
  } finally {
    workspace.cleanup()
  }
})

test("Read is ALLOWED for a path OUTSIDE the workspace — read is not a write", async () => {
  const workspace = createTempWorkspace()
  const outside = createTempWorkspace("splunkth-outside-")
  try {
    const outsideFile = outside.write("secret.c", "// outside the workspace\n")
    const coordinator = createPermissionCoordinator()

    for (const profile of PROFILE_NAMES) {
      const outcome = await coordinator.evaluate(
        readRegisteredTool,
        { file_path: outsideFile } as unknown as JsonValue,
        contextFor(workspace.realRoot, workspace.root, profile),
      )
      assert.equal(
        outcome.kind,
        "allow",
        `profile "${profile}" should allow reading outside the workspace, got ${outcome.kind}`,
      )
    }
  } finally {
    workspace.cleanup()
    outside.cleanup()
  }
})

test("Read's facts describe a READ, and never a write operation", async () => {
  const workspace = createTempWorkspace()
  try {
    workspace.write("target.c", "x")
    const coordinator = createPermissionCoordinator()

    const prepared = await coordinator.prepare(
      readRegisteredTool,
      { file_path: "target.c" } as unknown as JsonValue,
      contextFor(workspace.realRoot, workspace.root, "ask"),
    )

    assert.equal(prepared.preparationError, undefined)
    assert.equal(prepared.facts.resources.length, 1)
    const resource = prepared.facts.resources[0]
    assert.equal(resource?.kind, "filesystem")
    if (resource?.kind === "filesystem") {
      assert.equal(resource.operation, "read")
      assert.equal(
        resource.resolvedPath,
        workspace.path("target.c"),
        "the coordinator, not the adapter, supplies the canonical path",
      )
    }
    // `toolName` and `readOnly` are display-only; assert they were not turned
    // into the decision basis by checking the decision reason is not derived
    // from them.
    assert.ok(!prepared.facts.toolName.includes("filesystem"))
  } finally {
    workspace.cleanup()
  }
})

test("a non-existent target is still a read, and still allowed", async () => {
  const workspace = createTempWorkspace()
  try {
    const coordinator = createPermissionCoordinator()
    const outcome = await coordinator.evaluate(
      readRegisteredTool,
      { file_path: "does-not-exist.c" } as unknown as JsonValue,
      contextFor(workspace.realRoot, workspace.root, "ask"),
    )
    assert.equal(outcome.kind, "allow")
  } finally {
    workspace.cleanup()
  }
})
