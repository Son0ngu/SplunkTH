/**
 * Bash is never covered by a profile's blanket read-only allow (PERMISSIONS.md
 * §7, §15).
 *
 * `Bash` derives exactly one resource — `{kind:"process", operation:"execute"}`
 * — and `isMutating` only knows about filesystem writes, so every profile's
 * `readOnlyOnly` allow-rule matched it. `rm -rf` and `ls` share that resource
 * shape, so no process may run unattended: `readOnlyOnly` means "may run without
 * anyone looking", and that is a claim no shell command can make.
 *
 * These drive the real `Bash` facts through the real coordinator, so the
 * assertion is about the decision the harness makes, not a hand-built fact set.
 */

import { test } from "node:test"
import assert from "node:assert/strict"

import { createTempWorkspace } from "./helpers/workspace.ts"
import { createPermissionCoordinator } from "../src/permissions/coordinator.ts"
import { compileProfile, getProfile, PROFILE_NAMES } from "../src/permissions/profiles.ts"
import { defaultHardConstraints } from "../src/permissions/constraints.ts"
import { bashRegisteredTool } from "../src/tools/bash.ts"
import type { PermissionPreparationContext } from "../src/types/permission.ts"
import type { JsonValue } from "../src/types/json.ts"

function contextFor(
  workspaceRoot: string,
  workingDirectory: string,
  profile: (typeof PROFILE_NAMES)[number],
): PermissionPreparationContext {
  return {
    workingDirectory,
    workspaceRootRealPath: workspaceRoot,
    sessionId: "bash-permission-session",
    toolOrigin: "harness",
    signal: new AbortController().signal,
    rules: compileProfile(getProfile(profile), [], { workspaceRootRealPath: workspaceRoot }),
    hardConstraints: defaultHardConstraints(),
  }
}

test("a destructive Bash command is never ALLOWED by a read-only rule", async () => {
  const workspace = createTempWorkspace()
  try {
    const coordinator = createPermissionCoordinator()
    const expected: Record<(typeof PROFILE_NAMES)[number], string> = {
      ask: "ask",
      "allow-edits": "ask",
      plan: "deny",
      "deny-prompts": "deny",
      trusted: "allow",
      "soc-hunt": "ask",
    }

    for (const profile of PROFILE_NAMES) {
      const outcome = await coordinator.evaluate(
        bashRegisteredTool,
        { command: "rm -rf /tmp/splunkth-should-not-run" } as unknown as JsonValue,
        contextFor(workspace.realRoot, workspace.root, profile),
      )
      assert.equal(outcome.kind, expected[profile], `profile "${profile}"`)
      assert.doesNotMatch(
        outcome.decision.reason,
        /read-only|safe read/,
        `profile "${profile}" claimed an executing process was read-only`,
      )
    }
  } finally {
    workspace.cleanup()
  }
})

test("Bash derives a process resource, which is never unattended-safe", async () => {
  const facts = await bashRegisteredTool.permission.deriveFacts(
    { command: "ls" } as unknown as JsonValue,
    contextFor("/tmp", "/tmp", "ask"),
  )
  assert.deepEqual(facts.resources, [{ kind: "process", operation: "execute" }])
})
