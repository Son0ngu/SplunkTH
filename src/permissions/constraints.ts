/**
 * Hard constraints — design/PERMISSIONS.md §7.
 *
 * Hard constraints belong to the HARNESS. They run BEFORE everything else and
 * nothing overrides them, including the `trusted` profile. They see only
 * canonicalized `facts` and the preparation context — never a ToolDescriptor,
 * which would give them a way to hard-code a tool name (invariant P8).
 */

import type {
  HardConstraint,
  HardConstraintResult,
  PermissionFacts,
  PermissionPreparationContext,
} from "../types/permission.ts"
import { isInsideOrEqual } from "./path-safety.ts"

/**
 * A write, create or delete must land inside the workspace.
 *
 * Two decisions matter:
 *
 * 1. It iterates `facts.resources` — it never asks "is this tool a writer?".
 *    That is what keeps `Read`/`Write`/`Edit` names out of the safety logic.
 * 2. It SKIPS `operation === "read"`. Reading outside the workspace is legal at
 *    MVP; a policy that wants to block it is a RULE, not a hard constraint.
 *
 * This is a DENY, not an ASK (§7.2): a hard constraint cannot be bypassed by
 * clicking "allow". Writing outside the workspace means restarting the harness
 * with a different `workspaceRoot` — a deliberate act at startup, not a
 * mid-session click.
 */
export class WorkspaceWriteBoundary implements HardConstraint {
  readonly name = "WorkspaceWriteBoundary"

  evaluate(
    facts: PermissionFacts,
    context: PermissionPreparationContext,
  ): HardConstraintResult {
    const root = context.workspaceRootRealPath

    for (const resource of facts.resources) {
      if (resource.kind !== "filesystem") continue
      if (resource.operation === "read") continue

      // `write` | `create` | `delete` all carry the same boundary.
      const target = resource.resolvedPath
      if (!isInsideOrEqual(target, root)) {
        return { kind: "deny", reason: `write outside workspace: ${target}` }
      }
    }

    return { kind: "pass" }
  }
}

export function defaultHardConstraints(): HardConstraint[] {
  return [new WorkspaceWriteBoundary()]
}
