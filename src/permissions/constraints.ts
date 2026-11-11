/**
 * Hard constraints — design/PERMISSIONS.md §7.
 *
 * Hard constraints belong to the HARNESS. They run BEFORE everything else and
 * nothing overrides them, including the `trusted` profile. They see only
 * canonicalized `facts` and the preparation context — never a ToolDescriptor,
 * which would give them a way to hard-code a tool name (invariant P8).
 */

import { canonicalContainmentTarget, isWriteInsideWorkspace } from "./path-safety.ts"
import type {
  HardConstraint,
  HardConstraintResult,
  PermissionFacts,
  PermissionPreparationContext,
} from "../types/permission.ts"

/**
 * A write, create or delete must land inside the workspace.
 *
 * Four decisions matter:
 *
 * 1. It iterates `facts.resources` — it never asks "is this tool a writer?".
 *    That is what keeps `Read`/`Write`/`Edit` names out of the safety logic.
 * 2. It SKIPS `operation === "read"`. Reading outside the workspace is legal at
 *    MVP; a policy that wants to block it is a RULE, not a hard constraint.
 * 3. It judges the canonical DESTINATION, via `canonicalContainmentTarget`. The
 *    previous anchor was `resolvedPath` — a general-purpose field shared with
 *    glob matching, whose contract describes the tool's request rather than the
 *    resolved destination. Probing found no path shape where that produced a
 *    wrong answer, so this is not a fix for a known escape; it removes the
 *    security decision's dependency on another feature's implementation detail,
 *    and makes the fallback strictly more conservative. See the note on
 *    `canonicalContainmentTarget` for the one case that genuinely differs.
 * 4. An unresolvable destination is a DENY, not a pass. Failing open on the one
 *    check that cannot be overridden would be the worst possible default.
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
      if (!isWriteInsideWorkspace(resource, root)) {
        const target = canonicalContainmentTarget(resource) ?? resource.resolvedPath
        return { kind: "deny", reason: `write outside workspace: ${target}` }
      }
    }

    return { kind: "pass" }
  }
}

export function defaultHardConstraints(): HardConstraint[] {
  return [new WorkspaceWriteBoundary()]
}
