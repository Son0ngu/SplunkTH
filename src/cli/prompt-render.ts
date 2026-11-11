/**
 * Terminal rendering for permission prompts — design/PERMISSIONS.md §15.5.
 *
 * The rule this file exists to honour: a command the user cannot fully read is a
 * command they cannot meaningfully approve. So nothing here elides the thing
 * being approved. Paths are shown in full, and command text is shown verbatim.
 *
 * This is the only place that decides what a prompt looks like, so a future TUI
 * replaces this module rather than every call site.
 */

import type { AskDecision, PermissionFacts, ResourceAccess } from "../types/permission.ts"
import { redactSecrets } from "../util/redact.ts"

/** Render one resource as a single readable line. */
function describeResource(resource: ResourceAccess, workingDirectory: string): string {
  if (resource.kind === "filesystem") {
    const relative = relativize(resource.resolvedPath, workingDirectory)
    const verb = resource.operation === "read" ? "read" : resource.operation
    const via = relative === resource.resolvedPath ? "" : `  (${resource.resolvedPath})`
    const canonical =
      resource.canonicalPath !== undefined && resource.canonicalPath !== resource.resolvedPath
        ? `\n      → resolves to ${resource.canonicalPath}`
        : ""
    const missing =
      resource.canonicalPath === undefined && resource.operation !== "read"
        ? "\n      → does not exist yet (will be created)"
        : ""
    return `  • ${verb} ${relative}${via}${canonical}${missing}`
  }
  return `  • execute (process)`
}

function relativize(absolutePath: string, workingDirectory: string): string {
  if (absolutePath === workingDirectory) return "."
  const prefix = workingDirectory.endsWith("/") ? workingDirectory : `${workingDirectory}/`
  if (absolutePath.startsWith(prefix)) return absolutePath.slice(prefix.length)
  return absolutePath
}

/**
 * The full description shown before a prompt. `ask` is passed so a suggested
 * rule (if one was derivable) can be named — an `ask` by construction has no
 * winning rule, so this is the only rule worth showing here.
 */
export function describePermissionRequest(
  facts: PermissionFacts,
  ask: AskDecision,
  workingDirectory: string,
): string {
  const lines: string[] = [`  tool: ${facts.toolName}`]

  if (facts.command !== undefined) {
    // Verbatim, and never truncated — this is the §15.5 requirement.
    lines.push(`  command: ${redactSecrets(facts.command.exactText)}`)
    if (facts.command.executable !== undefined) {
      lines.push(`  program: ${facts.command.executable}`)
    }
    if (facts.command.shellSyntaxDetected) {
      lines.push("  note: shell syntax detected (pipes, redirects or separators)")
    }
  }

  for (const resource of facts.resources) {
    lines.push(describeResource(resource, workingDirectory))
  }

  if (ask.suggestedRule !== undefined) {
    lines.push(`  could remember as: ${ask.suggestedRule.id} (${ask.suggestedRule.source})`)
  }

  return lines.join("\n")
}
