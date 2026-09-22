/**
 * `Glob` — find files by pattern (design/TOOLS.md §7).
 *
 * Returns paths relative to the search root so results are stable across
 * machines, and so they can be fed straight back into `Read`.
 */

import { resolve } from "node:path"

import type { JsonSchema, JsonValue } from "../types/json.ts"
import { isJsonObject } from "../types/json.ts"
import type { RegisteredTool, ToolContext, ToolDescriptor, ToolOutput, ValidationResult } from "../types/tools.ts"
import { globMatch } from "../util/glob.ts"
import { collectFiles } from "../util/walk.ts"

export interface GlobInput {
  pattern: string
  path?: string
  max_results?: number
}

const DEFAULT_MAX_RESULTS = 200
const HARD_MAX_RESULTS = 2000
const WALK_LIMIT = 200_000

const inputSchema: JsonSchema = {
  type: "object",
  properties: {
    pattern: { type: "string", description: 'Glob pattern, e.g. "**/*.c" or "src/**/*.h".' },
    path: { type: "string", description: "Directory to search. Defaults to the working directory." },
    max_results: { type: "integer", description: `Maximum matches. Default ${DEFAULT_MAX_RESULTS}.` },
  },
  required: ["pattern"],
  additionalProperties: false,
}

function validateInput(input: unknown): ValidationResult {
  if (!isJsonObject(input as JsonValue)) return { ok: false, message: "input must be an object" }
  const raw = input as Record<string, unknown>

  const pattern = raw["pattern"]
  if (typeof pattern !== "string" || pattern.trim() === "") {
    return { ok: false, message: "pattern must be a non-empty string", path: "pattern" }
  }
  const searchPath = raw["path"]
  if (searchPath !== undefined && (typeof searchPath !== "string" || searchPath.trim() === "")) {
    return { ok: false, message: "path must be a non-empty string", path: "path" }
  }
  const maxResults = raw["max_results"]
  if (maxResults !== undefined && (typeof maxResults !== "number" || !Number.isInteger(maxResults) || maxResults < 1)) {
    return { ok: false, message: "max_results must be a positive integer", path: "max_results" }
  }

  const value: GlobInput = { pattern }
  if (typeof searchPath === "string") value.path = searchPath
  if (typeof maxResults === "number") value.max_results = Math.min(maxResults, HARD_MAX_RESULTS)
  return { ok: true, value: value as unknown as JsonValue }
}

export const globTool: ToolDescriptor<GlobInput> = {
  name: "Glob",
  description:
    "Find files whose path matches a glob pattern. Skips VCS metadata, dependency and build directories.",
  inputSchema,

  isReadOnly: () => true,
  isConcurrencySafe: () => true,
  isEnabled: () => true,

  validateInput,

  async execute(input, context: ToolContext, signal: AbortSignal): Promise<ToolOutput> {
    const root = resolve(context.workingDirectory, input.path ?? ".")
    const limit = input.max_results ?? DEFAULT_MAX_RESULTS

    const entries = await collectFiles({ root, signal, maxEntries: WALK_LIMIT })
    const matches = entries
      .filter((entry) => globMatch(entry.relative, input.pattern))
      .map((entry) => entry.relative)

    if (matches.length === 0) {
      return { kind: "text", text: `no files matched ${input.pattern} under ${input.path ?? "."}` }
    }

    const shown = matches.slice(0, limit)
    const header =
      matches.length > shown.length
        ? `${matches.length} matches for ${input.pattern} (showing ${shown.length})`
        : `${matches.length} matches for ${input.pattern}`

    return { kind: "text", text: `${header}\n\n${shown.join("\n")}` }
  },

  resultSizeLimit: 256 * 1024,
}

export const globPermission: RegisteredTool["permission"] = {
  async deriveFacts(validatedInput) {
    const input = validatedInput as unknown as GlobInput
    return {
      toolName: "Glob",
      readOnly: true,
      // A search touches only its root, at directory level (§5.2).
      resources: [
        { kind: "filesystem", operation: "read", requestedPath: input.path ?? "." },
      ],
    }
  },

  permissionHint() {
    return { requiresPermission: false, reason: "read-only search" }
  },
}

export const globRegisteredTool: RegisteredTool = {
  descriptor: globTool,
  permission: globPermission,
}
