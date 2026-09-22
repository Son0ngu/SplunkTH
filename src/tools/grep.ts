/**
 * `Grep` — content search that returns line numbers AND byte offsets
 * (design/TOOLS.md §7.1).
 *
 * The byte offset is what makes a grep hit directly usable as the input to a
 * `Read` byte-range call, which is the whole point for reverse-engineering work.
 */

import { readFile } from "node:fs/promises"
import { resolve } from "node:path"

import type { JsonSchema, JsonValue } from "../types/json.ts"
import { isJsonObject } from "../types/json.ts"
import type { RegisteredTool, ToolContext, ToolDescriptor, ToolOutput, ValidationResult } from "../types/tools.ts"
import { globMatch } from "../util/glob.ts"
import { collectFiles } from "../util/walk.ts"

export interface GrepInput {
  pattern: string
  path?: string
  glob?: string
  case_insensitive?: boolean
  max_results?: number
}

const DEFAULT_MAX_RESULTS = 100
const HARD_MAX_RESULTS = 1000
const WALK_LIMIT = 200_000
const MAX_FILE_BYTES = 8 * 1024 * 1024
const MAX_LINE_CHARS = 400

const inputSchema: JsonSchema = {
  type: "object",
  properties: {
    pattern: { type: "string", description: "JavaScript regular expression to search for." },
    path: { type: "string", description: "Directory to search. Defaults to the working directory." },
    glob: { type: "string", description: 'Restrict to files matching this glob, e.g. "**/*.c".' },
    case_insensitive: { type: "boolean", description: "Case-insensitive match. Default false." },
    max_results: { type: "integer", description: `Maximum matches. Default ${DEFAULT_MAX_RESULTS}.` },
  },
  required: ["pattern"],
  additionalProperties: false,
}

function validateInput(input: unknown): ValidationResult {
  if (!isJsonObject(input as JsonValue)) return { ok: false, message: "input must be an object" }
  const raw = input as Record<string, unknown>

  const pattern = raw["pattern"]
  if (typeof pattern !== "string" || pattern === "") {
    return { ok: false, message: "pattern must be a non-empty string", path: "pattern" }
  }
  try {
    new RegExp(pattern)
  } catch (error) {
    return {
      ok: false,
      message: `pattern is not a valid regular expression: ${errorText(error)}`,
      path: "pattern",
    }
  }

  const searchPath = raw["path"]
  if (searchPath !== undefined && (typeof searchPath !== "string" || searchPath.trim() === "")) {
    return { ok: false, message: "path must be a non-empty string", path: "path" }
  }
  const glob = raw["glob"]
  if (glob !== undefined && (typeof glob !== "string" || glob.trim() === "")) {
    return { ok: false, message: "glob must be a non-empty string", path: "glob" }
  }
  const caseInsensitive = raw["case_insensitive"]
  if (caseInsensitive !== undefined && typeof caseInsensitive !== "boolean") {
    return { ok: false, message: "case_insensitive must be a boolean", path: "case_insensitive" }
  }
  const maxResults = raw["max_results"]
  if (
    maxResults !== undefined &&
    (typeof maxResults !== "number" || !Number.isInteger(maxResults) || maxResults < 1)
  ) {
    return { ok: false, message: "max_results must be a positive integer", path: "max_results" }
  }

  const value: GrepInput = { pattern }
  if (typeof searchPath === "string") value.path = searchPath
  if (typeof glob === "string") value.glob = glob
  if (caseInsensitive === true) value.case_insensitive = true
  if (typeof maxResults === "number") value.max_results = Math.min(maxResults, HARD_MAX_RESULTS)
  return { ok: true, value: value as unknown as JsonValue }
}

interface Hit {
  relative: string
  line: number
  byteOffset: number
  text: string
}

/** Split into lines while tracking each line's byte offset in the file. */
function scanBuffer(buffer: Buffer): Array<{ line: number; byteOffset: number; text: string }> {
  const lines: Array<{ line: number; byteOffset: number; text: string }> = []
  let start = 0
  let lineNumber = 0

  for (let i = 0; i <= buffer.length; i += 1) {
    if (i === buffer.length || buffer[i] === 0x0a) {
      if (i === buffer.length && start === i) break // no trailing empty line
      lineNumber += 1
      const slice = buffer.subarray(start, i)
      lines.push({
        line: lineNumber,
        byteOffset: start,
        text: slice.toString("utf8").replace(/\r$/, ""),
      })
      start = i + 1
    }
  }

  return lines
}

export const grepTool: ToolDescriptor<GrepInput> = {
  name: "Grep",
  description:
    "Search file contents with a regular expression. Each hit reports file, line number and byte " +
    "offset, so it can be used directly as a Read byte range.",
  inputSchema,

  isReadOnly: () => true,
  isConcurrencySafe: () => true,
  isEnabled: () => true,

  validateInput,

  async execute(input, context: ToolContext, signal: AbortSignal): Promise<ToolOutput> {
    const root = resolve(context.workingDirectory, input.path ?? ".")
    const limit = input.max_results ?? DEFAULT_MAX_RESULTS
    const flags = input.case_insensitive === true ? "i" : ""
    const regex = new RegExp(input.pattern, flags)

    const entries = await collectFiles({ root, signal, maxEntries: WALK_LIMIT })
    const candidates =
      input.glob !== undefined
        ? entries.filter((entry) => globMatch(entry.relative, input.glob!))
        : entries

    const hits: Hit[] = []
    let filesScanned = 0

    for (const entry of candidates) {
      if (signal.aborted) break
      if (hits.length >= limit) break

      let buffer: Buffer
      try {
        buffer = await readFile(entry.absolute)
      } catch {
        continue
      }
      if (buffer.length > MAX_FILE_BYTES) continue
      if (buffer.includes(0)) continue // skip binary

      filesScanned += 1
      for (const line of scanBuffer(buffer)) {
        if (hits.length >= limit) break
        if (!regex.test(line.text)) continue
        hits.push({
          relative: entry.relative,
          line: line.line,
          byteOffset: line.byteOffset,
          text:
            line.text.length > MAX_LINE_CHARS
              ? `${line.text.slice(0, MAX_LINE_CHARS)}…`
              : line.text,
        })
      }
    }

    if (hits.length === 0) {
      return {
        kind: "text",
        text: `no matches for /${input.pattern}/ in ${filesScanned} files under ${input.path ?? "."}`,
      }
    }

    const body = hits
      .map((hit) => `${hit.relative}:${hit.line}:${hit.byteOffset}: ${hit.text.trim()}`)
      .join("\n")
    const header = `${hits.length}${hits.length >= limit ? "+" : ""} matches in ${filesScanned} files`

    return { kind: "text", text: `${header}\n\n${body}` }
  },

  resultSizeLimit: 256 * 1024,
}

export const grepPermission: RegisteredTool["permission"] = {
  async deriveFacts(validatedInput) {
    const input = validatedInput as unknown as GrepInput
    return {
      toolName: "Grep",
      readOnly: true,
      resources: [
        { kind: "filesystem", operation: "read", requestedPath: input.path ?? "." },
      ],
    }
  },

  permissionHint() {
    return { requiresPermission: false, reason: "read-only search" }
  },
}

export const grepRegisteredTool: RegisteredTool = {
  descriptor: grepTool,
  permission: grepPermission,
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}
