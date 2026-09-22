/**
 * `Read` — line ranges AND byte ranges (design/TOOLS.md §7.1).
 *
 * Byte ranges are not a nicety: reading a binary in parts is a primary
 * reverse-engineering workflow (design/GOALS.md §4).
 *
 * `validateInput` is PURE — it checks shape only and never touches the disk, so
 * a missing file surfaces from `execute` as an ordinary tool error (invariant
 * T6, T3).
 */

import { createReadStream } from "node:fs"
import { open, stat } from "node:fs/promises"
import { resolve } from "node:path"

import type { JsonSchema, JsonValue } from "../types/json.ts"
import { isJsonObject } from "../types/json.ts"
import type {
  RegisteredTool,
  ToolContext,
  ToolDescriptor,
  ToolOutput,
  ValidationResult,
} from "../types/tools.ts"

export interface ReadInput {
  file_path: string
  /** 1-based first line (line mode). */
  offset?: number
  /** Number of lines (line mode). */
  limit?: number
  /** 0-based byte offset (byte mode). */
  byte_offset?: number
  /** Number of bytes (byte mode). */
  byte_length?: number
}

const DEFAULT_LINE_LIMIT = 200
const MAX_LINE_LIMIT = 5000
const MAX_BYTE_LENGTH = 64 * 1024
const MAX_LINE_BYTES = 4 * 1024 * 1024
const SNIFF_BYTES = 8192

const inputSchema: JsonSchema = {
  type: "object",
  properties: {
    file_path: {
      type: "string",
      description: "Path to the file, absolute or relative to the working directory.",
    },
    offset: { type: "integer", description: "1-based first line to read (line mode)." },
    limit: { type: "integer", description: "How many lines to read (line mode)." },
    byte_offset: {
      type: "integer",
      description: "0-based byte offset (byte mode). Use with byte_length for binary reads.",
    },
    byte_length: { type: "integer", description: "How many bytes to read (byte mode)." },
  },
  required: ["file_path"],
  additionalProperties: false,
}

function validateInput(input: unknown): ValidationResult {
  if (!isJsonObject(input as JsonValue)) {
    return { ok: false, message: "input must be an object" }
  }
  const raw = input as Record<string, unknown>

  const filePath = raw["file_path"]
  if (typeof filePath !== "string" || filePath.trim() === "") {
    return { ok: false, message: "file_path must be a non-empty string", path: "file_path" }
  }

  const byteMode = raw["byte_offset"] !== undefined
  if (byteMode && raw["offset"] !== undefined) {
    return {
      ok: false,
      message: "specify either line mode (offset/limit) or byte mode (byte_offset/byte_length), not both",
    }
  }

  const int = (key: string, min: number): number | undefined | string => {
    const value = raw[key]
    if (value === undefined) return undefined
    if (typeof value !== "number" || !Number.isInteger(value)) {
      return `${key} must be an integer`
    }
    if (value < min) return `${key} must be >= ${min}`
    return value
  }

  const offset = int("offset", 1)
  if (typeof offset === "string") return { ok: false, message: offset, path: "offset" }
  const limit = int("limit", 1)
  if (typeof limit === "string") return { ok: false, message: limit, path: "limit" }
  const byteOffset = int("byte_offset", 0)
  if (typeof byteOffset === "string") {
    return { ok: false, message: byteOffset, path: "byte_offset" }
  }
  const byteLength = int("byte_length", 1)
  if (typeof byteLength === "string") {
    return { ok: false, message: byteLength, path: "byte_length" }
  }

  if (limit !== undefined && limit > MAX_LINE_LIMIT) {
    return { ok: false, message: `limit must be <= ${MAX_LINE_LIMIT}`, path: "limit" }
  }
  if (byteLength !== undefined && byteLength > MAX_BYTE_LENGTH) {
    return {
      ok: false,
      message: `byte_length must be <= ${MAX_BYTE_LENGTH}`,
      path: "byte_length",
    }
  }

  const value: ReadInput = { file_path: filePath }
  if (offset !== undefined) value.offset = offset
  if (limit !== undefined) value.limit = limit
  if (byteOffset !== undefined) value.byte_offset = byteOffset
  if (byteLength !== undefined) value.byte_length = byteLength

  return { ok: true, value: value as unknown as JsonValue }
}

async function looksBinary(path: string): Promise<boolean> {
  const handle = await open(path, "r")
  try {
    const buffer = Buffer.alloc(SNIFF_BYTES)
    const { bytesRead } = await handle.read(buffer, 0, SNIFF_BYTES, 0)
    return buffer.subarray(0, bytesRead).includes(0)
  } finally {
    await handle.close()
  }
}

function hexDump(buffer: Buffer, baseOffset: number): string {
  const lines: string[] = []
  for (let i = 0; i < buffer.length; i += 16) {
    const slice = buffer.subarray(i, i + 16)
    const hex = [...slice].map((b) => b.toString(16).padStart(2, "0"))
    const left = hex.slice(0, 8).join(" ")
    const right = hex.slice(8).join(" ")
    const ascii = [...slice]
      .map((b) => (b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : "."))
      .join("")
    const address = (baseOffset + i).toString(16).padStart(8, "0")
    lines.push(
      `${address}  ${left.padEnd(23)}  ${right.padEnd(23)}  |${ascii.padEnd(16)}|`,
    )
  }
  return lines.join("\n")
}

interface LineReadResult {
  lines: string[]
  firstLine: number
  reachedEnd: boolean
}

/**
 * Stream lines without loading the whole file — C/C++ sources and kernel trees
 * routinely contain files far larger than we want in memory at once.
 */
async function readLineRange(
  path: string,
  offset: number,
  limit: number,
  signal: AbortSignal,
): Promise<LineReadResult> {
  const stream = createReadStream(path, { encoding: "utf8", highWaterMark: 64 * 1024 })
  const collected: string[] = []
  let lineNumber = 0
  let carry = ""
  let scannedBytes = 0
  let reachedEnd = true

  try {
    for await (const chunk of stream) {
      if (signal.aborted) {
        reachedEnd = false
        break
      }
      scannedBytes += Buffer.byteLength(chunk, "utf8")
      if (scannedBytes > MAX_LINE_BYTES) {
        reachedEnd = false
        break
      }

      carry += chunk
      let index = carry.indexOf("\n")
      while (index !== -1) {
        const line = carry.slice(0, index)
        carry = carry.slice(index + 1)
        lineNumber += 1
        if (lineNumber >= offset) collected.push(line)
        if (collected.length >= limit) {
          reachedEnd = false
          break
        }
        index = carry.indexOf("\n")
      }
      if (collected.length >= limit) break
    }

    if (reachedEnd && collected.length < limit && carry.length > 0) {
      lineNumber += 1
      if (lineNumber >= offset) collected.push(carry)
    }
  } finally {
    stream.destroy()
  }

  return { lines: collected, firstLine: offset, reachedEnd }
}

export const readTool: ToolDescriptor<ReadInput> = {
  name: "Read",
  description:
    "Read a file. Line mode (offset/limit) returns numbered lines; byte mode " +
    "(byte_offset/byte_length) returns a hex dump, for binaries and partial reads.",
  inputSchema,

  isReadOnly: () => true,
  isConcurrencySafe: () => true,
  isEnabled: () => true,

  validateInput,

  async execute(input, context: ToolContext, signal: AbortSignal): Promise<ToolOutput> {
    const absolute = resolve(context.workingDirectory, input.file_path)

    let info
    try {
      info = await stat(absolute)
    } catch {
      return { kind: "error", message: `file not found: ${input.file_path}` }
    }
    if (info.isDirectory()) {
      return { kind: "error", message: `not a file (directory): ${input.file_path}` }
    }

    context.emit({
      kind: "progress",
      toolUseId: "",
      message: `read ${input.file_path} (${info.size} bytes)`,
    })

    // ── byte mode ───────────────────────────────────────────────────────────
    if (input.byte_offset !== undefined) {
      const length = input.byte_length ?? 512
      const handle = await open(absolute, "r")
      try {
        const buffer = Buffer.alloc(length)
        const { bytesRead } = await handle.read(buffer, 0, length, input.byte_offset)
        context.fileState.hasRead(absolute)
        const header =
          `${input.file_path}: bytes ${input.byte_offset}..${input.byte_offset + bytesRead - 1} ` +
          `of ${info.size}`
        if (bytesRead === 0) {
          return { kind: "text", text: `${header}\n(no bytes at this offset)` }
        }
        return { kind: "text", text: `${header}\n\n${hexDump(buffer.subarray(0, bytesRead), input.byte_offset)}` }
      } finally {
        await handle.close()
      }
    }

    // ── line mode ───────────────────────────────────────────────────────────
    const offset = input.offset ?? 1
    const limit = input.limit ?? DEFAULT_LINE_LIMIT

    if (await looksBinary(absolute)) {
      return {
        kind: "error",
        message:
          `${input.file_path} looks binary (contains NUL bytes). ` +
          `Use byte mode: byte_offset / byte_length.`,
      }
    }

    const result = await readLineRange(absolute, offset, limit, signal)
    if (result.lines.length === 0) {
      return { kind: "text", text: `${input.file_path}: no lines at offset ${offset}` }
    }

    const lastLine = offset + result.lines.length - 1
    const body = result.lines
      .map((line, i) => `${String(offset + i).padStart(6)}\t${line}`)
      .join("\n")
    const footer = result.reachedEnd
      ? `${input.file_path}: lines ${offset}-${lastLine} (end of file)`
      : `${input.file_path}: lines ${offset}-${lastLine} (more available)`

    return { kind: "text", text: `${footer}\n\n${body}` }
  },

  resultSizeLimit: 512 * 1024,
}

/**
 * `Read`'s permission adapter.
 *
 * Note what is NOT here: nothing claims the tool is harmless. It declares the
 * resource it touches (`filesystem`, `read`) and the operation carries the
 * meaning — not the tool's name, and not the mere presence of a path (§9.5).
 */
export const readPermission: RegisteredTool["permission"] = {
  async deriveFacts(validatedInput) {
    const input = validatedInput as unknown as ReadInput
    return {
      toolName: "Read", // display only
      readOnly: true, // a hint only; never a security input
      resources: [
        {
          kind: "filesystem",
          operation: "read",
          requestedPath: input.file_path,
        },
      ],
    }
  },

  permissionHint() {
    // Read is harness-registered, and hard constraints have already run (they
    // skip read operations), so no rule needs to be consulted.
    return {
      requiresPermission: false,
      reason: "read-only operation",
    }
  },
}

export const readRegisteredTool: RegisteredTool = {
  descriptor: readTool,
  permission: readPermission,
}
