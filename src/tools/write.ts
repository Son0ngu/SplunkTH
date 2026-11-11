/**
 * `Write` — create or overwrite a file (design/TOOLS.md §7).
 *
 * Parent directories are NOT created implicitly. The declared resource is the
 * file; silently materializing directories would be a mutation the user never
 * saw and never approved. The error message tells the model what to do instead.
 */

import { stat, writeFile } from "node:fs/promises"
import { dirname, resolve } from "node:path"

import type { JsonSchema, JsonValue } from "../types/json.ts"
import { isJsonObject } from "../types/json.ts"
import type { RegisteredTool, ToolContext, ToolDescriptor, ToolOutput, ValidationResult } from "../types/tools.ts"

export interface WriteInput {
  file_path: string
  content: string
}

const inputSchema: JsonSchema = {
  type: "object",
  properties: {
    file_path: {
      type: "string",
      description: "Path to write, absolute or relative to the working directory.",
    },
    content: { type: "string", description: "Full file content. Overwrites any existing file." },
  },
  required: ["file_path", "content"],
  additionalProperties: false,
}

function validateInput(input: unknown): ValidationResult {
  if (!isJsonObject(input as JsonValue)) return { ok: false, message: "input must be an object" }
  const raw = input as Record<string, unknown>

  const filePath = raw["file_path"]
  if (typeof filePath !== "string" || filePath.trim() === "") {
    return { ok: false, message: "file_path must be a non-empty string", path: "file_path" }
  }
  const content = raw["content"]
  if (typeof content !== "string") {
    return { ok: false, message: "content must be a string", path: "content" }
  }

  return { ok: true, value: { file_path: filePath, content } as unknown as JsonValue }
}

export const writeTool: ToolDescriptor<WriteInput> = {
  name: "Write",
  description:
    "Write a file, creating it or overwriting it entirely. The parent directory must already exist.",
  inputSchema,

  isReadOnly: () => false,
  isConcurrencySafe: () => false,
  isEnabled: () => true,

  validateInput,

  async execute(input, context: ToolContext): Promise<ToolOutput> {
    const absolute = resolve(context.workingDirectory, input.file_path)
    const parent = dirname(absolute)

    let parentInfo
    try {
      parentInfo = await stat(parent)
    } catch {
      return {
        kind: "error",
        message: `parent directory does not exist: ${parent}. Create it first, then write the file.`,
      }
    }
    if (!parentInfo.isDirectory()) {
      return { kind: "error", message: `parent is not a directory: ${parent}` }
    }

    const existed = await stat(absolute).then(
      () => true,
      () => false,
    )

    try {
      await writeFile(absolute, input.content, "utf8")
    } catch (error) {
      return { kind: "error", message: `write failed: ${errorText(error)}` }
    }

    return {
      kind: "text",
      text: `${existed ? "overwrote" : "created"} ${input.file_path} (${Buffer.byteLength(input.content, "utf8")} bytes)`,
    }
  },
}

export const writePermission: RegisteredTool["permission"] = {
  async deriveFacts(validatedInput, context) {
    const input = validatedInput as unknown as WriteInput
    const absolute = resolve(context.workingDirectory, input.file_path)

    // §9.5: `create` vs `write` is a real distinction. `write` assumes the
    // target exists, so a full realpath is available; `create` knows it does
    // not, so canonicalization has to climb to the nearest existing ancestor.
    const exists = await stat(absolute).then(
      () => true,
      () => false,
    )

    return {
      toolName: "Write",
      readOnly: false,
      resources: [
        {
          kind: "filesystem",
          operation: exists ? "write" : "create",
          requestedPath: input.file_path,
        },
      ],
    }
  },
  // No permissionHint: Write goes through rule matching, as it should.
}

export const writeRegisteredTool: RegisteredTool = {
  descriptor: writeTool,
  permission: writePermission,
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}
