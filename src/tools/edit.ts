/**
 * `Edit` — exact string replacement (design/TOOLS.md §7).
 *
 * Refuses an ambiguous edit rather than guessing which occurrence was meant: a
 * wrong guess silently corrupts a file, and the model cannot tell it happened.
 */

import { readFile, stat, writeFile } from "node:fs/promises"
import { resolve } from "node:path"

import type { JsonSchema, JsonValue } from "../types/json.ts"
import { isJsonObject } from "../types/json.ts"
import type { RegisteredTool, ToolContext, ToolDescriptor, ToolOutput, ValidationResult } from "../types/tools.ts"

export interface EditInput {
  file_path: string
  old_string: string
  new_string: string
  replace_all?: boolean
}

const inputSchema: JsonSchema = {
  type: "object",
  properties: {
    file_path: { type: "string", description: "File to edit." },
    old_string: {
      type: "string",
      description: "Exact text to replace. Must appear exactly once unless replace_all is true.",
    },
    new_string: { type: "string", description: "Replacement text." },
    replace_all: { type: "boolean", description: "Replace every occurrence. Default false." },
  },
  required: ["file_path", "old_string", "new_string"],
  additionalProperties: false,
}

function validateInput(input: unknown): ValidationResult {
  if (!isJsonObject(input as JsonValue)) return { ok: false, message: "input must be an object" }
  const raw = input as Record<string, unknown>

  const filePath = raw["file_path"]
  if (typeof filePath !== "string" || filePath.trim() === "") {
    return { ok: false, message: "file_path must be a non-empty string", path: "file_path" }
  }
  const oldString = raw["old_string"]
  if (typeof oldString !== "string" || oldString === "") {
    return { ok: false, message: "old_string must be a non-empty string", path: "old_string" }
  }
  const newString = raw["new_string"]
  if (typeof newString !== "string") {
    return { ok: false, message: "new_string must be a string", path: "new_string" }
  }
  if (oldString === newString) {
    return { ok: false, message: "old_string and new_string are identical — nothing to do" }
  }
  const replaceAll = raw["replace_all"]
  if (replaceAll !== undefined && typeof replaceAll !== "boolean") {
    return { ok: false, message: "replace_all must be a boolean", path: "replace_all" }
  }

  const value: EditInput = {
    file_path: filePath,
    old_string: oldString,
    new_string: newString,
  }
  if (replaceAll === true) value.replace_all = true
  return { ok: true, value: value as unknown as JsonValue }
}

function countOccurrences(haystack: string, needle: string): number {
  let count = 0
  let index = haystack.indexOf(needle)
  while (index !== -1) {
    count += 1
    index = haystack.indexOf(needle, index + needle.length)
  }
  return count
}

export const editTool: ToolDescriptor<EditInput> = {
  name: "Edit",
  description:
    "Replace an exact string in a file. Fails if the text is absent, or present more than once " +
    "unless replace_all is set.",
  inputSchema,

  isReadOnly: () => false,
  isConcurrencySafe: () => false,
  isEnabled: () => true,

  validateInput,

  async execute(input, context: ToolContext): Promise<ToolOutput> {
    const absolute = resolve(context.workingDirectory, input.file_path)

    let original: string
    try {
      original = await readFile(absolute, "utf8")
    } catch {
      return { kind: "error", message: `cannot read file: ${input.file_path}` }
    }

    const occurrences = countOccurrences(original, input.old_string)
    if (occurrences === 0) {
      return { kind: "error", message: `text not found in ${input.file_path}` }
    }
    if (occurrences > 1 && input.replace_all !== true) {
      return {
        kind: "error",
        message:
          `text appears ${occurrences} times in ${input.file_path}. ` +
          `Include more surrounding context to make it unique, or set replace_all.`,
      }
    }

    const updated =
      input.replace_all === true
        ? original.split(input.old_string).join(input.new_string)
        : original.replace(input.old_string, input.new_string)

    try {
      await writeFile(absolute, updated, "utf8")
    } catch (error) {
      return { kind: "error", message: `write failed: ${errorText(error)}` }
    }

    return {
      kind: "text",
      text: `edited ${input.file_path} (${occurrences} replacement${occurrences === 1 ? "" : "s"})`,
    }
  },
}

export const editPermission: RegisteredTool["permission"] = {
  async deriveFacts(validatedInput, context) {
    const input = validatedInput as unknown as EditInput
    const absolute = resolve(context.workingDirectory, input.file_path)
    const exists = await stat(absolute).then(
      () => true,
      () => false,
    )
    return {
      toolName: "Edit",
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
}

export const editRegisteredTool: RegisteredTool = {
  descriptor: editTool,
  permission: editPermission,
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}
