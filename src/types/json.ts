/**
 * JSON value model.
 *
 * Deliberately structural: the harness never hands a provider-native object to
 * the core. Everything crossing a component boundary is plain JSON.
 */

export type JsonValue =
  | null
  | boolean
  | number
  | string
  | JsonValue[]
  | { [key: string]: JsonValue }

/** Minimal JSON Schema subset used by tool input schemas. */
export interface JsonSchema {
  type?: "object" | "array" | "string" | "number" | "integer" | "boolean" | "null"
  description?: string
  properties?: Record<string, JsonSchema>
  required?: readonly string[]
  items?: JsonSchema
  enum?: readonly JsonValue[]
  default?: JsonValue
  minimum?: number
  maximum?: number
  additionalProperties?: boolean | JsonSchema
}

export function isJsonObject(value: JsonValue): value is { [key: string]: JsonValue } {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

/**
 * Canonical JSON: object keys sorted, so equal values always stringify equally.
 * Used to derive stable, non-guessable keys (see PermissionCoordinator).
 */
export function canonicalJson(value: JsonValue): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null"
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`
  const keys = Object.keys(value).sort()
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k] ?? null)}`).join(",")}}`
}

/**
 * Recursively freeze a JSON value.
 *
 * The coordinator freezes the validated input so that the object evaluated for
 * permission is provably the same object handed to `execute` (TOOLS.md T9).
 */
export function deepFreeze<T extends JsonValue>(value: T): T {
  if (value === null || typeof value !== "object") return value
  for (const key of Object.keys(value)) {
    const child = (value as { [key: string]: JsonValue })[key]
    if (child !== undefined) deepFreeze(child)
  }
  return Object.freeze(value)
}
