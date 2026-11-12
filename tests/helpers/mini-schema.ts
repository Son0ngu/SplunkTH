/**
 * A JSON Schema checker for exactly the keywords the action schema generates.
 * An unknown keyword throws, so a schema this helper cannot check fails loudly.
 */

const KEYWORDS = new Set([
  "type",
  "const",
  "enum",
  "properties",
  "required",
  "additionalProperties",
  "items",
  "minItems",
  "minLength",
  "minimum",
  "maximum",
  "anyOf",
])

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

function hasType(type: unknown, value: unknown): boolean {
  switch (type) {
    case "object":
      return isObject(value)
    case "array":
      return Array.isArray(value)
    case "string":
      return typeof value === "string"
    case "number":
      return typeof value === "number" && Number.isFinite(value)
    case "integer":
      return Number.isInteger(value)
    default:
      throw new Error(`mini-schema does not know type "${String(type)}"`)
  }
}

export function schemaErrors(schema: unknown, value: unknown, path = "$"): string[] {
  if (!isObject(schema)) throw new Error(`mini-schema: the schema at ${path} is not an object`)
  for (const keyword of Object.keys(schema)) {
    if (!KEYWORDS.has(keyword)) throw new Error(`mini-schema does not know keyword "${keyword}"`)
  }
  const errors: string[] = []

  if (Array.isArray(schema.anyOf)) {
    const branches = schema.anyOf.map((branch) => schemaErrors(branch, value, path))
    if (!branches.some((branch) => branch.length === 0)) {
      errors.push(`${path}: matches no alternative (${branches.map((branch) => branch[0]).join(" | ")})`)
    }
  }
  if ("const" in schema && schema.const !== value) {
    errors.push(`${path}: must be ${JSON.stringify(schema.const)}`)
  }
  if (Array.isArray(schema.enum) && !schema.enum.includes(value)) {
    errors.push(`${path}: ${JSON.stringify(value)} is not one of the allowed values`)
  }
  if ("type" in schema && !hasType(schema.type, value)) {
    errors.push(`${path}: must be of type ${String(schema.type)}`)
    return errors
  }
  if (typeof value === "string" && typeof schema.minLength === "number" && value.length < schema.minLength) {
    errors.push(`${path}: is shorter than ${schema.minLength}`)
  }
  if (typeof value === "number") {
    if (typeof schema.minimum === "number" && value < schema.minimum) errors.push(`${path}: is below ${schema.minimum}`)
    if (typeof schema.maximum === "number" && value > schema.maximum) errors.push(`${path}: is above ${schema.maximum}`)
  }
  if (Array.isArray(value)) {
    if (typeof schema.minItems === "number" && value.length < schema.minItems) {
      errors.push(`${path}: has fewer than ${schema.minItems} item(s)`)
    }
    if (schema.items !== undefined) {
      value.forEach((item, index) => errors.push(...schemaErrors(schema.items, item, `${path}[${index}]`)))
    }
  }
  if (isObject(value)) {
    const properties = isObject(schema.properties) ? schema.properties : {}
    for (const name of Array.isArray(schema.required) ? schema.required : []) {
      if (!(String(name) in value)) errors.push(`${path}.${String(name)}: is required`)
    }
    for (const [name, item] of Object.entries(value)) {
      if (name in properties) errors.push(...schemaErrors(properties[name], item, `${path}.${name}`))
      else if (schema.additionalProperties === false) errors.push(`${path}.${name}: is not an allowed property`)
    }
  }
  return errors
}
