import { createHash } from "node:crypto"

import { canonicalJson, type JsonValue } from "../../types/json.ts"

export function digestJson(value: JsonValue): string {
  return createHash("sha256").update(canonicalJson(value), "utf8").digest("hex")
}

