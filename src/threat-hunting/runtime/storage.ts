import {
  chmodSync,
  mkdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs"
import { dirname, resolve, sep } from "node:path"

let temporaryCounter = 0

export function assertArtifactId(value: string, label: string): void {
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/.test(value)) {
    throw new Error(`${label} contains characters that are unsafe for an artifact path`)
  }
}

export function childPath(directory: string, name: string): string {
  const root = resolve(directory)
  const target = resolve(root, name)
  if (!target.startsWith(`${root}${sep}`)) {
    throw new Error("artifact path escaped its store root")
  }
  return target
}

export function readJsonFile(path: string): unknown {
  return JSON.parse(readFileSync(path, "utf8")) as unknown
}

export function writeJsonAtomic(path: string, value: unknown): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  temporaryCounter += 1
  const temporary = `${path}.${process.pid}.${Date.now()}.${temporaryCounter}.tmp`
  try {
    writeFileSync(temporary, `${JSON.stringify(value, null, 2)}\n`, {
      encoding: "utf8",
      mode: 0o600,
    })
    chmodSync(temporary, 0o600)
    renameSync(temporary, path)
  } catch (error) {
    try {
      unlinkSync(temporary)
    } catch {
      // Best-effort cleanup. The original write error is more useful.
    }
    throw error
  }
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

