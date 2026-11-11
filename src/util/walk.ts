/**
 * Bounded, deterministic directory walker shared by `Glob` and `Grep`.
 *
 * Skips VCS metadata, dependency trees and build output by default: on a kernel
 * or driver tree those directories dominate the file count and are never what a
 * search means. Symlinked directories are not followed, so a cyclic link cannot
 * hang a walk.
 */

import { readdir } from "node:fs/promises"
import { join } from "node:path"

export const DEFAULT_IGNORED_DIRS: readonly string[] = [
  ".git",
  ".hg",
  ".svn",
  "node_modules",
  "dist",
  "build",
  "target",
  "coverage",
  "__pycache__",
  ".venv",
  ".mypy_cache",
  ".pytest_cache",
]

export interface WalkEntry {
  absolute: string
  /** Path relative to the walk root, using "/" separators. */
  relative: string
}

export interface WalkOptions {
  root: string
  signal: AbortSignal
  /** Hard cap on entries yielded, so a walk always terminates. */
  maxEntries: number
  ignoredDirs?: readonly string[]
}

export async function collectFiles(options: WalkOptions): Promise<WalkEntry[]> {
  const ignored = new Set(options.ignoredDirs ?? DEFAULT_IGNORED_DIRS)
  const results: WalkEntry[] = []
  const queue: Array<{ absolute: string; relative: string }> = [
    { absolute: options.root, relative: "" },
  ]

  while (queue.length > 0 && results.length < options.maxEntries) {
    if (options.signal.aborted) break
    const current = queue.shift()
    if (current === undefined) break

    let entries
    try {
      entries = await readdir(current.absolute, { withFileTypes: true })
    } catch {
      continue
    }

    // Sorted so the walk is deterministic regardless of filesystem order.
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))

    for (const entry of entries) {
      if (results.length >= options.maxEntries) break
      if (options.signal.aborted) break

      const relative = current.relative === "" ? entry.name : `${current.relative}/${entry.name}`
      const absolute = join(current.absolute, entry.name)

      if (entry.isDirectory()) {
        if (ignored.has(entry.name)) continue
        queue.push({ absolute, relative })
        continue
      }
      if (entry.isSymbolicLink()) continue
      if (!entry.isFile()) continue

      results.push({ absolute, relative })
    }
  }

  return results
}
