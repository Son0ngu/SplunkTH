/**
 * Test helper: a temporary workspace on the real filesystem.
 *
 * Tests use real files rather than mocked paths on purpose. The permission
 * boundary decisions under test (realpath, symlinks, nearest existing ancestor)
 * are only meaningful against a real filesystem.
 */

import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { realpathSync } from "node:fs"

export interface TempWorkspace {
  root: string
  /** Realpath of the root — what the harness computes at session start. */
  realRoot: string
  path(...parts: string[]): string
  real(...parts: string[]): string
  write(relativePath: string, content: string): string
  mkdir(relativePath: string): string
  symlink(target: string, linkPath: string): void
  cleanup(): void
}

export function createTempWorkspace(prefix = "splunkth-test-"): TempWorkspace {
  // realpath the tmpdir itself: on some systems it is reached through a symlink
  // (macOS /var -> /private/var), and an unresolved base would make containment
  // assertions meaningless.
  const base = realpathSync(mkdtempSync(join(realpathSync(tmpdir()), prefix)))

  return {
    root: base,
    realRoot: base,
    path: (...parts) => join(base, ...parts),
    real: (...parts) => join(base, ...parts),
    write(relativePath, content) {
      const absolute = join(base, relativePath)
      mkdirSync(dirname(absolute), { recursive: true })
      writeFileSync(absolute, content, "utf8")
      return absolute
    },
    mkdir(relativePath) {
      const absolute = join(base, relativePath)
      mkdirSync(absolute, { recursive: true })
      return absolute
    },
    symlink(target, linkPath) {
      symlinkSync(target, join(base, linkPath))
    },
    cleanup() {
      rmSync(base, { recursive: true, force: true })
    },
  }
}

/** A second directory outside the workspace, for boundary tests. */
export function _unusedCreateOutsideDir(): { path: string; cleanup: () => void } {
  const base = realpathSync(mkdtempSync(join(realpathSync(tmpdir()), "splunkth-outside-")))
  return {
    path: base,
    cleanup: () => rmSync(base, { recursive: true, force: true }),
  }
}

export function neverAborted(): AbortSignal {
  return new AbortController().signal
}
