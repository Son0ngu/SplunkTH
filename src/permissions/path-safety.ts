/**
 * Filesystem boundary helpers — design/PERMISSIONS.md §14.
 *
 * NOTE: this module touches the filesystem. It is therefore NOT importable from
 * `permissions/engine.ts`, which must stay absolutely pure. The separation is
 * enforced by a test.
 */

import { basename, dirname, resolve, sep } from "node:path"
import { realpathSync, statSync } from "node:fs"

import type {
  FileOperation,
  FileResourceAccess,
  RequestedResourceAccess,
  ResourceAccess,
} from "../types/permission.ts"

export class CanonicalizationError extends Error {
  override readonly name = "CanonicalizationError"
}

function components(absolutePath: string): string[] {
  return absolutePath.split(sep).filter((part) => part.length > 0)
}

/**
 * Component-boundary membership (PERMISSIONS.md §14.3).
 *
 * NEVER compare string prefixes:
 *   "/home/u/project2".startsWith("/home/u/project") === true  — WRONG
 *   isInside("/home/u/project2", "/home/u/project") === false  — right
 */
export function isInside(childReal: string, rootReal: string): boolean {
  const child = components(childReal)
  const root = components(rootReal)
  if (child.length <= root.length) return false
  for (let i = 0; i < root.length; i += 1) {
    if (child[i] !== root[i]) return false
  }
  return true
}

/**
 * `isInside`, but a path equal to the root also counts.
 *
 * A write to `<ws>/file.txt` has the workspace root as its parent, so the strict
 * form alone would reject it. See docs/IMPLEMENTATION.md for why the boundary
 * test anchors on the resolved target rather than on the parent.
 */
export function isInsideOrEqual(candidate: string, rootReal: string): boolean {
  if (candidate === rootReal) return true
  return isInside(candidate, rootReal)
}

function safeRealpath(path: string): string | undefined {
  try {
    return realpathSync(path)
  } catch {
    return undefined
  }
}

function exists(path: string): boolean {
  try {
    statSync(path)
    return true
  } catch {
    return false
  }
}

/**
 * Canonicalize one file access (PERMISSIONS.md §14.2).
 *
 * Climbs to the nearest EXISTING ancestor rather than assuming the immediate
 * parent exists — `/repo/new/a/b/file.txt` is legitimate when only `/repo`
 * exists. `resolve()` has already removed every `..`, so the reconstructed tail
 * can only append plain names below an already-resolved ancestor.
 *
 * @param workingDirectory base for relative paths. The design leaves this
 *   implicit as `cwd`; the harness passes it explicitly so the result never
 *   depends on ambient process state.
 */
export function canonicalizeFileAccess(
  requestedPath: string,
  operation: FileOperation,
  workingDirectory: string,
): FileResourceAccess {
  const absolute = resolve(workingDirectory, requestedPath)
  const tail: string[] = []
  let ancestor = absolute

  for (;;) {
    if (exists(ancestor)) break
    const parent = dirname(ancestor)
    if (parent === ancestor) {
      throw new CanonicalizationError(`no existing ancestor for ${requestedPath}`)
    }
    tail.unshift(basename(ancestor))
    ancestor = parent
  }

  const realAncestor = realpathSync(ancestor)

  // Target exists: resolve it completely. This is what catches a symlinked
  // directory pointing outside the workspace — the resolved target lands
  // outside, not the link's own path.
  if (tail.length === 0) {
    return {
      kind: "filesystem",
      operation,
      requestedPath,
      resolvedPath: realAncestor,
      canonicalPath: realAncestor,
      canonicalParentPath: safeRealpath(dirname(realAncestor)) ?? realAncestor,
    }
  }

  // Target does not exist: validate the tail, then rebuild below the resolved
  // ancestor WITHOUT resolving the non-existent remainder.
  for (const part of tail) {
    if (part === "" || part === "." || part === "..") {
      throw new CanonicalizationError(
        `refusing to reconstruct a path containing "${part}": ${requestedPath}`,
      )
    }
  }

  const resolvedTarget = [realAncestor, ...tail].join(sep)
  return {
    kind: "filesystem",
    operation,
    requestedPath,
    resolvedPath: resolvedTarget,
    // The target is absent, so there is no canonical path for it. `create`
    // likewise knows the target does not exist yet.
    canonicalPath: undefined,
    canonicalParentPath: safeRealpath(dirname(resolvedTarget)) ?? realAncestor,
  }
}

/** Canonicalize every filesystem resource; process resources pass through. */
export function canonicalizeResources(
  resources: readonly RequestedResourceAccess[],
  workingDirectory: string,
): ResourceAccess[] {
  return resources.map((resource) => {
    if (resource.kind !== "filesystem") return resource
    return canonicalizeFileAccess(
      resource.requestedPath,
      resource.operation,
      workingDirectory,
    )
  })
}
