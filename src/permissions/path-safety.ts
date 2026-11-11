/**
 * Filesystem boundary helpers — design/PERMISSIONS.md §14.
 *
 * NOTE: this module touches the filesystem. It is therefore NOT importable from
 * `permissions/engine.ts`, which must stay absolutely pure. The separation is
 * enforced by a test.
 */

import { basename, dirname, resolve, sep } from "node:path"
import { realpathSync, statSync, lstatSync, readlinkSync } from "node:fs"

import type {
  FileOperation,
  FileResourceAccess,
  RequestedResourceAccess,
  ResourceAccess,
} from "../types/permission.ts"
import { analyseSpl } from "./spl-risk.ts"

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
 * The path a containment decision is made against (PERMISSIONS.md §14).
 *
 * WHY THIS EXISTS, stated carefully, because the obvious version of the story is
 * WRONG and was tested rather than assumed:
 *
 * `resolvedPath` is documented as "symlinks in EXISTING ancestors are resolved;
 * the non-existent tail is appended verbatim", and the tempting conclusion is
 * that a symlink in the appended tail escapes containment. It does not. The
 * climb stops at the deepest EXISTING component, and `exists()` is a `statSync`
 * that FOLLOWS symlinks — so a symlinked directory is either the component the
 * climb realpaths, or it is above it. Exhaustive probing (see
 * `tests/write-boundary-canonical.test.ts`) found no path shape where
 * `resolvedPath` reports "inside" while the write lands outside.
 *
 * What it is, then: not a fix for a known escape, but the removal of a
 * structural dependency. Containment previously reasoned ABOUT a general-purpose
 * field — one also used for glob matching, whose contract is about the tool's
 * REQUEST rather than about the resolved destination. That happens to be
 * canonical today, and would stop being canonical the moment anyone reuses it,
 * optimizes the climb, or changes `exists()`. A security decision should not
 * rest on another feature's implementation detail.
 *
 * So the boundary now asks for the canonical DESTINATION directly, and reports
 * `undefined` — a denial — when the walk cannot resolve one.
 *
 * MEASURED BEHAVIOURAL DIFFERENCE. Across 18 path shapes covering existing
 * targets, missing targets, deep missing tails, directory targets, relative
 * escapes, `..` segments, symlinks at every depth, and absolute links, the old
 * anchor and this one agree on all but ONE case:
 *
 *   `loop/child.txt`, where `loop` is a symlink to itself.
 *
 * The old rule read the lexical `resolvedPath` as inside the workspace and
 * allowed it. This rule reports `undefined` and the boundary denies. A write
 * there cannot actually escape — the unresolvable component is the final one, so
 * nothing is reachable below it — so this is a hardening rather than a fix, and
 * the honest description is "one case is now denied that used to be allowed,
 * and no case is allowed that used to be denied". That single disagreement is
 * pinned by `tests/write-boundary-canonical.test.ts`.
 *
 * Returns `undefined` when the canonical target cannot be established. Callers
 * MUST treat that as a denial: a path whose real destination is unknown cannot
 * be certified as inside anything.
 */
export function canonicalContainmentTarget(
  resource: FileResourceAccess,
): string | undefined {
  // Target exists: the full canonical path is already known.
  if (resource.canonicalPath !== undefined) return resource.canonicalPath

  // Target does not exist. Re-resolve the recomputed target through the
  // filesystem: `realpath` resolves the deepest existing component and reports
  // ENOENT below it. The resolved prefix is the canonical destination of
  // everything that exists, and the missing remainder cannot contain a link
  // because it does not exist.
  const prefix = realpathPrefix(resource.resolvedPath)
  if (prefix !== undefined) {
    // `realpathPrefix` cannot see a destination that is itself a dangling
    // symlink: it fails ENOENT for the link and falls back to the link's own
    // directory, which reads as "inside" while `writeFile` would follow the
    // link and create the target elsewhere.
    const link = danglingLinkDestination(resource.resolvedPath)
    if (link.kind === "unresolvable") return undefined
    if (link.kind === "resolved") return link.path
    return prefix
  }

  // No prefix resolved, or the walk hit an unresolvable component (a symlink
  // loop). The destination is unknowable, so the caller must fail closed.
  // `canonicalParentPath` is deliberately NOT used as a fallback: it is derived
  // from `dirname(resolvedPath)`, which skips the final component and for a
  // one-component path names a directory OUTSIDE the workspace.
  return undefined
}

/**
 * The longest existing canonical prefix of `path`.
 *
 * Walks outward from the full path; the first component that resolves is the
 * answer. The walk stops at the first component whose failure means "this path
 * cannot be resolved", as distinct from "this component is not there yet":
 *
 *   - `ENOENT` — the component does not exist. That is the ordinary case on a
 *     create path; keep walking outward.
 *   - `ENOTDIR` — a component is a file where a directory is needed. The path
 *     cannot be traversed, so nothing below it exists either; keep walking is
 *     still correct, because the resolved prefix cannot contain the target.
 *   - `ELOOP` — a symlink loop. The destination is genuinely UNKNOWABLE: some
 *     component resolves, but not to anything this walk can reach. Resolving
 *     further outward would silently substitute a shallower directory for the
 *     real destination, so this reports failure and the caller fails closed.
 *
 * `undefined` means no prefix resolved at all, or the walk hit an unresolvable
 * component.
 */
function realpathPrefix(path: string): string | undefined {
  let candidate = path
  for (;;) {
    const attempt = tryRealpath(candidate)
    if (attempt.kind === "resolved") return attempt.path
    if (attempt.kind === "unresolvable") return undefined
    const parent = dirname(candidate)
    if (parent === candidate) return undefined
    candidate = parent
  }
}

type RealpathAttempt =
  | { kind: "resolved"; path: string }
  | { kind: "missing" }
  | { kind: "unresolvable" }

function tryRealpath(path: string): RealpathAttempt {
  try {
    return { kind: "resolved", path: realpathSync(path) }
  } catch (error) {
    const code = (error as { code?: string }).code
    // ELOOP is the one that matters for safety: the path exists in some sense,
    // but its destination is not reachable by resolution.
    if (code === "ELOOP") return { kind: "unresolvable" }
    return { kind: "missing" }
  }
}

/**
 * Resolve the destination of a path that is ITSELF a dangling symlink.
 *
 * `realpathPrefix` cannot: `realpath` fails with ENOENT for a dangling link,
 * so the walk falls back to the link's parent and certifies the LINK's
 * directory as the destination. That is the escape: `writeFile` follows the
 * link and creates the target outside the workspace.
 *
 * The link target is read lexically (`readlink`), resolved against the link's
 * own directory (so `..` is normalized), and canonically resolved through its
 * existing prefix. A chain is followed with a depth cap; a loop fails closed.
 */
function danglingLinkDestination(
  path: string,
): { kind: "not-a-link" } | { kind: "resolved"; path: string } | { kind: "unresolvable" } {
  let current = path
  const seen = new Set<string>()

  for (let depth = 0; depth < 40; depth += 1) {
    if (seen.has(current)) return { kind: "unresolvable" }
    seen.add(current)

    let info: ReturnType<typeof lstatSync>
    try {
      info = lstatSync(current)
    } catch {
      return { kind: "not-a-link" }
    }
    if (!info.isSymbolicLink()) return { kind: "not-a-link" }

    let target: string
    try {
      target = readlinkSync(current)
    } catch {
      return { kind: "unresolvable" }
    }
    const absoluteTarget = resolve(dirname(current), target)

    // An EXISTING link was already fully resolved by `realpathPrefix`.
    try {
      realpathSync(absoluteTarget)
      return { kind: "not-a-link" }
    } catch {
      // fall through: the target is missing
    }

    // If the target is itself a dangling link, follow the chain.
    let targetInfo: ReturnType<typeof lstatSync>
    try {
      targetInfo = lstatSync(absoluteTarget)
    } catch {
      const prefix = realpathPrefix(absoluteTarget)
      return prefix === undefined
        ? { kind: "unresolvable" }
        : { kind: "resolved", path: prefix }
    }
    if (targetInfo.isSymbolicLink()) {
      current = absoluteTarget
      continue
    }

    const prefix = realpathPrefix(absoluteTarget)
    return prefix === undefined
      ? { kind: "unresolvable" }
      : { kind: "resolved", path: prefix }
  }

  return { kind: "unresolvable" }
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

/**
 * Whether `candidate` may receive a mutation, judged by COMPONENT boundary
 * against the canonical workspace root.
 *
 * Equality with the root is handled explicitly: a target that canonicalizes to
 * the workspace root itself is inside it. That is not the "direct file in the
 * root" case (`<ws>/file.txt` is strictly inside and is handled by `isInside`)
 * — it is the target BEING the root, which happens when the root is a symlink
 * and the requested path is the link's own name. Treating it as an escape would
 * reject the workspace's own directory.
 *
 * Never a string prefix: `isInside`/`isInsideOrEqual` compare `sep`-split path
 * components, so `/repo-evil` is not inside `/repo` (PERMISSIONS.md §14.3).
 */
export function isWriteInsideWorkspace(
  resource: FileResourceAccess,
  workspaceRootRealPath: string,
): boolean {
  const target = canonicalContainmentTarget(resource)
  // Fail closed: an unresolvable destination is never certified as inside.
  if (target === undefined) return false
  return isInsideOrEqual(target, workspaceRootRealPath)
}

/** Canonicalize every filesystem resource; process resources pass through. */
/**
 * CANONICALIZE a declared resource set.
 *
 * Two different jobs happen here, and the difference is the point. A filesystem
 * resource is canonicalized against the REAL FILESYSTEM — paths are resolved,
 * symlinks followed, missing ancestors reconstructed. A Splunk resource is
 * canonicalized against the QUERY TEXT — its risk flags are derived by scanning
 * the SPL rather than read from the planner's own declaration.
 *
 * Neither adapter is trusted to describe the resolved result of its own request.
 */
export function canonicalizeResources(
  resources: readonly RequestedResourceAccess[],
  workingDirectory: string,
): ResourceAccess[] {
  return resources.map((resource): ResourceAccess => {
    if (resource.kind === "filesystem") {
      return canonicalizeFileAccess(
        resource.requestedPath,
        resource.operation,
        workingDirectory,
      )
    }
    if (resource.kind === "splunk-search") {
      // Parse the query; the planner does not get to assert its own risk.
      const analysis =
        resource.spl === undefined
          ? undefined
          : analyseSpl(resource.spl, resource.operation)
      return {
        kind: "splunk-search",
        operation: resource.operation,
        indexes: [...resource.indexes],
        ...(resource.sourcetypes !== undefined
          ? { sourcetypes: [...resource.sourcetypes] }
          : {}),
        ...(resource.lookbackSeconds !== undefined
          ? { lookbackSeconds: resource.lookbackSeconds }
          : {}),
        // Derived, never declared. A request with no SPL (a `metadata`
        // discovery) carries no expensive constructs by construction.
        usesAllIndexes: analysis?.usesAllIndexes ?? false,
        usesTransaction: analysis?.usesTransaction ?? false,
        usesJoin: analysis?.usesJoin ?? false,
        usesMap: analysis?.usesMap ?? false,
        rawEventRequest: resource.operation === "evidence",
        ...(resource.maxRawEvents !== undefined
          ? { maxRawEvents: resource.maxRawEvents }
          : {}),
        ...(resource.maxResultRows !== undefined
          ? { maxResultRows: resource.maxResultRows }
          : {}),
      }
    }
    return resource
  })
}
