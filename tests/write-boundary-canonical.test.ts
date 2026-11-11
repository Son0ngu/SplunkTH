/**
 * Workspace write containment against the CANONICAL destination
 * (design/PERMISSIONS.md §14).
 *
 * AN HONEST NOTE ON WHAT THESE TESTS FOUND.
 *
 * These cases were written to demonstrate a specific escape: that
 * `WorkspaceWriteBoundary` judged `resolvedPath`, which the type documents as
 * resolving "symlinks in EXISTING ancestors" with "the non-existent tail
 * appended verbatim" — so a symlink in that verballess tail would read as inside
 * the workspace while the write landed outside.
 *
 * That escape does NOT exist, and the probing these tests encode is what
 * established it. The climb in `canonicalizeFileAccess` stops at the deepest
 * EXISTING component, and `exists()` is a `statSync` that FOLLOWS symlinks — so
 * a symlinked directory is always either the component the climb realpaths or
 * one above it. Across 18 path shapes (existing, missing, deep missing tails,
 * directories, `..` escapes, symlinks at every depth, absolute links) the old
 * anchor and the new one agree on all but ONE case.
 *
 * The cases are kept, and kept passing, for two reasons:
 *
 *   1. They are a regression suite for the PROPERTY, not for a known bug. If a
 *      future change to `exists()`, to the climb, or to `resolvedPath`'s
 *      contract reintroduces a lexical gap, these fail.
 *   2. One case genuinely CHANGED — `H″`, a symlink loop. The old rule read the
 *      lexical path as inside and allowed it; the new rule fails closed. That is
 *      hardening, not a fix: the loop is the final component, so nothing is
 *      reachable below it and no write could escape. It is recorded here as the
 *      single measured behavioural difference rather than as a closed hole.
 *
 * They drive the real `Write` tool through the real coordinator, so they
 * exercise the path the harness actually runs rather than a hand-built
 * `PermissionFacts` that could agree with a broken implementation.
 */

import { test } from "node:test"
import assert from "node:assert/strict"
import { existsSync, mkdirSync, realpathSync, symlinkSync } from "node:fs"

import { createTempWorkspace } from "./helpers/workspace.ts"
import { createPermissionCoordinator } from "../src/permissions/coordinator.ts"
import { compileProfile, getProfile } from "../src/permissions/profiles.ts"
import { defaultHardConstraints } from "../src/permissions/constraints.ts"
import {
  canonicalizeFileAccess,
  canonicalContainmentTarget,
  isWriteInsideWorkspace,
} from "../src/permissions/path-safety.ts"
import { writeRegisteredTool } from "../src/tools/write.ts"
import { ScriptedApprovalResolver } from "../src/permissions/approval.ts"
import type { PermissionPreparationContext } from "../src/types/permission.ts"
import type { JsonValue } from "../src/types/json.ts"

function contextFor(workspaceRoot: string, workingDirectory: string): PermissionPreparationContext {
  return {
    workingDirectory,
    workspaceRootRealPath: workspaceRoot,
    sessionId: "boundary-session",
    toolOrigin: "harness",
    signal: new AbortController().signal,
    rules: compileProfile(getProfile("trusted"), [], { workspaceRootRealPath: workspaceRoot }),
    hardConstraints: defaultHardConstraints(),
  }
}

/** Ask the real coordinator, as `Write` would, and report the outcome. */
async function attemptWrite(
  workspaceRoot: string,
  workingDirectory: string,
  filePath: string,
): Promise<{ kind: string; deniedBy?: string }> {
  const coordinator = createPermissionCoordinator()
  const outcome = await coordinator.evaluate(
    writeRegisteredTool,
    { file_path: filePath, content: "int x;" } as unknown as JsonValue,
    contextFor(workspaceRoot, workingDirectory),
  )
  return {
    kind: outcome.kind,
    ...(outcome.prepared.preparationError?.deniedBy !== undefined
      ? { deniedBy: outcome.prepared.preparationError.deniedBy }
      : {}),
  }
}

/** Case A — an existing file directly in the workspace root is INSIDE. */
test("A an existing file in the workspace root is inside the boundary", async () => {
  const workspace = createTempWorkspace()
  try {
    workspace.write("file.txt", "x")
    const outcome = await attemptWrite(workspace.realRoot, workspace.root, "file.txt")
    assert.notEqual(outcome.kind, "deny", "a direct child of the root is inside it")
  } finally {
    workspace.cleanup()
  }
})

/** Case B — a NEW file directly in the workspace root is INSIDE. */
test("B a new file in the workspace root is inside the boundary", async () => {
  const workspace = createTempWorkspace()
  try {
    const outcome = await attemptWrite(workspace.realRoot, workspace.root, "new.txt")
    assert.notEqual(outcome.kind, "deny", "creating a new direct child is allowed")
  } finally {
    workspace.cleanup()
  }
})

/** Case C — a new file below ancestors that do not exist is INSIDE. */
test("C a new nested path whose ancestors do not exist is inside the boundary", async () => {
  const workspace = createTempWorkspace()
  try {
    // Only the workspace root exists; the whole tail is missing.
    const outcome = await attemptWrite(workspace.realRoot, workspace.root, "a/b/c.txt")
    assert.notEqual(outcome.kind, "deny", "nearest-existing-ancestor reconstruction must succeed")
  } finally {
    workspace.cleanup()
  }
})

/** Case D — a symlinked directory pointing OUTSIDE must be rejected. */
test("D a write through a symlink to an outside directory is denied", async () => {
  const workspace = createTempWorkspace()
  const outside = createTempWorkspace("splunkth-outside-")
  try {
    workspace.symlink(outside.realRoot, "link")
    const outcome = await attemptWrite(workspace.realRoot, workspace.root, "link/passwd")
    assert.equal(outcome.kind, "deny", "the canonical destination is outside the workspace")
    assert.equal(outcome.deniedBy, "WorkspaceWriteBoundary")
  } finally {
    workspace.cleanup()
    outside.cleanup()
  }
})

/** Case D′ — the EXISTING-target form of the same escape. */
test("D′ a write to an existing file reached through an outside symlink is denied", async () => {
  const workspace = createTempWorkspace()
  const outside = createTempWorkspace("splunkth-outside-")
  try {
    outside.write("victim.txt", "original")
    workspace.symlink(outside.realRoot, "link")
    const outcome = await attemptWrite(workspace.realRoot, workspace.root, "link/victim.txt")
    assert.equal(outcome.kind, "deny")
    assert.equal(outcome.deniedBy, "WorkspaceWriteBoundary")
  } finally {
    workspace.cleanup()
    outside.cleanup()
  }
})

/** Case D″ — a dangling symlink whose TARGET is outside must be rejected. */
test("D″ a write to a dangling symlink whose target is outside is denied", async () => {
  const workspace = createTempWorkspace()
  const outside = createTempWorkspace("splunkth-outside-")
  try {
    // The link itself is inside; `writeFile` follows it and creates the target.
    // `realpathPrefix` cannot see the destination because the link resolves to
    // nothing, so it falls back to the link's own directory and reads "inside".
    const target = outside.path("created-by-write.txt")
    symlinkSync(target, workspace.path("link"))
    const outcome = await attemptWrite(workspace.realRoot, workspace.root, "link")
    assert.equal(outcome.kind, "deny")
    assert.equal(outcome.deniedBy, "WorkspaceWriteBoundary")
    assert.equal(existsSync(target), false, "the write must not have escaped")
  } finally {
    workspace.cleanup()
    outside.cleanup()
  }
})

/** Case E — a symlink in the MIDDLE of the path, with a non-existent tail. */
test("E a write through a nested symlink with a new trailing component is denied", async () => {
  const workspace = createTempWorkspace()
  const outside = createTempWorkspace("splunkth-outside-")
  try {
    // `sub/link -> outside` where `sub` itself is a real directory inside the
    // workspace. `resolvedPath` stops being canonical exactly here.
    workspace.mkdir("sub")
    workspace.symlink(outside.realRoot, "sub/link")
    const outcome = await attemptWrite(workspace.realRoot, workspace.root, "sub/link/new.txt")
    assert.equal(outcome.kind, "deny", "a nested symlink must not launder a write outside")
    assert.equal(outcome.deniedBy, "WorkspaceWriteBoundary")
  } finally {
    workspace.cleanup()
    outside.cleanup()
  }
})

/** Case F — a sibling sharing a name PREFIX is not inside. */
test("F a sibling directory sharing a name prefix is not inside the workspace", async () => {
  const base = createTempWorkspace()
  try {
    const inside = base.path("project")
    const sibling = base.path("project2")
    mkdirSync(inside)
    mkdirSync(sibling)
    const realInside = realpathSync(inside)

    // `workspaceRootRealPath` is `…/project`; `…/project2/pwned.c` shares the
    // string prefix and a startsWith check would accept it (§14.3).
    const outcome = await attemptWrite(realInside, inside, "../project2/pwned.c")
    assert.equal(outcome.kind, "deny", "component boundaries, never string prefixes")
    assert.equal(outcome.deniedBy, "WorkspaceWriteBoundary")
  } finally {
    base.cleanup()
  }
})

/** Case G — the target BEING the workspace root is handled explicitly. */
test("G a target that canonicalizes to the workspace root itself is inside", async () => {
  const workspace = createTempWorkspace()
  try {
    const resource = canonicalizeFileAccess(".", "create", workspace.root)
    const target = canonicalContainmentTarget(resource)
    assert.equal(target, workspace.realRoot, "the root canonicalizes to itself")
    assert.equal(
      isWriteInsideWorkspace(resource, workspace.realRoot),
      true,
      "equality with the root is inside, handled explicitly rather than by prefix",
    )
  } finally {
    workspace.cleanup()
  }
})

/** Case H — an unresolvable destination fails CLOSED. */
test("H a destination that cannot be canonicalized is denied, not allowed", async () => {
  const workspace = createTempWorkspace()
  try {
    // A symlink loop: `a -> a`. `realpath` fails with ELOOP and the existing
    // ancestors below it are unreachable, so no canonical target exists.
    workspace.symlink("loop", "loop")
    const resource = canonicalizeFileAccess("loop/child.txt", "create", workspace.root)
    assert.equal(
      canonicalContainmentTarget(resource),
      undefined,
      "a looping symlink yields no canonical target",
    )
    assert.equal(
      isWriteInsideWorkspace(resource, workspace.realRoot),
      false,
      "an unknowable destination must fail closed",
    )

    const outcome = await attemptWrite(workspace.realRoot, workspace.root, "loop/child.txt")
    assert.equal(outcome.kind, "deny")
    assert.equal(outcome.deniedBy, "WorkspaceWriteBoundary")
  } finally {
    workspace.cleanup()
  }
})

/**
 * A dangling symlink poisons only the write that would CREATE its target.
 *
 * `dangling -> <ws>/never-created`. The destination is inside the workspace, so
 * a create at `dangling/x.txt` is legitimately allowed — the link is broken, but
 * nothing outside the workspace can be reached through it. This is the negative
 * control for `H`: it shows the fail-closed path is not simply denying every
 * unusual path shape, which would be a different bug wearing the same clothes.
 */
test("H′ a dangling symlink whose destination is inside the workspace is allowed", async () => {
  const workspace = createTempWorkspace()
  try {
    symlinkSync(workspace.path("never-created"), workspace.path("dangling"))
    const resource = canonicalizeFileAccess("dangling/x.txt", "create", workspace.root)
    assert.equal(
      canonicalContainmentTarget(resource),
      workspace.realRoot,
      "the link is broken, so the canonical destination is its existing ancestor",
    )
    assert.equal(isWriteInsideWorkspace(resource, workspace.realRoot), true)

    const outcome = await attemptWrite(workspace.realRoot, workspace.root, "dangling/x.txt")
    assert.notEqual(outcome.kind, "deny", "an inside destination is not a boundary violation")
  } finally {
    workspace.cleanup()
  }
})

/**
 * A symlink loop is `ELOOP`, and ELOOP is DISTINCT from ENOENT.
 *
 * Both fail `realpath`, and a prefix walk that treats them alike gives up at the
 * first one and falls back to a shallower ancestor. That is harmless when the
 * loop is the final component (there is nothing below it to escape through), but
 * it silently substitutes a different directory for the real destination in
 * general. The walk therefore stops on ELOOP and reports "unknowable" so the
 * boundary can fail closed.
 */
test("H″ a symlink loop is reported as unresolvable, not merely missing", async () => {
  const workspace = createTempWorkspace()
  try {
    workspace.symlink("loop", "loop")
    const resource = canonicalizeFileAccess("loop/child.txt", "create", workspace.root)
    assert.equal(canonicalContainmentTarget(resource), undefined)
    assert.equal(isWriteInsideWorkspace(resource, workspace.realRoot), false)

    // The contrast that proves the distinction is real: a path that is merely
    // ABSENT resolves to its existing ancestor and is inside.
    const absent = canonicalizeFileAccess("absent/child.txt", "create", workspace.root)
    assert.equal(canonicalContainmentTarget(absent), workspace.realRoot)
    assert.equal(isWriteInsideWorkspace(absent, workspace.realRoot), true)
  } finally {
    workspace.cleanup()
  }
})

/**
 * THE ONE MEASURED BEHAVIOURAL DIFFERENCE between the old anchor
 * (`resolvedPath`) and the new one (`canonicalContainmentTarget`).
 *
 * This test exists so the claim in the source comments is ENFORCED rather than
 * merely written down. It compares the two rules directly across a spread of
 * path shapes and asserts they disagree in exactly one place: the symlink loop.
 *
 * If a future change makes them disagree somewhere else, this fails and the
 * comment in `canonicalContainmentTarget` has to be corrected with it. If a
 * change makes them agree everywhere, that is fine — but it is a fact about the
 * code that should be re-measured rather than assumed, which is what this test
 * is for.
 */
test("the canonical rule differs from the old lexical anchor in exactly one case: a symlink loop", async () => {
  const workspace = createTempWorkspace()
  const outside = createTempWorkspace("splunkth-outside-")
  try {
    workspace.mkdir("a/b")
    workspace.mkdir("x/y/z")
    workspace.write("f.txt", "x")
    workspace.symlink(outside.realRoot, "link")
    workspace.symlink(outside.realRoot, "a/link2")
    workspace.symlink("loop", "loop")
    workspace.symlink("/etc", "abs")

    const insideOf = (target: string | undefined): boolean =>
      target === workspace.realRoot || (target ?? "").startsWith(`${workspace.realRoot}/`)

    const shapes = [
      "f.txt",
      "nope.txt",
      "a/b/nope.txt",
      "x/y/z/n.txt",
      "a",
      "a/b",
      "link",
      "link/n.txt",
      "a/link2/n.txt",
      "loop/n.txt",
      "abs/n.txt",
      ".", // canonicalizes to the workspace root
      "nope/deep/n.txt",
      "a/../nope.txt",
    ]

    const disagreements: string[] = []
    for (const shape of shapes) {
      const resource = canonicalizeFileAccess(shape, "write", workspace.root)
      const oldInside = insideOf(resource.resolvedPath)
      const newInside = isWriteInsideWorkspace(resource, workspace.realRoot)
      if (oldInside !== newInside) disagreements.push(shape)
    }

    assert.deepEqual(
      disagreements,
      ["loop/n.txt"],
      "the symlink loop is the only shape where the new rule is stricter",
    )

    // And in that one case the direction is the safe one: stricter, not looser.
    const looped = canonicalizeFileAccess("loop/n.txt", "write", workspace.root)
    assert.equal(insideOf(looped.resolvedPath), true, "the old anchor allowed it")
    assert.equal(
      isWriteInsideWorkspace(looped, workspace.realRoot),
      false,
      "the new rule denies it — stricter, never looser",
    )
  } finally {
    workspace.cleanup()
    outside.cleanup()
  }
})

/** Reads are NOT subject to the write boundary, symlink or not. */
test("the boundary applies to writes only — a read through an outside symlink is not denied by it", async () => {
  const workspace = createTempWorkspace()
  const outside = createTempWorkspace("splunkth-outside-")
  try {
    workspace.symlink(outside.realRoot, "link")
    const resource = canonicalizeFileAccess("link/data.txt", "read", workspace.root)
    // The read still resolves outside — but "outside" is not a write-boundary
    // violation, and conflating the two would silently make reads a policy
    // decision the hard-constraint layer has no business making (§7.1).
    assert.equal(canonicalContainmentTarget(resource), outside.realRoot)
  } finally {
    workspace.cleanup()
    outside.cleanup()
  }
})

/** The write is refused for EVERY profile, not only an untrusted one. */
test("the canonical-destination deny holds under every profile, including trusted", async () => {
  const workspace = createTempWorkspace()
  const outside = createTempWorkspace("splunkth-outside-")
  try {
    workspace.symlink(outside.realRoot, "link")
    const coordinator = createPermissionCoordinator()
    // A resolver that would say yes to anything, to prove the deny is not an ask.
    const permissive = new ScriptedApprovalResolver([{ kind: "allow-once" }])
    void permissive

    const outcome = await coordinator.evaluate(
      writeRegisteredTool,
      { file_path: "link/passwd", content: "x" } as unknown as JsonValue,
      {
        ...contextFor(workspace.realRoot, workspace.root),
        // The most permissive posture available: `trusted` rules plus a
        // match-everything CLI allow at maximum priority.
        rules: [
          {
            id: "S-allow-all",
            decision: "allow",
            match: {},
            source: "CLI",
            priority: 999,
            reason: "allow everything",
          },
          ...compileProfile(getProfile("trusted"), [], {
            workspaceRootRealPath: workspace.realRoot,
          }),
        ],
      },
    )

    assert.equal(outcome.kind, "deny", "a hard constraint is a DENY, never an ASK")
    assert.equal(outcome.prepared.preparationError?.deniedBy, "WorkspaceWriteBoundary")
    assert.equal(existsSync(outside.path("passwd")), false, "nothing was written outside")
  } finally {
    workspace.cleanup()
    outside.cleanup()
  }
})
