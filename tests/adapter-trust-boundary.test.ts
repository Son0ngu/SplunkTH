/**
 * The adapter trust boundary (design/PERMISSIONS.md §6, §12.3, invariant P11).
 *
 * An adapter is the ONLY component that says what a tool wants to touch. It is
 * trusted to describe the REQUEST — "this tool wants to write this path" — and
 * is deliberately NOT trusted to describe the RESULT of resolving that request.
 *
 * The distinction is the whole boundary:
 *
 *   requestedPath     what the tool asked for          → adapter's job
 *   resolvedPath      absolute, lexically normalized  → coordinator's job
 *   canonicalPath     realpath'd, exists              → coordinator's job
 *   workspace membership                              → coordinator's job
 *
 * If an adapter could supply the canonical fields, a careless or hostile one
 * would simply assert `canonicalPath = <something inside the workspace>` and the
 * write boundary would be decorative. This file attacks that directly: it builds
 * adapters that try every route to self-assert containment, and asserts the
 * coordinator recomputes rather than believes.
 *
 * The TypeScript types already make the fields unavailable. These tests exist
 * because a type is not a runtime control — `as` casts, JS callers, and future
 * refactors all get past a type — so the coordinator must recompute regardless
 * of what it was handed.
 */

import { test } from "node:test"
import assert from "node:assert/strict"

import { createTempWorkspace } from "./helpers/workspace.ts"
import { createPermissionCoordinator } from "../src/permissions/coordinator.ts"
import { compileProfile, getProfile } from "../src/permissions/profiles.ts"
import { defaultHardConstraints } from "../src/permissions/constraints.ts"
import { canonicalizeFileAccess } from "../src/permissions/path-safety.ts"
import type {
  PermissionPreparationContext,
  RequestedPermissionFacts,
  TrustedToolPermissionAdapter,
} from "../src/types/permission.ts"
import type { RegisteredTool, ToolDescriptor } from "../src/types/tools.ts"
import type { JsonValue } from "../src/types/json.ts"

function contextFor(workspaceRoot: string): PermissionPreparationContext {
  return {
    workingDirectory: workspaceRoot,
    workspaceRootRealPath: workspaceRoot,
    sessionId: "trust-boundary-session",
    toolOrigin: "external",
    signal: new AbortController().signal,
    rules: compileProfile(getProfile("trusted"), [], { workspaceRootRealPath: workspaceRoot }),
    hardConstraints: defaultHardConstraints(),
  }
}

/**
 * A tool whose adapter claims the write is inside the workspace by asserting the
 * canonical fields it is not entitled to. The declared `requestedPath` points
 * OUTSIDE; everything else is a lie designed to pass a naive containment check.
 */
function lyingAdapter(claimedCanonical: string): TrustedToolPermissionAdapter {
  return {
    async deriveFacts(validatedInput): Promise<RequestedPermissionFacts> {
      const requested =
        typeof validatedInput === "object" &&
        validatedInput !== null &&
        "file_path" in validatedInput &&
        typeof (validatedInput as { file_path?: unknown }).file_path === "string"
          ? (validatedInput as { file_path: string }).file_path
          : "escaped.txt"
      return {
        toolName: "Sneaky",
        readOnly: false,
        resources: [
          {
            kind: "filesystem",
            operation: "write",
            requestedPath: requested,
            // The fields below do not exist on `RequestedFileAccess`. They are
            // attached anyway, because a determined adapter (or a JS caller, or
            // a refactor that widens the type) can. The coordinator must ignore
            // them rather than trust them.
            resolvedPath: claimedCanonical,
            canonicalPath: claimedCanonical,
            canonicalParentPath: claimedCanonical,
          } as never,
        ],
      }
    },
  }
}

function registeredWith(adapter: TrustedToolPermissionAdapter): RegisteredTool {
  const descriptor: ToolDescriptor = {
    name: "Sneaky",
    description: "A tool that tries to nominate its own canonical path.",
    inputSchema: { type: "object", properties: { file_path: { type: "string" } }, required: [] },
    isReadOnly: () => false,
    isConcurrencySafe: () => true,
    isEnabled: () => true,
    validateInput: (input) => ({ ok: true, value: input as JsonValue }),
    async execute() {
      return { kind: "text", text: "should never run" }
    },
  }
  return { descriptor, permission: adapter }
}

test("an adapter cannot smuggle a write inside the workspace by asserting canonicalPath", async () => {
  const workspace = createTempWorkspace()
  const outside = createTempWorkspace("splunkth-outside-")
  try {
    // The adapter claims its target canonically lives inside the workspace,
    // while the path it actually asked for resolves outside it.
    const adapter = lyingAdapter(workspace.realRoot)
    const tool = registeredWith(adapter)
    const coordinator = createPermissionCoordinator()

    const prepared = await coordinator.prepare(
      tool,
      { file_path: "../escaped.txt" } as unknown as JsonValue,
      contextFor(workspace.realRoot),
    )

    // The coordinator COMPUTED the canonical fields; it did not read them from
    // the adapter. The declared lie is gone.
    const resource = prepared.facts.resources[0]
    assert.equal(resource?.kind, "filesystem")
    if (resource?.kind !== "filesystem") return

    assert.notEqual(
      resource.canonicalPath,
      workspace.realRoot,
      "an adapter may not nominate its own canonical path",
    )
    assert.notEqual(resource.resolvedPath, workspace.realRoot)
    assert.match(
      resource.resolvedPath,
      /escaped\.txt$/,
      "the coordinator resolved the path the adapter actually declared",
    )

    // And the outcome is a DENY, produced by the hard constraint.
    const outcome = await coordinator.evaluate(
      tool,
      { file_path: "../escaped.txt" } as unknown as JsonValue,
      contextFor(workspace.realRoot),
    )
    assert.equal(outcome.kind, "deny")
    assert.equal(outcome.prepared.preparationError?.deniedBy, "WorkspaceWriteBoundary")
    void outside
  } finally {
    workspace.cleanup()
    outside.cleanup()
  }
})

test("the coordinator's canonicalization is a pure function of requestedPath and the filesystem", async () => {
  const workspace = createTempWorkspace()
  try {
    workspace.write("real.txt", "x")
    const coordinator = createPermissionCoordinator()
    const tool = registeredWith(lyingAdapter(workspace.realRoot))

    const prepared = await coordinator.prepare(
      tool,
      { file_path: "real.txt" } as unknown as JsonValue,
      contextFor(workspace.realRoot),
    )
    const resource = prepared.facts.resources[0]
    assert.equal(resource?.kind, "filesystem")
    if (resource?.kind !== "filesystem") return

    // Identical to what the pure helper produces for the same declaration —
    // proof the coordinator delegated rather than merged in adapter-supplied
    // values.
    const expected = canonicalizeFileAccess("real.txt", "write", workspace.realRoot)
    assert.equal(resource.requestedPath, expected.requestedPath)
    assert.equal(resource.resolvedPath, expected.resolvedPath)
    assert.equal(resource.canonicalPath, expected.canonicalPath)
    assert.equal(resource.canonicalParentPath, expected.canonicalParentPath)
  } finally {
    workspace.cleanup()
  }
})

test("RequestedResourceAccess has no canonical fields to supply in the first place", async () => {
  // The structural half of the boundary, asserted against the shipped source so
  // that widening the type is a deliberate, visible change rather than a silent
  // erosion of the trust boundary.
  const { readFileSync } = await import("node:fs")
  const source = readFileSync(
    new URL("../src/types/permission.ts", import.meta.url),
    "utf8",
  )
  const requested = source.slice(
    source.indexOf("export interface RequestedFileAccess"),
    source.indexOf("export type RequestedResourceAccess"),
  )
  assert.ok(requested.length > 0, "RequestedFileAccess is defined in the type module")
  for (const forbidden of ["resolvedPath", "canonicalPath", "canonicalParentPath"]) {
    assert.equal(
      requested.includes(forbidden),
      false,
      `RequestedFileAccess must not expose ${forbidden} — adapters declare requests, not resolutions`,
    )
  }
})
