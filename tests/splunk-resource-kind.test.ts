/**
 * The `splunk-search` resource kind — the ONE generic-core extension the threat
 * hunting specialisation required (brief §18).
 *
 * §18 says: "Do NOT force filesystem ResourceAccess to represent Splunk
 * operations. Add an appropriate generic/domain resource kind if the current
 * type model permits extension cleanly… If generic PermissionFacts cannot
 * express this cleanly: make the smallest extensible change and add regression
 * tests."
 *
 * This file is that regression suite. It exists to prove the additive claim in
 * both directions:
 *
 *   FORWARD  — a Splunk search is expressible as a first-class resource fact,
 *              with its risk flags DERIVED from the SPL rather than declared by
 *              the planner.
 *   BACKWARD — every existing filesystem guarantee is byte-for-byte unchanged:
 *              the write boundary still denies, still ignores reads, and still
 *              ignores a resource that is not a filesystem resource at all.
 *
 * The backward half is the one that matters most, because the failure mode it
 * guards is subtle: a `continue` written as `if (resource.kind === "process")
 * continue` would have let a Splunk resource reach `isWriteInsideWorkspace`,
 * which reads `resolvedPath` — a field `SplunkResourceAccess` does not have.
 * That is a `undefined`-driven denial at best and a type hole at worst. The
 * boundary must skip by KIND, and case B below pins that.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"
import { mkdtempSync, mkdirSync, symlinkSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

import { WorkspaceWriteBoundary } from "../src/permissions/constraints.ts"
import { canonicalizeResources } from "../src/permissions/path-safety.ts"
import { analyseSpl } from "../src/permissions/spl-risk.ts"
import { isMutating } from "../src/types/permission.ts"
import type {
  PermissionFacts,
  PermissionPreparationContext,
  RequestedSplunkAccess,
  SplunkResourceAccess,
} from "../src/types/permission.ts"

function context(workspaceRootRealPath: string): PermissionPreparationContext {
  return {
    workingDirectory: workspaceRootRealPath,
    workspaceRootRealPath,
    sessionId: "s-splunk-kind",
    toolOrigin: "harness",
    signal: new AbortController().signal,
    rules: [],
    hardConstraints: [],
  }
}

function facts(resources: PermissionFacts["resources"]): PermissionFacts {
  return { toolName: "discovery_probe", readOnly: true, resources }
}

/** A resolved splunk-search resource, as the coordinator would produce it. */
function splunkResource(
  overrides: Partial<SplunkResourceAccess> = {},
): SplunkResourceAccess {
  return {
    kind: "splunk-search",
    operation: "aggregate",
    indexes: ["endpoint"],
    usesTransaction: false,
    usesJoin: false,
    usesMap: false,
    usesAllIndexes: false,
    rawEventRequest: false,
    ...overrides,
  }
}

describe("splunk-search resource kind — additive extension", () => {
  it("A a splunk-search resource never reaches the filesystem write boundary", () => {
    // The deny path is unreachable for this kind BY CONSTRUCTION, not by luck:
    // a Splunk search has no path, so there is nothing to be outside of.
    const boundary = new WorkspaceWriteBoundary()
    const result = boundary.evaluate(
      facts([
        splunkResource({ indexes: ["*"], usesAllIndexes: true, operation: "evidence" }),
      ]),
      context("/tmp/does-not-matter"),
    )
    assert.deepEqual(result, { kind: "pass" })
  })

  it("B the boundary skips by KIND — a non-filesystem resource is not passed to the path check", () => {
    // A resource with no `resolvedPath` at all. If the boundary filtered with
    // `if (kind === "process") continue` instead of `if (kind !== "filesystem")
    // continue`, this would be handed to `isWriteInsideWorkspace`, which reads
    // `resource.resolvedPath` — undefined. The test asserts the pass, so the
    // strict kind filter is what is being pinned.
    const boundary = new WorkspaceWriteBoundary()
    const noPathAtAll = splunkResource({ operation: "evidence", rawEventRequest: true })
    assert.equal("resolvedPath" in noPathAtAll, false)
    assert.deepEqual(
      boundary.evaluate(facts([noPathAtAll]), context("/tmp/does-not-matter")),
      { kind: "pass" },
    )
  })

  it("C a splunk-search resource is NOT a mutation (isMutating stays filesystem-only)", () => {
    // Invariant P11 territory. `evidence` retrieves raw events and `aggregate`
    // reads counts, but neither MUTATES anything — so neither may be swept into
    // the writer category. If `isMutating` were widened to treat a raw-evidence
    // search as a write, the write boundary would start denying searches for
    // being "outside the workspace", which is a category error.
    assert.equal(isMutating(splunkResource({ operation: "evidence" })), false)
    assert.equal(isMutating(splunkResource({ operation: "aggregate" })), false)
    assert.equal(isMutating(splunkResource({ operation: "metadata" })), false)
  })

  it("D a filesystem write outside the workspace is STILL denied with the kind present", () => {
    // The backward guarantee, exercised with a mixed resource set so the deny
    // cannot come from the list being trivially non-empty.
    const boundary = new WorkspaceWriteBoundary()
    const result = boundary.evaluate(
      facts([
        splunkResource(),
        {
          kind: "filesystem",
          operation: "write",
          requestedPath: "../outside.txt",
          resolvedPath: "/tmp/definitely-outside/outside.txt",
        },
      ]),
      context("/tmp/workspace-root"),
    )
    assert.equal(result.kind, "deny")
  })

  it("E a filesystem READ outside the workspace is still allowed with the kind present", () => {
    const boundary = new WorkspaceWriteBoundary()
    assert.deepEqual(
      boundary.evaluate(
        facts([
          splunkResource(),
          {
            kind: "filesystem",
            operation: "read",
            requestedPath: "../outside.txt",
            resolvedPath: "/tmp/definitely-outside/outside.txt",
          },
        ]),
        context("/tmp/workspace-root"),
      ),
      { kind: "pass" },
    )
  })

  it("F canonicalizeResources passes a process resource through untouched", () => {
    const [out] = canonicalizeResources(
      [{ kind: "process", operation: "execute" }],
      "/tmp/workspace-root",
    )
    assert.deepEqual(out, { kind: "process", operation: "execute" })
  })
})

describe("splunk risk flags are DERIVED, never declared (trust boundary)", () => {
  /**
   * The same discipline §5.1 states for files. An adapter declares what it
   * WANTS to search; the coordinator computes what is TRUE about the query. A
   * planner handed `spl` and also allowed to assert `usesAllIndexes: false` is
   * self-certifying, so `RequestedSplunkAccess` deliberately has no flag fields
   * to assert with.
   */

  it("G a declared index=* cannot be reported as usesAllIndexes: false", () => {
    const requested: RequestedSplunkAccess = {
      kind: "splunk-search",
      operation: "aggregate",
      indexes: ["endpoint"],
      spl: 'index=* sourcetype=acme:process | stats count by host_name',
    }
    const [out] = canonicalizeResources([requested], "/tmp/ws") as [SplunkResourceAccess]
    const splunk = out
    assert.equal(splunk.usesAllIndexes, true, "index=* must be derived as a wildcard")
  })

  it("H the declared intention survives alongside the derived flags", () => {
    const requested: RequestedSplunkAccess = {
      kind: "splunk-search",
      operation: "evidence",
      indexes: ["endpoint"],
      sourcetypes: ["acme:process"],
      lookbackSeconds: 3600,
      spl: "index=endpoint sourcetype=acme:process | head 20",
      maxRawEvents: 20,
    }
    const [out] = canonicalizeResources([requested], "/tmp/ws") as [SplunkResourceAccess]
    assert.deepEqual(out.indexes, ["endpoint"])
    assert.deepEqual(out.sourcetypes, ["acme:process"])
    assert.equal(out.lookbackSeconds, 3600)
    assert.equal(out.maxRawEvents, 20)
    // Derived, not declared: `evidence` reads raw events.
    assert.equal(out.rawEventRequest, true)
    assert.equal(out.usesTransaction, false)
  })

  it("I a request with no SPL derives no expensive flags (metadata discovery)", () => {
    // A `metadata` request runs fixed discovery commands and carries no SPL, so
    // it cannot contain an expensive construct. Deriving `false` is the correct
    // answer, not a default standing in for "unknown".
    const requested: RequestedSplunkAccess = {
      kind: "splunk-search",
      operation: "metadata",
      indexes: ["endpoint"],
    }
    const [out] = canonicalizeResources([requested], "/tmp/ws") as [SplunkResourceAccess]
    assert.equal(out.usesAllIndexes, false)
    assert.equal(out.usesTransaction, false)
    assert.equal(out.rawEventRequest, false)
  })

  it("J an evidenced transaction query is derived as such", () => {
    const requested: RequestedSplunkAccess = {
      kind: "splunk-search",
      operation: "aggregate",
      indexes: ["endpoint"],
      spl: "index=endpoint | transaction host_name maxspan=5m | stats count",
    }
    const [out] = canonicalizeResources([requested], "/tmp/ws") as [SplunkResourceAccess]
    assert.equal(out.usesTransaction, true)
  })

  it("K a construct named inside DATA is not read as a construct", () => {
    // The scanner strips quoted strings first. Nothing about a Splunk resource
    // changes that, but the integration is worth pinning: the coordinator now
    // depends on this scanner, so `where note="transaction"` must not deny a
    // legitimate query for a command it does not use.
    const analysis = analyseSpl(
      'index=endpoint | where note="transaction" | stats count by host_name',
      "aggregate",
    )
    assert.equal(analysis.usesTransaction, false)
    assert.equal(analysis.usesAllIndexes, false)
  })
})

describe("filesystem canonicalization is unchanged by the new kind", () => {
  /**
   * A direct before/after check on the function `canonicalizeResources` that was
   * edited. It mixes both kinds through ONE call, so a regression that only
   * affects filesystem resources when a Splunk resource is also present — an
   * off-by-one in a shared accumulator, say — would be caught.
   */

  it("L filesystem and splunk resources canonicalize correctly in the same batch", () => {
    const root = mkdtempSync(join(tmpdir(), "splunk-kind-"))
    mkdirSync(join(root, "sub"))
    writeFileSync(join(root, "sub", "existing.txt"), "hello\n")

    const out = canonicalizeResources(
      [
        { kind: "filesystem", operation: "read", requestedPath: "sub/existing.txt" },
        { kind: "filesystem", operation: "create", requestedPath: "sub/new/deep.txt" },
        {
          kind: "splunk-search",
          operation: "aggregate",
          indexes: ["endpoint"],
          spl: "index=endpoint | stats count by host_name",
        },
      ],
      root,
    )

    const [existing, created, searched] = out as [
      import("../src/types/permission.ts").FileResourceAccess,
      import("../src/types/permission.ts").FileResourceAccess,
      SplunkResourceAccess,
    ]

    // Existing target: fully resolved, canonical path present.
    assert.equal(existing.canonicalPath, join(root, "sub", "existing.txt"))
    assert.equal(existing.resolvedPath, join(root, "sub", "existing.txt"))

    // Missing target: reconstructed below the deepest existing ancestor, with
    // NO canonical path (the target does not exist yet).
    assert.equal(created.resolvedPath, join(root, "sub", "new", "deep.txt"))
    assert.equal(created.canonicalPath, undefined)
    assert.equal(created.canonicalParentPath, join(root, "sub"))

    // The Splunk resource is untouched by filesystem machinery.
    assert.equal(searched.kind, "splunk-search")
    assert.deepEqual(searched.indexes, ["endpoint"])
  })

  it("M a symlinked directory outside the workspace still canonicalizes outside", () => {
    // The single most safety-relevant filesystem behaviour. Asserted with the
    // new kind in the tree so a shared-code regression is visible here.
    const root = mkdtempSync(join(tmpdir(), "splunk-kind-"))
    const outside = mkdtempSync(join(tmpdir(), "splunk-kind-outside-"))
    writeFileSync(join(outside, "target.txt"), "outside\n")
    symlinkSync(outside, join(root, "escape"))

    const [out] = canonicalizeResources(
      [{ kind: "filesystem", operation: "write", requestedPath: "escape/target.txt" }],
      root,
    ) as [import("../src/types/permission.ts").FileResourceAccess]

    assert.equal(out.resolvedPath, join(outside, "target.txt"))
    assert.equal(
      new WorkspaceWriteBoundary().evaluate(
        facts([out]),
        context(root),
      ).kind,
      "deny",
    )
  })
})
