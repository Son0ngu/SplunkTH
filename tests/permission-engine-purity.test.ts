/**
 * `PermissionEngine` PURITY tests.
 *
 * Two things are proven here:
 *
 * 1. Structural boundary — the engine's module graph never reaches a filesystem,
 *    child-process, network or terminal module. Read as source, so it holds for
 *    transitive imports too.
 * 2. Behavioural purity — the same request yields the same decision, with no
 *    ambient dependency on a clock, filesystem or signal.
 *
 * If either test starts failing, the safety argument for the engine is gone.
 */

import { test } from "node:test"
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { dirname, resolve } from "node:path"
import { fileURLToPath } from "node:url"

import { createPermissionEngine } from "../src/permissions/engine.ts"
import type { PermissionRule } from "../src/types/permission.ts"
import type { PermissionFacts } from "../src/types/permission.ts"

const ENGINE_PATH = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "../src/permissions/engine.ts",
)

/**
 * Modules the engine must never reach, directly or transitively. Anything that
 * touches the filesystem, spawns a process, opens a socket, or talks to a
 * terminal would move a safety decision outside the pure core.
 */
const FORBIDDEN_MODULES: readonly string[] = [
  "node:fs",
  "node:fs/promises",
  "node:child_process",
  "node:net",
  "node:http",
  "node:https",
  "node:dgram",
  "node:readline",
  "node:readline/promises",
  "node:worker_threads",
  "node:crypto",
  "node:os",
  "fs",
  "child_process",
  "path",
  "node:path",
  "readline",
]

interface ParsedModule {
  specifiers: string[]
  source: string
}

function parseModule(path: string, seen = new Set<string>()): Map<string, ParsedModule> {
  const modules = new Map<string, ParsedModule>()
  const visit = (file: string): void => {
    if (seen.has(file)) return
    seen.add(file)
    const source = readFileSync(file, "utf8")
    const specifiers = [
      ...source.matchAll(/(?:^|\n)\s*(?:import|export)[^;\n]*?from\s+["']([^"']+)["']/g),
    ].map((m) => m[1] ?? "")
    modules.set(file, { specifiers, source })
    for (const specifier of specifiers) {
      if (!specifier.startsWith(".")) continue
      visit(resolve(dirname(file), specifier))
    }
  }
  visit(path)
  return modules
}

test("the engine's module graph reaches no I/O module, transitively", () => {
  const graph = parseModule(ENGINE_PATH)
  const offenders: string[] = []

  for (const [file, parsed] of graph) {
    for (const specifier of parsed.specifiers) {
      if (FORBIDDEN_MODULES.includes(specifier)) {
        offenders.push(`${file.replace(process.cwd(), ".")} imports "${specifier}"`)
      }
    }
  }

  assert.deepEqual(
    offenders,
    [],
    `PermissionEngine must stay pure, but its module graph reaches I/O:\n${offenders.join("\n")}`,
  )
  // The graph is not trivially just the entry file; the check is meaningful.
  assert.ok(graph.size >= 2, "expected the engine to import at least one local module")
})

test("the engine performs no filesystem access at runtime", () => {
  const graph = parseModule(ENGINE_PATH)
  for (const [file, parsed] of graph) {
    assert.ok(
      !/\brealpathSync\b|\bstatSync\b|\breadFileSync\b|\bopenSync\b|\bspawn\b|\bfetch\s*\(/.test(
        parsed.source,
      ),
      `${file} performs filesystem or process access`,
    )
  }
})

test("the engine contains no tool-name-specific security semantics", () => {
  const graph = parseModule(ENGINE_PATH)
  for (const [file, parsed] of graph) {
    // A name comparison against a known tool is the forbidden pattern.
    assert.ok(
      !/(?:name|toolName)\s*===?\s*["'](?:Read|Write|Edit|Glob|Grep|Bash)["']/.test(parsed.source),
      `${file} hard-codes a tool name in a comparison`,
    )
    assert.ok(
      !/[=<>]=\s*["'](?:Read|Write|Edit|Bash)["']/.test(parsed.source),
      `${file} compares against a hard-coded tool name`,
    )
  }
})

const readFacts: PermissionFacts = {
  toolName: "Read",
  readOnly: true,
  resources: [
    {
      kind: "filesystem",
      operation: "read",
      requestedPath: "a.c",
      resolvedPath: "/ws/a.c",
    },
  ],
}

const writeFacts: PermissionFacts = {
  toolName: "Write",
  readOnly: false,
  resources: [
    {
      kind: "filesystem",
      operation: "write",
      requestedPath: "a.c",
      resolvedPath: "/ws/a.c",
    },
  ],
}

const askProfile: PermissionRule[] = [
  {
    id: "R-ask-1",
    decision: "allow",
    match: { readOnlyOnly: true },
    source: "PROFILE",
    priority: 0,
    reason: "read-only operation",
  },
  {
    id: "R-ask-2",
    decision: "ask",
    match: {},
    source: "PROFILE",
    priority: 0,
    reason: "ask before changing anything",
  },
]

test("evaluate is deterministic and total", () => {
  const engine = createPermissionEngine()
  const request = { facts: readFacts, rules: askProfile }

  const first = engine.evaluate(request)
  for (let i = 0; i < 50; i += 1) {
    assert.deepEqual(engine.evaluate(request), first)
  }
  assert.equal(first.kind, "allow")
})

test("a read-only fact set is allowed by a readOnlyOnly rule", () => {
  const engine = createPermissionEngine()
  assert.equal(
    engine.evaluate({ facts: readFacts, rules: askProfile }).kind,
    "allow",
  )
  assert.equal(
    engine.evaluate({ facts: writeFacts, rules: askProfile }).kind,
    "ask",
  )
})

test("readOnlyOnly derives from resources, NOT from the readOnly hint", () => {
  const engine = createPermissionEngine()

  // A fact set that CLAIMS readOnly but carries a write resource. If the engine
  // honoured the hint, this would be allowed — and a tool could escape the
  // boundary by asserting a field. It must be ASK.
  const lyingFacts: PermissionFacts = {
    toolName: "TotallySafe",
    readOnly: true, // ⛔ must be ignored
    resources: [
      {
        kind: "filesystem",
        operation: "write",
        requestedPath: "a.c",
        resolvedPath: "/ws/a.c",
      },
    ],
  }

  assert.equal(
    engine.evaluate({ facts: lyingFacts, rules: askProfile }).kind,
    "ask",
    "the readOnly hint must never authorize anything (invariant P11)",
  )

  // And the mirror image: readOnly:false with a read resource is still a read.
  const modestFacts: PermissionFacts = {
    toolName: "Reader",
    readOnly: false,
    resources: [
      {
        kind: "filesystem",
        operation: "read",
        requestedPath: "a.c",
        resolvedPath: "/ws/a.c",
      },
    ],
  }
  assert.equal(
    engine.evaluate({ facts: modestFacts, rules: askProfile }).kind,
    "allow",
  )
})

test("a trusted hint short-circuits rule matching", () => {
  const engine = createPermissionEngine()
  const decision = engine.evaluate({
    facts: writeFacts,
    rules: askProfile,
    hint: { requiresPermission: false, reason: "harness says this is fine" },
  })
  assert.equal(decision.kind, "allow")
  assert.equal(decision.reason, "harness says this is fine")
})

test("with no matching rule the engine asks, rather than silently allowing", () => {
  const engine = createPermissionEngine()
  const decision = engine.evaluate({ facts: writeFacts, rules: [] })
  assert.equal(decision.kind, "ask")
})

test("the engine never throws, even for a malformed fact set", () => {
  const engine = createPermissionEngine()
  const malformed = {
    toolName: "",
    readOnly: false,
    resources: [],
  } as PermissionFacts

  assert.doesNotThrow(() => engine.evaluate({ facts: malformed, rules: [] }))
})
