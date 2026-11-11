/**
 * PEAK-01-04: the program layer's boundary, enforced by source scan.
 *
 * WHY THIS TEST IS SOURCE-SCANNING RATHER THAN BEHAVIOURAL
 *
 * The claim being defended is "the layer above the pipeline changed nothing below
 * it". No behavioural test can establish that. A behavioural test exercises the
 * paths someone thought to write, and the way a boundary like this actually fails
 * is by a later author adding one convenient import — `QueryGuard` to check
 * something, `QueryBudget` to read a remaining count, `SplunkOptimizer` to reuse
 * a helper — on a path no test covers. The import is the violation, so the import
 * is what is checked.
 *
 * This is the §34 / invariant-I1 mechanism from `tests/deepseek-provider.test.ts`
 * reused rather than reinvented: read the sources, extract what they import, and
 * assert against a list. The list is short on purpose. Every addition to it is a
 * decision that the program layer may reach that module, and it should be argued
 * for rather than pasted in.
 *
 * THE THREE ASSERTIONS, AND WHY EACH IS LOAD-BEARING
 *
 *   **Everything resolves to an allowlist.** A deny list would only catch the
 *   modules someone thought of; an allowlist fails on the one they did not.
 *
 *   **The runners are imported as TYPES ONLY.** This is the strongest single
 *   statement here. `HuntResult` and `HuntOutcome` are contracts, and importing
 *   them as types means the program layer cannot construct a runner, cannot hold
 *   one in a field, and cannot call one except through an object the CALLER
 *   passed in. The erasure does the enforcement, not a convention.
 *
 *   **Nothing reaches a guard, a budget, a ledger writer or the tool registry.**
 *   Belt and braces over the allowlist, naming the specific things the brief says
 *   must not move: `QueryGuard`, `QueryBudget`, the action union, and the model
 *   surface. A future allowlist edit that let one of these through would still
 *   fail here.
 */

import assert from "node:assert/strict"
import { readFileSync, readdirSync } from "node:fs"
import { dirname, relative, resolve } from "node:path"
import { fileURLToPath } from "node:url"
import { describe, it } from "node:test"

const HERE = dirname(fileURLToPath(import.meta.url))
const REPO = resolve(HERE, "../../..")
const PROGRAM_DIR = resolve(REPO, "src/threat-hunting/program")

/**
 * What the program layer may import, as repo-relative paths.
 *
 * Grouped by why each one is on the list:
 *
 *   its own modules — it is a layer, and it is allowed to have parts;
 *
 *   the vocabulary — `types/program.ts` and the type modules it is written in
 *   terms of. Types only, with one exception noted below;
 *
 *   the runner CONTRACTS — `hunt-orchestrator.ts` and `hunt-controller.ts`,
 *   which is how the layer learns the shape of what it is handed;
 *
 *   the two read-only reconciliation contracts — the ledger INTERFACE (not a
 *   ledger implementation) and the snapshot shape.
 */
const ALLOWED = new Set([
  // its own modules
  "src/threat-hunting/program/store.ts",
  "src/threat-hunting/program/gap-register.ts",
  "src/threat-hunting/program/metrics.ts",
  "src/threat-hunting/program/hunt-program.ts",
  "src/threat-hunting/program/hunt-report.ts",

  // the vocabulary
  "src/threat-hunting/types/program.ts",
  "src/threat-hunting/types/threat.ts",
  "src/threat-hunting/types/evidence.ts",
  "src/threat-hunting/types/detection.ts",
  "src/threat-hunting/reconciliation/types.ts",
  "src/threat-hunting/baseline/types.ts",

  // the runner contracts
  "src/threat-hunting/hunt-orchestrator.ts",
  "src/threat-hunting/autonomy/hunt-controller.ts",

  // read-only reconciliation contracts
  "src/threat-hunting/reconciliation/ledger.ts",
  "src/threat-hunting/reconciliation/snapshot.ts",
])

/**
 * The modules that must be type-only imports.
 *
 * `hunt-orchestrator.ts` is a 1500-line module with a live `QueryGuard`, an
 * optimizer and four ledger instances in it. A VALUE import of it would pull all
 * of that into this layer's runtime graph and make every claim about the
 * boundary a matter of discipline rather than of construction.
 *
 * `baseline/types.ts` is a much smaller module, and it is here for the same
 * structural reason rather than because of its size. It is the vocabulary of
 * PEAK-02's engine — the one engine in this repository that is NOT under the
 * program layer and DOES build queries. Importing it as a value would put a
 * runtime edge from the layer that may not build a query to the layer that does,
 * and the next author to reach across that edge would find it already there.
 * Types erase; a promise does not.
 */
const TYPE_ONLY = new Set([
  "src/threat-hunting/hunt-orchestrator.ts",
  "src/threat-hunting/autonomy/hunt-controller.ts",
  "src/threat-hunting/baseline/types.ts",
])

/**
 * Node builtins the layer may use, and no others.
 *
 * `node:fs` is here because `store.ts` is the persistence module and persistence
 * is the one thing this layer is FOR — a store that cannot touch a file is not a
 * store. `node:path` is its companion. Nothing else: no `node:http`, no
 * `node:child_process`, no `node:net`.
 */
const ALLOWED_BUILTINS = new Set(["node:fs", "node:path"])

/** The things the brief says must not move, checked by name. */
const FORBIDDEN = [
  "query-guard",
  "spl-optimizer",
  "allowed-actions",
  "autonomy/actions.ts",
  "autonomy/budget.ts",
  "autonomy/planner.ts",
  "result-reducer",
  "detection-builder",
  "telemetry-mapper",
  "query-planner",
  "tools/",
]

interface Imported {
  file: string
  specifier: string
  typeOnly: boolean
}

function programSources(): readonly { file: string; source: string }[] {
  return readdirSync(PROGRAM_DIR)
    .filter((name) => name.endsWith(".ts"))
    .map((name) => ({
      file: resolve(PROGRAM_DIR, name),
      source: readFileSync(resolve(PROGRAM_DIR, name), "utf8"),
    }))
}

function importsOf(file: string, source: string): readonly Imported[] {
  const found: Imported[] = []

  // Anchored to the start of a line, and that anchor is load-bearing rather
  // than tidy. Without it the pattern starts matching at the word "import"
  // inside a COMMENT and runs on to the next real `from "..."` — so a source
  // whose prose mentions importing something has its following real import
  // reported as a value import. That is a false positive on the one assertion
  // this file exists for, produced by a comment. A statement is at line start;
  // prose is not.
  const fromImport = /(^|\n)[ \t]*import\s+(type\s+)?([^;]*?)\s+from\s*["']([^"']+)["']/g
  for (const match of source.matchAll(fromImport)) {
    found.push({
      file,
      specifier: match[4] ?? "",
      typeOnly: match[2] !== undefined,
    })
  }

  // A bare `import "x"` has no `from` and would slip past the pattern above.
  const bareImport = /(^|\n)[ \t]*import\s*["']([^"']+)["']/g
  for (const match of source.matchAll(bareImport)) {
    found.push({ file, specifier: match[2] ?? "", typeOnly: false })
  }

  return found
}

function allImports(): readonly Imported[] {
  return programSources().flatMap(({ file, source }) => importsOf(file, source))
}

/** A repo-relative path for a specifier, or the specifier itself for a builtin. */
function resolveSpecifier(fromFile: string, specifier: string): string {
  if (specifier.startsWith("node:")) return specifier
  return relative(REPO, resolve(dirname(fromFile), specifier))
}

describe("the program layer's import boundary", () => {
  it("scans every module in the layer — the scan itself cannot silently empty out", () => {
    const files = programSources().map(({ file }) => relative(REPO, file))
    assert.ok(files.length >= 5, `expected the layer's modules, found ${files.length}`)
    assert.ok(
      files.includes("src/threat-hunting/program/hunt-program.ts"),
      "the facade must be among the scanned files",
    )
  })

  it("imports nothing that is not on the allowlist", () => {
    const offenders = allImports()
      .map((entry) => ({ ...entry, resolved: resolveSpecifier(entry.file, entry.specifier) }))
      .filter((entry) => !ALLOWED.has(entry.resolved) && !ALLOWED_BUILTINS.has(entry.resolved))
      .map((entry) => `${relative(REPO, entry.file)} → ${entry.specifier}`)

    assert.deepEqual(offenders, [], `unallowlisted imports:\n${offenders.join("\n")}`)
  })

  it("imports the runners as TYPES ONLY, so it cannot hold or build one", () => {
    const offenders = allImports()
      .map((entry) => ({ ...entry, resolved: resolveSpecifier(entry.file, entry.specifier) }))
      .filter((entry) => TYPE_ONLY.has(entry.resolved) && !entry.typeOnly)
      .map((entry) => `${relative(REPO, entry.file)} → ${entry.specifier}`)

    assert.deepEqual(
      offenders,
      [],
      `the runners must be type-only imports; a value import pulls the live guard, optimizer and ledgers into this layer:\n${offenders.join("\n")}`,
    )
  })

  it("does not reach a guard, a budget, the action union or the tool registry", () => {
    const offenders = allImports()
      .filter((entry) => FORBIDDEN.some((forbidden) => entry.specifier.includes(forbidden)))
      .map((entry) => `${relative(REPO, entry.file)} → ${entry.specifier}`)

    assert.deepEqual(offenders, [], `forbidden imports:\n${offenders.join("\n")}`)
  })

  it("touches no node builtin beyond the two the store needs", () => {
    const builtins = allImports()
      .map((entry) => entry.specifier)
      .filter((specifier) => specifier.startsWith("node:"))
    const unexpected = builtins.filter((specifier) => !ALLOWED_BUILTINS.has(specifier))
    assert.deepEqual(unexpected, [])
  })

  it("declares no publish, deploy, schedule or enable capability anywhere in the layer", () => {
    // DET-01 §10: the boundary is an ABSENCE. A method named `publish` would be
    // the first thing a later author reached for, so the absence is asserted
    // rather than assumed.
    //
    // The pattern looks for a DECLARATION OR CALL — the name followed by `(`,
    // `:` or `=` — rather than for the word. That distinction is load-bearing
    // rather than fussy: the report's own caveat says nothing "has been
    // published, deployed, enabled or scheduled", and a substring test would
    // read that statement of absence as the capability it denies.
    const CAPABILITY = /\b(publish|deploy|schedule|enable)\s*[(:=]/

    const offenders: string[] = []
    for (const { file, source } of programSources()) {
      const found = CAPABILITY.exec(source)
      if (found !== null) {
        offenders.push(`${relative(REPO, file)} declares \`${found[1]}\``)
      }
    }
    assert.deepEqual(offenders, [])
  })
})
