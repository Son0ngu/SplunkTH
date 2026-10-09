/**
 * PEAK-02-04: the baseline layer's boundary, enforced by source scan.
 *
 * WHY A SECOND BOUNDARY TEST, AND WHY IT POINTS THE OTHER WAY
 *
 * `program-boundary.test.ts` defends a layer that must NOT be able to build a
 * query: it forbids `query-guard`, `spl-optimizer` and `telemetry-mapper`
 * outright. The baseline engine is the opposite case — building a guarded
 * aggregate is precisely its job, so those three are exactly what it is FOR.
 *
 * The claim this file defends is therefore the mirror image: **the baseline
 * engine is a genuinely separate engine and not a re-entry into the hypothesis
 * pipeline.** A baseline hunt has no threat and no hypothesis, which is why
 * PEAK-02 needed a new engine at all; if a later author reached for
 * `HuntOrchestrator` to "reuse the plumbing", or for `HypothesisBuilder` to
 * "give the profile something to check", the engine would silently become a
 * hypothesis hunt with a profile bolted on the front — and the resulting
 * findings would be attributed to a claim nobody stated.
 *
 * The same §34 / invariant-I1 mechanism the other two boundary tests use:
 * read the sources, extract what they import, assert against a list.
 *
 * THE FOUR ASSERTIONS
 *
 *   **Everything resolves to an allowlist.** A deny list catches the modules
 *   someone thought of; an allowlist fails on the one they did not.
 *
 *   **Nothing reaches the hypothesis pipeline.** `hunt-orchestrator`,
 *   `hunt-controller`, `autonomy/`, `interpreter`, `hypothesis`,
 *   `reconciliation/` and `detection/` — checked by name, belt and braces over
 *   the allowlist.
 *
 *   **No node builtin.** This layer does no I/O of its own: it speaks to the
 *   estate through `SplunkProvider` and writes nothing. A `node:fs` here would
 *   mean a profile could be persisted outside the program layer's store.
 *
 *   **The program layer is not imported.** The arrow points one way. The
 *   program learns the baseline's TYPES; the baseline does not learn the
 *   program's anything, or the two would be one layer with two names.
 */

import assert from "node:assert/strict"
import { readFileSync, readdirSync } from "node:fs"
import { dirname, relative, resolve } from "node:path"
import { fileURLToPath } from "node:url"
import { describe, it } from "node:test"

const HERE = dirname(fileURLToPath(import.meta.url))
const REPO = resolve(HERE, "../../..")
const BASELINE_DIR = resolve(REPO, "src/threat-hunting/baseline")

/**
 * What the baseline layer may import, as repo-relative paths.
 *
 *   its own modules — it is a layer, and it has two parts;
 *
 *   the frozen vocabulary it is written in terms of — types only;
 *
 *   the three planning modules it exists to drive: the guard (the boundary it
 *   must not route around), the optimizer (which builds the SPL) and the mapper
 *   (imported for ONE exported constant, `MIN_GROUPBY_COVERAGE`, which is the
 *   load-bearing reuse of this milestone);
 *
 *   the provider contract — `splunk-provider.ts`, whose `guardedSearch` is the
 *   only way to construct an executable search.
 *
 * `fake-splunk-provider.ts` is deliberately NOT here. It is a test double, and
 * a production module that named it would be one refactor away from shipping it.
 */
const ALLOWED = new Set([
  // its own modules
  "src/threat-hunting/baseline/types.ts",
  "src/threat-hunting/baseline/outlier-ranker.ts",
  "src/threat-hunting/baseline/estate-profiler.ts",

  // the frozen vocabulary
  "src/threat-hunting/types/query.ts",
  "src/threat-hunting/types/telemetry.ts",
  "src/threat-hunting/types/evidence.ts",
  "src/threat-hunting/types/provenance.ts",

  // the boundary, the SPL builder, and the coverage floor
  "src/threat-hunting/planning/query-guard.ts",
  "src/threat-hunting/planning/spl-optimizer.ts",
  "src/threat-hunting/planning/telemetry-mapper.ts",

  // the evidence plane's contract
  "src/threat-hunting/splunk/splunk-provider.ts",
])

/**
 * The hypothesis pipeline, which a baseline run has no business in.
 *
 * Every entry is a specific thing PEAK-02 exists to be separate from: the two
 * runners that require a `ThreatInput`, the interpreter that produces behaviours
 * from one, the hypothesis builder that turns a behaviour into a claim, the
 * reconciliation engine that resolves a claim against knowledge, and the
 * detection layer that consumes a hunt's result.
 */
const FORBIDDEN = [
  "hunt-orchestrator",
  "hunt-controller",
  "autonomy/",
  "interpreter",
  "hypothesis",
  "reconciliation/",
  "detection/",
  "knowledge/",
  "tools/",
  "program/",
]

interface Imported {
  file: string
  specifier: string
  typeOnly: boolean
}

function baselineSources(): readonly { file: string; source: string }[] {
  return readdirSync(BASELINE_DIR)
    .filter((name) => name.endsWith(".ts"))
    .map((name) => ({
      file: resolve(BASELINE_DIR, name),
      source: readFileSync(resolve(BASELINE_DIR, name), "utf8"),
    }))
}

function importsOf(file: string, source: string): readonly Imported[] {
  const found: Imported[] = []

  // Anchored to the start of a line — see the note in
  // `program-boundary.test.ts`. Without the anchor the pattern starts at the
  // word "import" inside a COMMENT and runs on to the next real `from "..."`,
  // so prose about importing makes the following real import look like a value
  // import. A statement is at line start; prose is not.
  const fromImport = /(^|\n)[ \t]*import\s+(type\s+)?([^;]*?)\s+from\s*["']([^"']+)["']/g
  for (const match of source.matchAll(fromImport)) {
    found.push({ file, specifier: match[4] ?? "", typeOnly: match[2] !== undefined })
  }

  // A bare `import "x"` has no `from` and would slip past the pattern above.
  const bareImport = /(^|\n)[ \t]*import\s*["']([^"']+)["']/g
  for (const match of source.matchAll(bareImport)) {
    found.push({ file, specifier: match[2] ?? "", typeOnly: false })
  }

  return found
}

function allImports(): readonly Imported[] {
  return baselineSources().flatMap(({ file, source }) => importsOf(file, source))
}

function resolveSpecifier(fromFile: string, specifier: string): string {
  if (specifier.startsWith("node:")) return specifier
  return relative(REPO, resolve(dirname(fromFile), specifier))
}

describe("the baseline layer's import boundary", () => {
  it("scans every module in the layer — the scan itself cannot silently empty out", () => {
    const files = baselineSources().map(({ file }) => relative(REPO, file))
    assert.ok(files.length >= 3, `expected the layer's modules, found ${files.length}`)
    assert.ok(
      files.includes("src/threat-hunting/baseline/estate-profiler.ts"),
      "the engine must be among the scanned files",
    )
    assert.ok(
      files.includes("src/threat-hunting/baseline/outlier-ranker.ts"),
      "the ranker must be among the scanned files",
    )
  })

  it("imports nothing that is not on the allowlist", () => {
    const offenders = allImports()
      .map((entry) => ({ ...entry, resolved: resolveSpecifier(entry.file, entry.specifier) }))
      .filter((entry) => !ALLOWED.has(entry.resolved))
      .map((entry) => `${relative(REPO, entry.file)} → ${entry.specifier}`)

    assert.deepEqual(offenders, [], `unallowlisted imports:\n${offenders.join("\n")}`)
  })

  it("never reaches the hypothesis pipeline — a baseline run has no hypothesis to reach it with", () => {
    const offenders = allImports()
      .filter((entry) => FORBIDDEN.some((forbidden) => entry.specifier.includes(forbidden)))
      .map((entry) => `${relative(REPO, entry.file)} → ${entry.specifier}`)

    assert.deepEqual(
      offenders,
      [],
      `the baseline engine must not re-enter the hypothesis pipeline:\n${offenders.join("\n")}`,
    )
  })

  it("uses no node builtin — it does no I/O of its own", () => {
    const builtins = allImports()
      .map((entry) => entry.specifier)
      .filter((specifier) => specifier.startsWith("node:"))
    assert.deepEqual(builtins, [])
  })

  it("does not name the test double it is exercised with", () => {
    const offenders = allImports()
      .filter((entry) => entry.specifier.includes("fake-"))
      .map((entry) => `${relative(REPO, entry.file)} → ${entry.specifier}`)
    assert.deepEqual(offenders, [])
  })

  it("declares no publish, deploy, schedule or enable capability anywhere in the layer", () => {
    // DET-01 §10: the boundary is an ABSENCE, asserted rather than assumed. The
    // pattern looks for a DECLARATION OR CALL — the name followed by `(`, `:`
    // or `=` — so a sentence stating the absence does not read as the capability
    // it denies.
    const CAPABILITY = /\b(publish|deploy|schedule|enable)\s*[(:=]/

    const offenders: string[] = []
    for (const { file, source } of baselineSources()) {
      const found = CAPABILITY.exec(source)
      if (found !== null) {
        offenders.push(`${relative(REPO, file)} declares \`${found[1]}\``)
      }
    }
    assert.deepEqual(offenders, [])
  })

  it("reaches the guard, and reaches it as a VALUE — this layer builds guarded queries", () => {
    // The mirror of `program-boundary.test.ts`'s forbidden list. Asserted so the
    // contrast is on the record: the same module is banned in one layer and
    // required in the other, and neither fact is an accident.
    const guardImports = allImports().filter(
      (entry) => resolveSpecifier(entry.file, entry.specifier) === "src/threat-hunting/planning/query-guard.ts",
    )
    assert.ok(guardImports.length > 0, "the engine must reach the guard")
    assert.ok(
      guardImports.some((entry) => !entry.typeOnly),
      "the guard must be a VALUE import — a type-only one would mean nothing is enforced at runtime",
    )
  })
})
