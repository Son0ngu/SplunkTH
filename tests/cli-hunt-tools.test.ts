/**
 * The threat-hunting tool surface is REGISTERED, not merely implemented.
 *
 * WHY THIS FILE EXISTS
 *
 * `docs/BACKLOG.md` records, as the reason GUARD-01 and the §18 permission gap
 * both survived review: *"It is also **not wired up in `src/`** — nothing calls
 * `createThreatHuntingTools` yet — so the gap is latent today and becomes live
 * the moment the tools are registered."*
 *
 * Latent-and-looking-correct is the failure mode this repository keeps hitting,
 * and the cure is not more care — it is a caller in `src/`. This file pins that
 * caller, in two directions:
 *
 *   BEHAVIOURAL — the surface composes, and it composes the REAL things. The
 *   environment profile is built by ASKING the providers, so a fixture swapped
 *   underneath would show up here; and the guard is the real `QueryGuard`, which
 *   is asserted by making it refuse something rather than by inspecting a type.
 *
 *   STRUCTURAL — a source scan over `src/`, because the defect being guarded
 *   against is a call site that quietly disappears. A behavioural test cannot
 *   see that: with no caller, this test file would still pass if it kept its own
 *   `createHuntToolSurface()` call. Only reading the tree can tell.
 */

import assert from "node:assert/strict"
import { readFileSync, readdirSync, statSync } from "node:fs"
import { dirname, join, resolve } from "node:path"
import { fileURLToPath } from "node:url"
import { describe, it } from "node:test"

import { createHuntToolSurface } from "../src/cli/threat-hunting-tools.ts"
import { FakeKnowledgeProvider } from "./support/fake-knowledge-provider.ts"
import { FakeSplunkProvider } from "./support/fake-splunk-provider.ts"
import { GuardedQueryRefused } from "../src/threat-hunting/tools/register-threat-hunting-tools.ts"
import type { JsonValue } from "../src/types/json.ts"

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..")
const SRC_ROOT = join(REPO_ROOT, "src")

const EXPECTED_TOOL_NAMES = [
  "knowledge_lookup",
  "discover_telemetry",
  "profile_fields",
  "estimate_search",
  "run_aggregate_search",
  "run_evidence_search",
  "get_existing_detection",
  "run_hunt",
] as const

function testSurface() {
  return createHuntToolSurface({}, {
    knowledge: new FakeKnowledgeProvider(),
    splunk: new FakeSplunkProvider(),
  })
}

/** Every `.ts` file under `src/`, as repo-relative paths. */
function sourceFiles(dir: string, out: string[] = []): string[] {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry)
    if (statSync(full).isDirectory()) sourceFiles(full, out)
    else if (entry.endsWith(".ts")) out.push(full)
  }
  return out
}

describe("the threat-hunting surface composes", () => {
  it("registers all eight tools", async () => {
    const surface = await testSurface()
    assert.deepEqual(
      surface.tools.map((tool) => tool.descriptor.name),
      [...EXPECTED_TOOL_NAMES],
    )
  })

  it("builds the environment profile by ASKING the providers, not from a fixture", async () => {
    const surface = await testSurface()

    assert.ok(surface.environment.indexes.length > 0, "no indexes were discovered")
    assert.ok(surface.environment.sourcetypes.length > 0, "no sourcetypes were discovered")
    assert.ok(surface.environment.fields.length > 0, "no fields were profiled")

    // The load-bearing one. `parent_process_name` is planted on the synthetic
    // estate at 12% coverage — the §10 `mismatch` case, and the reason
    // `MIN_GROUPBY_COVERAGE` exists. Its coverage is only visible if
    // `profileFields` was actually called, so the VALUE is asserted rather than
    // the name: a profile copied out of `synthetic-environment.ts` would carry
    // `liveCoverage` and could not tell the two apart, but nothing that skipped
    // the provider would produce this number.
    const parent = surface.environment.fields.find((f) => f.name === "parent_process_name")
    assert.ok(parent !== undefined, "the 12%-coverage field is absent — profileFields was not called")
    assert.equal(
      parent.coverage,
      0.12,
      "the coverage is not the live-observed value; the profile did not come from the provider",
    )
  })

  it("passes the REAL guard, proven by making it refuse", async () => {
    // A stubbed or omitted guard would accept this. `index=*` is the case
    // GUARD-01 was about, and it is asserted here through the composed surface
    // rather than through a hand-built tool, so the assertion covers the wiring.
    const surface = await testSurface()
    const aggregate = surface.tools.find((t) => t.descriptor.name === "run_aggregate_search")
    assert.ok(aggregate !== undefined)

    // The registry dispatches dynamically, so the erased input type is narrowed
    // here the same way `threat-hunting-tools.test.ts` does it.
    const callable = aggregate.descriptor as unknown as {
      execute: (input: JsonValue) => Promise<unknown>
    }

    await assert.rejects(
      () => callable.execute({ indexes: ["*"], lookbackSeconds: 3600 }),
      (error: unknown) => {
        assert.ok(error instanceof GuardedQueryRefused, `expected a guard refusal, got ${error}`)
        assert.ok(error.codes.includes("index-wildcard"))
        return true
      },
    )

    const splunk = surface.splunk as { executedSearches?: unknown[] }
    assert.equal(
      splunk.executedSearches?.length ?? 0,
      0,
      "the query was refused but reached the provider anyway",
    )
  })
  it("composes an ABSOLUTE window, so the estate-anchored guard admits it", async () => {
    // The provider declares the synthetic estate's domain, so `admitSearch`
    // resolves a window against that domain. A relative `earliest=-3600s` in the
    // composed SPL contradicts the typed window and the guard refuses it — the
    // tool would be unusable for the only estate it ships against.
    const surface = await testSurface()
    const aggregate = surface.tools.find((t) => t.descriptor.name === "run_aggregate_search")
    assert.ok(aggregate !== undefined)
    const callable = aggregate.descriptor as unknown as {
      execute: (input: JsonValue) => Promise<unknown>
    }

    await callable.execute({
      indexes: ["endpoint"],
      sourcetypes: ["acme:process"],
      groupBy: ["host_name"],
      lookbackSeconds: 3600,
    })

    const executed = (
      surface.splunk as unknown as { executedSearches: { spl: string }[] }
    ).executedSearches
    assert.equal(executed.length, 1, "the admitted query reached the provider")
    const spl = executed[0]!.spl
    assert.match(spl, /\bearliest=\d+\b/, "the window is rendered as absolute epoch seconds")
    assert.match(spl, /\blatest=\d+\b/)
    assert.doesNotMatch(spl, /earliest=-/, "a relative term cannot be checked against the typed window")
  })
})

describe("the surface has a caller in `src/`", () => {
  it("`createThreatHuntingTools` is called from a module outside its own definition", () => {
    // The milestone's central claim, and the one that would silently revert if
    // someone deleted the wiring: BACKLOG recorded that the tools were
    // "not wired up in `src/`", which is what made every gap in them latent.
    const callers = sourceFiles(SRC_ROOT)
      .filter((file) => !file.endsWith(join("tools", "register-threat-hunting-tools.ts")))
      .filter((file) => readFileSync(file, "utf8").includes("createThreatHuntingTools("))
      .map((file) => file.slice(REPO_ROOT.length + 1))

    assert.deepEqual(
      callers.sort(),
      ["src/cli/threat-hunting-tools.ts"],
      "the only production caller of the tool surface changed — update this list deliberately",
    )
  })

  it("the CLI actually offers it, behind `--hunt`", () => {
    // `createHuntToolSurface` existing is not the same as the CLI reaching it.
    // A flag that parses but is never consulted is the same latent shape one
    // level up, so the session construction is read directly.
    const main = readFileSync(join(SRC_ROOT, "cli", "main.ts"), "utf8")
    assert.match(main, /case "--hunt":/, "`--hunt` is not parsed")
    assert.match(
      main,
      /options\.hunt \? await createHuntToolSurface\(\)/,
      "`--hunt` is parsed but never consulted",
    )
    assert.match(
      main,
      /huntSurface\.tools/,
      "the composed tools never reach the session",
    )
  })
})

describe("the CLI's default surface is unchanged", () => {
  it("`--hunt` is off unless asked for", () => {
    // The built-in coding-agent surface must not grow threat-hunting tools by
    // default: eight extra tools in every session would change the posture of
    // runs that never asked to hunt.
    const main = readFileSync(join(SRC_ROOT, "cli", "main.ts"), "utf8")
    assert.match(main, /hunt: false,/, "the default flipped to on")
  })

  it("a bare `--hunt` takes no value", () => {
    // It is a switch, not an option with an argument. `next()` would consume the
    // user's prompt as its value.
    const main = readFileSync(join(SRC_ROOT, "cli", "main.ts"), "utf8")
    const block = main.slice(main.indexOf('case "--hunt":'), main.indexOf('case "--hunt":') + 80)
    assert.equal(
      /next\(\)/.test(block),
      false,
      "`--hunt` consumes the following argument",
    )
  })
})
