/**
 * TH7C §2/§30: semantic group-by names are translated to physical fields.
 *
 * THE DEFECT THIS FILE PINS
 *
 * The planner names group-by fields in the language the CONCEPT uses — `host`,
 * `user`, `process name`. The environment stores them under different physical
 * names — `host_name`, `user_name`, `process_name` — and the translation lives
 * in `TelemetryMapping.fieldMapping`. The optimizer renders `groupBy` straight
 * into `stats count by <field>`, and the provider projects result rows by those
 * same physical names.
 *
 * So an UNtranslated `groupBy` produces:
 *
 *     index=endpoint sourcetype=acme:process | stats count by host
 *
 * which the environment answers happily — with counts and NO `host` column.
 * The reducer then surfaces zero candidate entities, because it looks for
 * `host_name`. `RUN_EVIDENCE_SEARCH` requires a candidate entity (§19), so it
 * never becomes legal, and the hunt ends having "looked" and found nothing
 * while holding a result set it could not read. Nothing errors.
 *
 * WHY THE ASSERTION IS ON THE SPL AND NOT ON `QueryIntent`
 *
 * Asserting `intent.groupBy === ["host_name"]` would pass against a pipeline
 * that computed the right array and then rendered it wrongly. The claim being
 * tested is about the query the PROVIDER RECEIVES, so the assertion reads the
 * executed SPL — the last point before the environment sees it.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { HuntController } from "../../src/threat-hunting/autonomy/hunt-controller.ts"
import {
  FakeHuntPlanner,
  canonicalHuntScript,
} from "../../src/threat-hunting/autonomy/planner.ts"
import type { HuntAction } from "../../src/threat-hunting/autonomy/actions.ts"
import { DEFAULT_HUNT_BUDGET } from "../../src/threat-hunting/hunt-orchestrator.ts"
import { FakeKnowledgeProvider } from "../../src/threat-hunting/knowledge/fake-knowledge-provider.ts"
import { FakeSplunkProvider } from "../../src/threat-hunting/splunk/fake-splunk-provider.ts"
import type { ThreatInput } from "../../src/threat-hunting/types/threat.ts"

const SCENARIO: ThreatInput = {
  id: "threat-1",
  kind: "threat-intelligence",
  title: "Detect suspicious PowerShell download activity",
  text: [
    "Reported activity: a PowerShell process retrieves a remote payload and executes it.",
    "The command line uses DownloadString or IEX against an external host.",
    "The window is hidden to avoid user interaction.",
  ].join(" "),
}

const HYPOTHESIS_ID = "hypothesis-behavior-threat-1"

function controller(
  script: readonly HuntAction[] = canonicalHuntScript(HYPOTHESIS_ID),
): { hunt: HuntController; splunk: FakeSplunkProvider } {
  const splunk = new FakeSplunkProvider()
  const hunt = new HuntController({
    knowledge: new FakeKnowledgeProvider(),
    splunk,
    planner: new FakeHuntPlanner(script),
    queryBudget: DEFAULT_HUNT_BUDGET,
  })
  return { hunt, splunk }
}

/**
 * The `stats count by ...` clause of the aggregate search, or a loud failure.
 *
 * Reaches into the SPL because the field name in that clause IS the thing under
 * test — a helper that returned a parsed field list would be a second
 * implementation of the renderer, and could agree with a broken one.
 */
function aggregateByClause(splunk: FakeSplunkProvider): string {
  const aggregate = splunk.executedSearches.find((search) => search.spl.includes("stats count"))
  assert.ok(aggregate !== undefined, "the hunt never ran an aggregate search")
  const match = /stats count by ([^\s|]+)/.exec(aggregate.spl)
  assert.ok(match?.[1] !== undefined, `no \`by\` clause in: ${aggregate.spl}`)
  return match[1]
}

// ── §30: the semantic name is translated, and never reaches the SPL ─────────

describe("§30 — a semantic group-by name is translated to its physical field", () => {
  it("renders `stats count by host_name`, not `by host`", async () => {
    const { hunt, splunk } = controller()
    await hunt.run(SCENARIO)

    // The canonical script groups by the CONCEPT's word, `host`.
    const aggregate = canonicalHuntScript(HYPOTHESIS_ID)[3]
    assert.equal(aggregate?.type, "RUN_AGGREGATE_SEARCH", "sanity: turn 4 is the aggregate")
    assert.equal(
      aggregate.type === "RUN_AGGREGATE_SEARCH" ? aggregate.groupBy[0] : undefined,
      "host",
      "sanity: the planner asked for the semantic name",
    )

    assert.equal(
      aggregateByClause(splunk),
      "host_name",
      "the planner's semantic name reached the query untranslated",
    )
  })

  it("never emits the planner's semantic name as a FIELD in the executed SPL", async () => {
    const { hunt, splunk } = controller()
    await hunt.run(SCENARIO)

    // A bare `host` token must not appear as a field name. The check is
    // deliberately narrow: `host_name="host-014"` contains the substring `host`
    // inside a quoted VALUE, which is correct SPL and not the defect. So this
    // looks for `host` only where a field name can appear — as a `stats count
    // by` target (checked above) and as a `fields` list entry.
    for (const search of splunk.executedSearches) {
      const fieldsClause = /fields ([^|]+)/.exec(search.spl)?.[1]
      if (fieldsClause === undefined) continue
      const names = fieldsClause.trim().split(/\s+/)
      assert.ok(
        !names.includes("host"),
        `an untranslated \`host\` field reached the provider: ${search.spl}`,
      )
      assert.ok(
        names.includes("host_name"),
        `the physical field must be named in \`fields\`: ${search.spl}`,
      )
    }
  })

  it("mints candidate entity ids from the TRANSLATED field, so an evidence search can be legal", async () => {
    // This is the consequence the translation exists for. The aggregate mints
    // `<mapped field>:<value>`; if the field were `host` the ids would be
    // `host:host-014`, which the validator refuses as `unknown-entity`.
    const { hunt, splunk } = controller()
    const result = await hunt.run(SCENARIO)

    assert.equal(aggregateByClause(splunk), "host_name")

    // The evidence search was legal, so the minted ids matched what it named.
    const evidence = hunt.plannerLedger
      .all()
      .find((entry) => entry.chosenAction?.type === "RUN_EVIDENCE_SEARCH")
    assert.ok(evidence !== undefined, "the script ran an evidence search")
    assert.equal(
      evidence.validation.accepted,
      true,
      "the evidence search must be legal once the aggregate surfaces entities",
    )

    // And the hunt settled on evidence rather than on an unreadable result set.
    assert.notEqual(result.finalStatus, "open")
  })
})

// ── §2: a planner cannot bypass the mapping by naming the physical field ────

describe("§2 — naming a physical field gains the planner nothing", () => {
  it("still translates, so `host` and `host_name` produce the same query", async () => {
    // If the planner supplies the PHYSICAL name, the translation is a no-op —
    // `fieldMapping["host_name"]` is undefined, so the `?? group` fallback
    // keeps it. The mapping still decides; the planner does not.
    const physical = canonicalHuntScript(HYPOTHESIS_ID).map((action) =>
      action.type === "RUN_AGGREGATE_SEARCH" ? { ...action, groupBy: ["host_name"] } : action,
    )
    const { hunt, splunk } = controller(physical)
    await hunt.run(SCENARIO)

    assert.equal(
      aggregateByClause(splunk),
      "host_name",
      "a physical name must round-trip unchanged, not be double-translated",
    )
  })

  it("translates every group-by field, not just the first", async () => {
    const multi = canonicalHuntScript(HYPOTHESIS_ID).map((action) =>
      action.type === "RUN_AGGREGATE_SEARCH"
        ? { ...action, groupBy: ["host", "user"] }
        : action,
    )
    const { hunt, splunk } = controller(multi)
    await hunt.run(SCENARIO)

    const aggregate = splunk.executedSearches.find((search) => search.spl.includes("stats count"))
    assert.ok(aggregate !== undefined)
    // Both names map, and the order the planner gave is preserved — the
    // translation is a rename, not a reordering.
    assert.match(aggregate.spl, /stats count by host_name, user_name/)
  })
})
