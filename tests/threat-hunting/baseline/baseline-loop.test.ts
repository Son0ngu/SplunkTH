/**
 * PEAK-02-04: the loop closes — an outlier becomes a hunt.
 *
 * WHAT THIS FILE IS DEFENDING AGAINST
 *
 * The seam was designed in PEAK-01 and this is the first thing to cross it, so
 * the failure to guard against is the tempting one: treating a baseline outlier
 * as a FINDING. A ranker that puts a host at the top of a list is exactly the
 * kind of output that reads as a conclusion, and `HuntSource` already has a
 * `"baseline-outlier"` member — so the path from "this host is unusual" to
 * "this host is a threat" is one `status: "confirmed"` away, and nothing in the
 * type system would stop it.
 *
 * What stops it is that the item is PROPOSED, and that the hypothesis it carries
 * is the expected-explanation one. `AUTONOMOUS-HUNTING.md` §3: a quantity the
 * environment produces about itself is context, and becomes evidence only when a
 * hypothesis predicted something specific about it before it was measured. So
 * the assertions here are:
 *
 *   **the item is `proposed`, never `completed`** — nothing in this path
 *   executes anything, and a baseline run cannot start a hunt by itself;
 *
 *   **the hypothesis is falsifiable and is about the estate, not about malice**
 *   — "these values are expected for its role", which a hunt can fail to
 *   establish, rather than "this is suspicious", which would hand a hunt the
 *   answer it exists to test;
 *
 *   **the rationale carries the outlier's own deterministic sentence**, so the
 *   human reading the backlog sees "this is a lead, not a verdict" rather than a
 *   number with no provenance.
 *
 * The whole section runs offline against the synthetic estate — the only PEAK
 * piece that can, which is why PEAK-02 was the one to build.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { EstateProfiler } from "../../../src/threat-hunting/baseline/estate-profiler.ts"
import type { BaselineRequest, BaselineRun } from "../../../src/threat-hunting/baseline/types.ts"
import { HuntProgram } from "../../../src/threat-hunting/program/hunt-program.ts"
import { FakeSplunkProvider } from "../../../src/threat-hunting/splunk/fake-splunk-provider.ts"
import {
  SYNTHETIC_FIELDS,
  SYNTHETIC_INDEXES,
  SYNTHETIC_ESTATE_WINDOW,
  SYNTHETIC_NOW,
  SYNTHETIC_SOURCETYPES,
} from "../../../src/threat-hunting/splunk/synthetic-environment.ts"
import type { QueryBudget } from "../../../src/threat-hunting/types/query.ts"
import type { SplunkEnvironmentProfile } from "../../../src/threat-hunting/types/telemetry.ts"

const DAY = 24 * 60 * 60

function syntheticEnvironment(): SplunkEnvironmentProfile {
  return {
    // TW-01: the estate's own time DOMAIN, which the production profile builders
    // copy off the provider (`estateWindowField`). Without it the profiler anchors
    // its window to the wall clock, which for this synthetic estate lands a month
    // past its last event — so the fake answers `no-data` honestly, the ranker
    // returns no outliers, and every assertion below fails for a reason that has
    // nothing to do with the loop under test.
    estateWindow: {
      earliest: SYNTHETIC_ESTATE_WINDOW.earliest,
      latest: SYNTHETIC_ESTATE_WINDOW.latest,
    },
    indexes: SYNTHETIC_INDEXES.map((index) => ({
      name: index.name,
      eventCount: index.eventCount,
      overSeconds: 30 * DAY,
    })),
    sourcetypes: SYNTHETIC_SOURCETYPES.map((sourcetype) => ({
      name: sourcetype.name,
      index: sourcetype.index,
      eventCount: sourcetype.eventCount,
      lastSeen: "2026-08-31T23:58:00.000Z",
    })),
    fields: SYNTHETIC_FIELDS.map((field) => ({
      name: field.name,
      type: field.liveType,
      coverage: field.liveCoverage,
      sampleValues: field.sampleValues,
      sourcetype: field.sourcetype,
      verifiedAt: SYNTHETIC_NOW,
    })),
    guidelines: [],
    dataModels: [],
    lastVerifiedAt: SYNTHETIC_NOW,
    disagreements: [],
  }
}

const REQUEST: BaselineRequest = {
  concept: "process creation",
  index: "endpoint",
  sourcetype: "acme:process",
  entityField: "host_name",
  valueField: "process_command_line",
  lookbackSeconds: 30 * DAY,
}

const BUDGET: QueryBudget = {
  maxLookbackSeconds: 30 * DAY,
  maxResultRows: 100,
  maxRawEvents: 20,
  maxConcurrentSearches: 1,
  allowAllIndexes: false,
  allowRawEvidence: true,
  maxEvidenceSamples: 10,
}

/** A program and a profile, both offline. The whole loop, in one call. */
async function profiled(): Promise<{ program: HuntProgram; run: BaselineRun }> {
  const profiler = new EstateProfiler({ provider: new FakeSplunkProvider() })
  const run = await profiler.profile(REQUEST, BUDGET, syntheticEnvironment())
  return { program: new HuntProgram({ now: () => SYNTHETIC_NOW }), run }
}

// ── the arrow ───────────────────────────────────────────────────────────────

describe("an outlier becomes a backlog item, with no type changed to let it", () => {
  it("writes a PROPOSED item sourced from the baseline outlier", async () => {
    const { program, run } = await profiled()
    const item = program.proposeFromOutlier(run, "host-014", "analyst-a")

    // The union member PEAK-01 reserved, now with a producer. No type in
    // `types/program.ts` was widened to make this possible.
    assert.equal(item.source, "baseline-outlier")
    assert.equal(item.status, "proposed")
    assert.equal(item.priority, "medium")
    assert.equal(item.createdBy, "analyst-a")
    assert.equal(item.createdAt, SYNTHETIC_NOW)
    assert.equal(item.id, "backlog-1")

    // The concept is the RUN's, in the hunt's own vocabulary — the join key
    // between the backlog and the gap register.
    assert.deepEqual(item.requiredConcepts, ["process creation"])
  })

  it("states a hypothesis that could be refuted, and states it about the estate", async () => {
    const { program, run } = await profiled()
    const item = program.proposeFromOutlier(run, "host-014", "analyst-a")

    // Falsifiable, and phrased so that FAILING to establish it is a real result.
    // Not "host-014 is compromised" — the ranker has no way to know that, and a
    // hunt handed that claim would be a hunt handed its own answer.
    assert.match(item.hypothesisToTest, /the process_command_line values seen only on `host-014`/)
    assert.match(item.hypothesisToTest, /are expected for its role in this estate/)
    assert.match(item.hypothesisToTest, /finds no behaviour the estate does not already account for/)

    assert.match(item.objective, /determine whether the activity confined to `host-014` is expected/)
  })

  it("carries the ranker's own sentence, so the lead is not stripped of its caveat", async () => {
    const { program, run } = await profiled()
    const item = program.proposeFromOutlier(run, "host-014", "analyst-a")

    const outlier = run.outliers.find((candidate) => candidate.entity === "host-014")
    assert.ok(outlier !== undefined)

    assert.match(item.rationale, /proposed from baseline outlier `host-014` in run `baseline-run-1`/)
    assert.match(item.rationale, /2 of 3 `process_command_line` values unseen on any other `host_name`/)
    assert.match(item.rationale, /exclusiveShare 0\.667/)
    // The ranker's sentence travels with it, "This is a lead, not a verdict" and
    // all. A rationale that reduced the outlier to a score would be the first
    // step toward reading it as a finding.
    assert.match(item.rationale, /This is a lead, not a verdict/)
  })

  it("does not execute anything — proposing is not running", async () => {
    const { program, run } = await profiled()
    const item = program.proposeFromOutlier(run, "host-014", "analyst-a")

    assert.equal(program.backlog({ status: "running" }).length, 0)
    assert.equal(program.backlog({ status: "completed" }).length, 0)
    // The derived metrics agree: no hunt has run, and the one item is `proposed`.
    assert.equal(program.metrics().hunts.total, 0)
    assert.equal(program.metrics().backlog.total, 1)
    assert.equal(program.gaps().length, 0)
    // And the item is still `proposed` after being read back.
    assert.equal(program.backlog({ source: "baseline-outlier" })[0]?.id, item.id)
    assert.equal(program.backlog({ source: "baseline-outlier" })[0]?.status, "proposed")
  })

  it("leaves the run untouched — a profile is a value, not a cursor", async () => {
    const { program, run } = await profiled()
    const before = structuredClone(run)
    program.proposeFromOutlier(run, "host-001", "analyst-a")
    program.proposeFromOutlier(run, "host-014", "analyst-b")
    assert.deepEqual(run, before)
  })
})

// ── the refusal ─────────────────────────────────────────────────────────────

describe("a hunt cannot be proposed from an outlier nobody ranked", () => {
  it("refuses an entity the ranker did not return", async () => {
    const { program, run } = await profiled()

    assert.throws(
      () => program.proposeFromOutlier(run, "host-999", "analyst-a"),
      /no outlier `host-999` in baseline run `baseline-run-1`/,
    )
    // The refusal names why it matters, so the next author does not "helpfully"
    // relax it.
    assert.throws(
      () => program.proposeFromOutlier(run, "host-999", "analyst-a"),
      /would name a finding nobody made/,
    )
  })

  it("refuses even an entity the RUN saw, when the ranker did not put it in `outliers`", async () => {
    // A run can profile an estate and return NO outliers — every entity shares
    // its repertoire. `profiles` is then non-empty while `outliers` is empty,
    // and proposing from a profiled-but-unranked entity is exactly the mistake
    // this refusal exists for.
    const profiler = new EstateProfiler({ provider: new FakeSplunkProvider() })
    const run = await profiler.profile(
      // `host_name` as the VALUE and `process_name` as the entity: every host
      // runs `powershell.exe`, so nothing is exclusive to anyone.
      { ...REQUEST, entityField: "process_name", valueField: "host_name" },
      BUDGET,
      syntheticEnvironment(),
    )

    assert.ok(run.profiles.length > 0, "the fixture must profile something")
    assert.deepEqual(run.outliers, [], "the fixture must rank nothing")

    const program = new HuntProgram({ now: () => SYNTHETIC_NOW })
    assert.throws(
      () => program.proposeFromOutlier(run, run.profiles[0]?.entity ?? "", "analyst-a"),
      /no outlier/,
    )
  })
})

// ── the queue ───────────────────────────────────────────────────────────────

describe("the backlog holds baseline-derived work beside everything else", () => {
  it("lists the item under its own source, and the source filter is exact", async () => {
    const { program, run } = await profiled()

    program.addBacklogItem({
      objective: "determine whether the estate's proxy logs record egress to the payload host",
      source: "stakeholder-request",
      priority: "high",
      requiredConcepts: ["network connection"],
      hypothesisToTest: "the payload host appears in proxy telemetry",
      status: "proposed",
      rationale: "asked by the network team",
      createdBy: "analyst-b",
    })

    for (const entity of ["host-001", "host-014"]) {
      program.proposeFromOutlier(run, entity, "analyst-a")
    }

    const fromBaseline = program.backlog({ source: "baseline-outlier" })
    assert.equal(fromBaseline.length, 2)
    assert.deepEqual(
      fromBaseline.map((item) => item.id),
      ["backlog-2", "backlog-3"],
    )

    // The other item is untouched, and the filter did not leak.
    assert.equal(program.backlog().length, 3)
    assert.equal(program.backlog({ source: "stakeholder-request" }).length, 1)
  })

  it("mints distinct ids for two items proposed from one run", async () => {
    const { program, run } = await profiled()
    const first = program.proposeFromOutlier(run, "host-001", "analyst-a")
    const second = program.proposeFromOutlier(run, "host-014", "analyst-a")

    assert.notEqual(first.id, second.id)
    assert.notEqual(first.rationale, second.rationale)
    assert.match(second.rationale, /host-014/)
    assert.doesNotMatch(second.rationale, /host-001/)
  })
})
