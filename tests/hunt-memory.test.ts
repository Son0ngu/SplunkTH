/**
 * What later hunts recall: analysts' answers to findings, the other hunts that
 * met an entity, and field profiles kept between processes.
 *
 * Fixture (database): run A confirmed a finding on src_ip:203.0.113.7 and run
 * B rejected one on src_ip:10.0.0.5; the graph index holds runs A and C, both
 * of which met 203.0.113.7. Run C is the hunt doing the looking up.
 */

import assert from "node:assert/strict"
import { describe, it, test } from "node:test"

import type { HuntAction } from "../src/threat-hunting/autonomy/actions.ts"
import { recallLabel, type EntityHistory } from "../src/threat-hunting/autonomy/entity-history.ts"
import { HuntController } from "../src/threat-hunting/autonomy/hunt-controller.ts"
import { DEFAULT_HUNT_BUDGET } from "../src/threat-hunting/hunt-orchestrator.ts"
import { CATALOGUE_MAX_AGE_MS, PostgresHuntMemory } from "../src/threat-hunting/runtime/hunt-memory-store.ts"
import { CachedSplunkProvider, ProviderCache, type FieldCatalogue } from "../src/threat-hunting/splunk/cached-provider.ts"
import type { FieldProfile } from "../src/threat-hunting/types/telemetry.ts"
import { RecordingPlanner } from "./support/recording-planner.ts"
import { FakeHuntPlanner } from "./support/scripted-planner.ts"
import { ScriptedSplunkProvider, type ScriptedReply } from "./support/scripted-splunk-provider.ts"
import { NEEDS_DATABASE, withTestStore } from "./support/test-database.ts"
import { WEB_NOW, WEB_SCAN_HYPOTHESIS_ID, WEB_SCAN_THREAT, webEstate, webKnowledge } from "./support/web-estate.ts"

const H = WEB_SCAN_HYPOTHESIS_ID
const ACTOR = "src_ip:203.0.113.7"
const verdict = (runId: string, value: string, decision: "confirmed" | "rejected") => ({
  runId, field: "src_ip", value, decision, conclusion: "supported", huntTitle: `hunt ${runId}`, decidedBy: "analyst-1", decidedAt: "2026-11-12T08:00:00.000Z", note: `${decision} after reading the logs`,
})

describe("hunt memory in PostgreSQL", { skip: NEEDS_DATABASE }, () => {
  test("recalls analysts' answers and the other hunts that met an entity, never the hunt asking", async () => {
    await withTestStore(async (store) => {
      const memory = new PostgresHuntMemory(async () => store)
      await memory.recordVerdict(verdict("run-a", "203.0.113.7", "confirmed"))
      await memory.recordVerdict(verdict("run-b", "10.0.0.5", "rejected"))
      // Recorded again, the answer is replaced, not duplicated.
      await memory.recordVerdict({ ...verdict("run-a", "203.0.113.7", "confirmed"), note: "matches the login logs" })
      await memory.recordVerdict(verdict("run-c", "203.0.113.7", "rejected"))
      for (const [runId, title, startedAt] of [["run-a", "Bruteforce", "2026-11-12T08:00:00.000Z"], ["run-c", "Today", "2026-11-13T08:00:00.000Z"]] as const) {
        await store.query("INSERT INTO graph_runs (run_id, version, title, state, verdict, started_at) VALUES ($1, 'v1', $2, 'completed', 'supported', $3)", [runId, title, startedAt])
      }
      await store.query("INSERT INTO graph_nodes (id, kind, label) VALUES ('ent:src_ip=203.0.113.7', 'entity', '203.0.113.7')")
      for (const runId of ["run-a", "run-c"]) {
        await store.query("INSERT INTO graph_links (run_id, node_id, state, queries) VALUES ($1, 'ent:src_ip=203.0.113.7', 'drilled', 2)", [runId])
      }

      const recalled = await memory.forRun("run-c").history([ACTOR, "src_ip:10.0.0.5", "src_ip:10.9.9.9"])
      const actor = recalled.get(ACTOR)
      assert.deepEqual(actor?.verdicts.map((entry) => [entry.decision, entry.huntTitle, entry.note]), [["confirmed", "hunt run-a", "matches the login logs"]])
      assert.deepEqual(actor?.hunts.map((hunt) => [hunt.title, hunt.state, hunt.verdict]), [["Bruteforce", "drilled", "supported"]])
      assert.equal(actor?.huntCount, 1)
      assert.equal(recalled.get("src_ip:10.0.0.5")?.verdicts[0]?.decision, "rejected")
      assert.equal(recalled.has("src_ip:10.9.9.9"), false)
    })
  })

  test("keeps a field profile for a day, then asks for a fresh one", async () => {
    await withTestStore(async (store) => {
      let now = new Date("2026-11-13T08:00:00.000Z")
      const memory = new PostgresHuntMemory(async () => store, { now: () => now })
      const fields = [{ name: "src_ip", type: "string", coverage: 1, sampleValues: ["10.0.0.5"], sourcetype: "web:access", verifiedAt: now.toISOString() }] as unknown as FieldProfile[]
      assert.equal(await memory.read("web", "web:access"), undefined)
      await memory.write("web", "web:access", fields)
      assert.deepEqual(await memory.read("web", "web:access"), fields)
      now = new Date(now.getTime() + CATALOGUE_MAX_AGE_MS + 1)
      assert.equal(await memory.read("web", "web:access"), undefined)
    })
  })
})

describe("the field catalogue in front of live profiling", () => {
  const field = { name: "src_ip", type: "string", coverage: 1, sampleValues: [], sourcetype: "web:access", verifiedAt: "2026-11-13T08:00:00.000Z" } as unknown as FieldProfile
  class MemoryCatalogue implements FieldCatalogue {
    readonly kept = new Map<string, readonly FieldProfile[]>()
    failing = false
    async read(index: string, sourcetype: string) {
      if (this.failing) throw new Error("database down")
      return this.kept.get(`${index}/${sourcetype}`)
    }
    async write(index: string, sourcetype: string, fields: readonly FieldProfile[]) {
      this.kept.set(`${index}/${sourcetype}`, fields)
    }
  }
  const live = (fields: readonly FieldProfile[]) => {
    const inner = new ScriptedSplunkProvider(webEstate(), [])
    let calls = 0
    inner.profileFields = async () => {
      calls += 1
      return fields
    }
    return { inner, calls: () => calls }
  }

  it("profiles live once, keeps the answer, and the next process reads it without profiling", async () => {
    const catalogue = new MemoryCatalogue()
    const first = live([field])
    assert.deepEqual(await new CachedSplunkProvider(first.inner, new ProviderCache(), catalogue).profileFields("web:access", "web"), [field])
    assert.equal(first.calls(), 1)
    const second = live([field])
    assert.deepEqual(await new CachedSplunkProvider(second.inner, new ProviderCache(), catalogue).profileFields("web:access", "web"), [field])
    assert.equal(second.calls(), 0)
  })

  it("keeps no empty profile, and profiles live when the catalogue cannot answer", async () => {
    const catalogue = new MemoryCatalogue()
    await new CachedSplunkProvider(live([]).inner, new ProviderCache(), catalogue).profileFields("web:access", "web")
    assert.equal(catalogue.kept.size, 0)
    catalogue.failing = true
    const fallback = live([field])
    assert.deepEqual(await new CachedSplunkProvider(fallback.inner, new ProviderCache(), catalogue).profileFields("web:access", "web"), [field])
    assert.equal(fallback.calls(), 1)
  })
})

describe("a hunt that recalls", () => {
  const BY_SOURCE: ScriptedReply = { match: /\| stats count by src_ip/, rows: [{ src_ip: "203.0.113.7", count: 21_000 }, ...[5, 6, 7, 8, 9].map((host) => ({ src_ip: `10.0.0.${host}`, count: 300 }))] }
  const VERIFY: HuntAction = { type: "VERIFY_TELEMETRY", hypothesisId: H, concepts: ["http request"], reason: "v" }
  const RANK: HuntAction = { type: "RUN_AGGREGATE_SEARCH", hypothesisId: H, objective: "rank", concepts: ["http request"], desiredTimeRangeSeconds: 604_800, groupBy: ["source"], reason: "rank" }
  const INCONCLUSIVE: HuntAction = { type: "CONCLUDE_HUNT", hypothesisId: H, conclusion: "inconclusive", reason: "done" }
  const recall = { verdicts: [{ decision: "confirmed" as const, conclusion: "supported", huntTitle: "Bruteforce", decidedBy: "analyst-1", decidedAt: "2026-11-12T08:00:00.000Z", note: "matches the login logs" }], hunts: [{ title: "Bruteforce", state: "drilled", verdict: "supported", startedAt: "2026-11-12T08:00:00.000Z" }], huntCount: 1 }
  const run = (history: EntityHistory) => {
    const planner = new RecordingPlanner(new FakeHuntPlanner([VERIFY, RANK, INCONCLUSIVE]))
    const controller = new HuntController({ knowledge: webKnowledge(), splunk: new ScriptedSplunkProvider(webEstate(), [BY_SOURCE]), planner, queryBudget: DEFAULT_HUNT_BUDGET, now: WEB_NOW, entityHistory: history })
    return { planner, outcome: controller.run(WEB_SCAN_THREAT) }
  }

  it("shows the planner what earlier hunts knew, beside the entity, and carries it into the summary", async () => {
    const asked: string[][] = []
    const { planner, outcome } = run({ history: async (ids) => (asked.push([...ids]), new Map([[ACTOR, recall]])) })
    const result = await outcome
    assert.equal(asked.length, 1)
    assert.equal(asked[0]?.[0], ACTOR)
    const label = recallLabel(recall)
    assert.match(label, /^an analyst confirmed a "supported" finding on it in "Bruteforce" \(analyst-1, 2026-11-12: matches the login logs\); met in 1 other hunt\(s\): "Bruteforce" \(drilled, supported, 2026-11-12\)$/)
    assert.equal(planner.states.at(-1)?.evidence.candidateEntities.find((entity) => entity.id === ACTOR)?.history, label)
    assert.equal(planner.states.at(-1)?.evidence.candidateEntities.find((entity) => entity.id === "src_ip:10.0.0.5")?.history, undefined)
    assert.equal(result.summary.traced.entities.find((entity) => entity.entityId === ACTOR)?.history, label)
  })

  it("goes on without labels when the history cannot answer", async () => {
    const { planner, outcome } = run({ history: async () => { throw new Error("database down") } })
    const result = await outcome
    assert.equal(result.termination, "concluded")
    assert.ok(planner.states.at(-1)?.evidence.candidateEntities.every((entity) => entity.history === undefined))
  })
})
