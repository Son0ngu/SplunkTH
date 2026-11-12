/**
 * The cross-hunt graph index: hunts related through the telemetry, entities
 * and hypotheses they share, kept in PostgreSQL and rebuilt from the runs.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import type { Store } from "../../src/storage/database.ts"
import { buildHuntGraph, type HuntGraph } from "../../src/threat-hunting/runtime/hunt-graph.ts"
import { HuntGraphIndex, indexedRun, type IndexedRun } from "../../src/threat-hunting/runtime/hunt-graph-index.ts"
import type { HuntRunRecord } from "../../src/threat-hunting/runtime/types.ts"
import { NEEDS_DATABASE, withTestStore } from "../support/test-database.ts"

const AT = "2026-11-12T00:00:00.000Z"

function record(runId: string, lines: readonly string[], patch: Partial<HuntRunRecord> = {}): HuntRunRecord {
  return {
    version: 2,
    runId,
    revision: 1,
    threat: { id: runId, kind: "threat-intelligence", title: `Hunt ${runId}`, text: "…" },
    startedBy: "soc-a",
    planner: "deepseek",
    state: "completed",
    status: "inconclusive (concluded)",
    startedAt: AT,
    updatedAt: AT,
    lastEventSequence: 0,
    lines: [...lines],
    ...patch,
  }
}

/** The trace lines of a hunt that drilled into `entities` on one sourcetype. */
function linesFor(sourcetype: string, entities: readonly (readonly [string, string])[]): string[] {
  return entities.flatMap(([field, value], index) => [
    `mcp-query     query-${index} — evidence guard=ALLOW status=pending`,
    `mcp-spl       query-${index} — search index=web sourcetype=${sourcetype} ${field}="${value}" | head 10`,
    `mcp-result    query-${index} — status=ok events=10 rows=10 elapsed=5ms`,
  ])
}

function fixture(store: Store) {
  const runs = [
    record("run-a", linesFor("web:access", [["src_ip", "203.0.113.7"]]), { startedAt: "2026-11-10T00:00:00.000Z" }),
    record("run-b", linesFor("web:access", [["src_ip", "203.0.113.7"], ["host", "web-01"]]), {
      startedAt: "2026-11-11T00:00:00.000Z",
      status: "supported (concluded)",
    }),
    record("run-c", linesFor("os:process", [["host", "web-01"]]), { startedAt: "2026-11-12T00:00:00.000Z" }),
    record("run-d", linesFor("dns:query", [["query", "example.test"]]), { startedAt: "2026-11-13T00:00:00.000Z" }),
  ]
  const index = new HuntGraphIndex(store)
  const byId = new Map(runs.map((run) => [run.runId, run]))
  const built: string[] = []
  const graphOf = (runId: string): HuntGraph | undefined => {
    const run = byId.get(runId)
    if (run === undefined) return undefined
    built.push(runId)
    return buildHuntGraph(run, [], [])
  }
  const sync = (list: readonly HuntRunRecord[] = [...byId.values()]) => index.sync(list.map(indexedRun), graphOf)
  return { index, byId, built, sync }
}

describe("a run recorded before the event log", () => {
  it("is drawn from its trace lines", () => {
    const graph = buildHuntGraph(record("run-a", linesFor("web:access", [["src_ip", "203.0.113.7"]])), [], [])
    const ids = graph.nodes.map((node) => node.id)
    assert.ok(ids.includes("tel:web/web:access"), ids.join(", "))
    assert.ok(ids.includes("ent:src_ip=203.0.113.7"))
    assert.ok(graph.edges.some((edge) => edge.kind === "drills" && edge.from === "ent:src_ip=203.0.113.7"))
  })
})

describe("the cross-hunt graph index", { skip: NEEDS_DATABASE }, () => {
  it("indexes every run once and rebuilds only what changed", () =>
    withTestStore(async (store) => {
      const { index, byId, built, sync } = fixture(store)
      assert.deepEqual(await sync(), { indexed: 4, removed: 0 })
      assert.equal(await index.versionOf("run-a"), "1")
      built.length = 0
      assert.deepEqual(await sync(), { indexed: 0, removed: 0 })
      assert.deepEqual(built, [])

      byId.set("run-a", { ...byId.get("run-a")!, revision: 2 })
      assert.deepEqual(await sync(), { indexed: 1, removed: 0 })
      assert.deepEqual(built, ["run-a"])
      assert.equal(await index.versionOf("run-a"), "2")
    }))

  it("names the other hunts that met the same node, and how", () =>
    withTestStore(async (store) => {
      const { index, sync } = fixture(store)
      await sync()
      const related = await index.related("run-a")
      assert.deepEqual(
        related.nodes["ent:src_ip=203.0.113.7"]?.map((run) => [run.runId, run.how, run.verdict]),
        [["run-b", "drilled", "supported"]],
      )
      assert.deepEqual(related.nodes["tel:web/web:access"]?.map((run) => run.runId), ["run-b"])
    }))

  it("walks from hunt to hunt through shared entities, two hops at most", () =>
    withTestStore(async (store) => {
      const { index, sync } = fixture(store)
      await sync()
      assert.deepEqual(
        (await index.related("run-a")).runs.map((run) => [run.runId, run.distance, run.shared]),
        [
          ["run-b", 1, 2],
          ["run-c", 2, 0],
        ],
      )
      // run-d shares nothing with anyone.
      assert.deepEqual(await index.related("run-d"), { runId: "run-d", nodes: {}, runs: [] })
    }))

  it("does not relate hunts through telemetry alone beyond the direct link", () =>
    withTestStore(async (store) => {
      const { index, byId, sync } = fixture(store)
      byId.set("run-e", record("run-e", linesFor("os:process", [["user", "svc-backup"]])))
      await sync()
      // run-e shares only the sourcetype with run-c, so it reaches nothing further.
      assert.deepEqual((await index.related("run-e")).runs.map((run) => [run.runId, run.distance]), [["run-c", 1]])
    }))

  it("forgets a run that is gone, and the nodes only it linked", () =>
    withTestStore(async (store) => {
      const { index, byId, sync } = fixture(store)
      await sync()
      byId.delete("run-d")
      assert.deepEqual(await sync(), { indexed: 0, removed: 1 })
      assert.equal(await index.versionOf("run-d"), undefined)
      const left = await store.query("SELECT id FROM graph_nodes WHERE id LIKE '%example.test%' OR id LIKE '%dns%'")
      assert.deepEqual(left, [])
    }))

  it("replaces a run's links when it is indexed again", () =>
    withTestStore(async (store) => {
      const { index, byId, sync } = fixture(store)
      await sync()
      byId.set("run-a", record("run-a", linesFor("web:access", [["src_ip", "198.51.100.9"]]), { revision: 2 
    }))
    await sync()
    const links = (await store.query("SELECT node_id FROM graph_links WHERE run_id = 'run-a' ORDER BY node_id")).map(
      (row) => String(row["node_id"]),
    )
    assert.deepEqual(links, ["ent:src_ip=198.51.100.9", "tel:web/web:access"])
    assert.deepEqual((await index.related("run-a")).nodes["ent:src_ip=203.0.113.7"], undefined)}))

  it("draws all hunts in one graph whose edges all have both ends", () =>
    withTestStore(async (store) => {
      const { index, sync } = fixture(store)
      await sync()
      const graph = await index.overview()
      assert.equal(graph.runId, "*")
      assert.equal(graph.live, false)
      assert.deepEqual(
        graph.nodes.filter((node) => node.kind === "run").map((node) => node.id),
        ["run:run-d", "run:run-c", "run:run-b", "run:run-a"],
      )
      const ids = new Set(graph.nodes.map((node) => node.id))
      assert.ok(ids.has("ent:src_ip=203.0.113.7") && ids.has("tel:web/web:access"))
      for (const edge of graph.edges) assert.ok(ids.has(edge.from) && ids.has(edge.to), edge.id)
      const shared = graph.nodes.find((node) => node.id === "ent:src_ip=203.0.113.7")
      assert.equal(shared?.facts.find((fact) => fact.name === "Hunts")?.value, "2")
      assert.equal(graph.nodes.find((node) => node.id === "run:run-b")?.state, "supported")
    }))

  it("gives the cross-hunt graph a version that changes with any run", () =>
    withTestStore(async (store) => {
      const { index, byId, sync } = fixture(store)
      await sync()
      const before = (await index.overview()).version
      assert.equal((await index.overview()).version, before)
      byId.set("run-a", { ...byId.get("run-a")!, revision: 9 })
      await sync()
      assert.notEqual((await index.overview()).version, before)
    }))

  it("caps the hunts drawn and says how many were left out", () =>
    withTestStore(async (store) => {
      const { index, sync } = fixture(store)
      await sync()
      const graph = await index.overview(2)
      assert.equal(graph.nodes.filter((node) => node.kind === "run").length, 2)
      assert.equal(graph.hidden.runs, 2)
      const ids = new Set(graph.nodes.map((node) => node.id))
      for (const edge of graph.edges) assert.ok(ids.has(edge.from) && ids.has(edge.to), edge.id)
    }))

  it("draws every entity unless a limit is asked for, keeping the most important", () =>
    withTestStore(async (store) => {
      const { index, sync } = fixture(store)
      await sync()
      const all = await index.overview()
      const entities = all.nodes.filter((node) => node.kind === "entity")
      assert.ok(entities.length >= 2)
      assert.equal(all.hidden.entities, 0)
      const one = await index.overview(undefined, 1)
      const kept = one.nodes.filter((node) => node.kind === "entity")
      assert.equal(kept.length, 1)
      assert.equal(one.hidden.entities, entities.length - 1)
      // The one kept was drilled into and met by two hunts, the most any entity reached here.
      assert.ok(["ent:src_ip=203.0.113.7", "ent:host=web-01"].includes(kept[0]?.id ?? ""), kept[0]?.id)
      assert.equal(kept[0]?.facts.find((fact) => fact.name === "Hunts")?.value, "2")
      assert.notEqual(one.version, all.version)
      const ids = new Set(one.nodes.map((node) => node.id))
      for (const edge of one.edges) assert.ok(ids.has(edge.from) && ids.has(edge.to), edge.id)
    }))

  it("reports a live hunt as live", () =>
    withTestStore(async (store) => {
      const index = new HuntGraphIndex(store)
      const run: IndexedRun = { runId: "run-live", version: "1", title: "Live", state: "investigating", startedAt: AT }
      await index.index(run, { runId: "run-live", version: "1:0", live: true, nodes: [], edges: [], hidden: { entities: 0 } })
      assert.equal((await index.overview()).live, true)
    }))
})
