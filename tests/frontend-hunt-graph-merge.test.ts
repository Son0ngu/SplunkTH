import assert from "node:assert/strict"
import { describe, test } from "node:test"

type Graph = {
  runId: string
  version: string
  live: boolean
  nodes: Array<{ id: string; kind: string; label: string; state: string; weight: number; facts: Array<{ name: string; value: string }>; sequence: number }>
  edges: Array<{ id: string; from: string; to: string; kind: string }>
  hidden: { entities: number; runs?: number }
}

const { mergeHuntGraphs } = (await import(
  new URL("../frontend/js/hunt-graph-merge.js", import.meta.url).href
)) as {
  mergeHuntGraphs: (
    entries: Array<{ runId: string; title: string; graph: Graph }>,
    options?: { entityLimit?: number },
  ) => Graph
}

function graph(runId: string, entity: string): Graph {
  return {
    runId,
    version: `${runId}:7`,
    live: false,
    nodes: [
      { id: "run", kind: "run", label: runId, state: "completed", weight: 1, facts: [], sequence: 7 },
      { id: "query:q-1", kind: "query", label: "#1 aggregate", state: "ok", weight: 0.6, facts: [], sequence: 3 },
      { id: "tel:botsv1/stream:http", kind: "telemetry", label: "botsv1 / stream:http", state: "telemetry", weight: 0.5, facts: [], sequence: 3 },
      { id: `ent:src_ip=${entity}`, kind: "entity", label: entity, state: "outlier", weight: 0.5, facts: [], sequence: 3 },
      { id: "ana:ev-0", kind: "analysis", label: "A bounded sample was inconclusive", state: "neutral", weight: 0.45, facts: [], sequence: 6 },
    ],
    edges: [
      { id: "investigates:run>query:q-1", from: "run", to: "query:q-1", kind: "investigates" },
      { id: "searches:query:q-1>tel:botsv1/stream:http", from: "query:q-1", to: "tel:botsv1/stream:http", kind: "searches" },
      { id: `surfaced:query:q-1>ent:src_ip=${entity}`, from: "query:q-1", to: `ent:src_ip=${entity}`, kind: "surfaced" },
      { id: "assessed:query:q-1>ana:ev-0", from: "query:q-1", to: "ana:ev-0", kind: "assessed" },
    ],
    hidden: { entities: 0 },
  }
}

describe("selected-hunt graph merge", () => {
  test("shares telemetry and entities while keeping runs, queries and findings separate", () => {
    const merged = mergeHuntGraphs([
      { runId: "run-a", title: "First hunt", graph: graph("run-a", "40.80.148.42") },
      { runId: "run-b", title: "Second hunt", graph: graph("run-b", "40.80.148.42") },
    ])

    assert.equal(merged.runId, "selected")
    assert.equal(merged.nodes.filter((node) => node.kind === "run").length, 2)
    assert.equal(merged.nodes.filter((node) => node.kind === "query").length, 2)
    assert.equal(merged.nodes.filter((node) => node.kind === "analysis").length, 2)
    assert.equal(merged.nodes.filter((node) => node.kind === "telemetry").length, 1)
    assert.equal(merged.nodes.filter((node) => node.kind === "entity").length, 1)
    assert.equal(new Set(merged.edges.map((edge) => edge.id)).size, merged.edges.length)
    for (const edge of merged.edges) {
      assert.ok(merged.nodes.some((node) => node.id === edge.from), `missing ${edge.from}`)
      assert.ok(merged.nodes.some((node) => node.id === edge.to), `missing ${edge.to}`)
    }
  })

  test("does not mutate an input graph", () => {
    const input = graph("run-a", "40.80.148.42")
    const before = structuredClone(input)
    mergeHuntGraphs([{ runId: "run-a", title: "First hunt", graph: input }])
    assert.deepEqual(input, before)
  })

  test("caps the combined entity layer so a comparison stays interactive", () => {
    const large = graph("run-a", "seed")
    large.nodes = large.nodes.filter((node) => node.kind !== "entity")
    large.edges = large.edges.filter((edge) => !edge.to.startsWith("ent:"))
    for (let index = 0; index < 140; index += 1) {
      const id = `ent:src_ip=10.0.0.${index}`
      large.nodes.push({ id, kind: "entity", label: `10.0.0.${index}`, state: "seen", weight: index / 140, facts: [], sequence: 3 })
      large.edges.push({ id: `surfaced:query:q-1>${id}`, from: "query:q-1", to: id, kind: "surfaced" })
    }
    // No cap unless one is chosen.
    assert.equal(mergeHuntGraphs([{ runId: "run-a", title: "First hunt", graph: large }]).nodes.filter((node) => node.kind === "entity").length, 140)
    const merged = mergeHuntGraphs([{ runId: "run-a", title: "First hunt", graph: large }], { entityLimit: 120 })
    assert.equal(merged.nodes.filter((node) => node.kind === "entity").length, 120)
    assert.equal(merged.hidden.entities, 20)
    for (const edge of merged.edges) {
      assert.ok(merged.nodes.some((node) => node.id === edge.from))
      assert.ok(merged.nodes.some((node) => node.id === edge.to))
    }

    const expanded = mergeHuntGraphs([{ runId: "run-a", title: "First hunt", graph: large }], { entityLimit: 140 })
    assert.equal(expanded.nodes.filter((node) => node.kind === "entity").length, 140)
    assert.equal(expanded.hidden.entities, 0)
    assert.match(expanded.version, /^selected:140:/)

    const allLoaded = mergeHuntGraphs([{ runId: "run-a", title: "First hunt", graph: large }], { entityLimit: Number.POSITIVE_INFINITY })
    assert.equal(allLoaded.nodes.filter((node) => node.kind === "entity").length, 140)
    assert.equal(allLoaded.hidden.entities, 0)
    assert.match(allLoaded.version, /^selected:all:/)
  })
})
