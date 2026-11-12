/**
 * The hunt graph: a pure reading of a run's durable record.
 *
 * Every relation asserted here is stated by an event. The second half reads
 * events written before trace lines carried structured data.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import {
  buildHuntGraph,
  MAX_GRAPH_ENTITIES,
  entityLimitFrom,
  type HuntGraph,
  type HuntGraphNode,
} from "../../src/threat-hunting/runtime/hunt-graph.ts"
import type {
  HuntApprovalRequest,
  HuntEvent,
  HuntEventType,
  HuntRunRecord,
} from "../../src/threat-hunting/runtime/types.ts"
import type { JsonValue } from "../../src/types/json.ts"

const AT = "2026-11-12T00:00:00.000Z"
const AGGREGATE_SPL = "search index=web sourcetype=web:access | stats count by src_ip | sort - count"
const EVIDENCE_SPL = "search index=web sourcetype=web:access src_ip=\"203.0.113.7\" | dedup uri_path | head 20"

function run(patch: Partial<HuntRunRecord> = {}): HuntRunRecord {
  return {
    version: 2,
    runId: "run-1",
    revision: 7,
    threat: { id: "web-scan", kind: "threat-intelligence", title: "High-volume scanning of public web applications", text: "…" },
    startedBy: "soc-a",
    planner: "deepseek",
    state: "investigating",
    status: "executing the approved investigation plan",
    startedAt: AT,
    updatedAt: AT,
    lastEventSequence: 0,
    ...patch,
  }
}

function events(entries: readonly { type: HuntEventType; payload: JsonValue; stepId?: string; queryId?: string }[]): HuntEvent[] {
  return entries.map((entry, index) => ({
    version: 1,
    runId: "run-1",
    sequence: index + 1,
    eventId: `event-${index + 1}`,
    type: entry.type,
    at: AT,
    ...(entry.stepId === undefined ? {} : { stepId: entry.stepId }),
    ...(entry.queryId === undefined ? {} : { queryId: entry.queryId }),
    payload: entry.payload,
  }))
}

function approval(patch: Partial<HuntApprovalRequest>): HuntApprovalRequest {
  return {
    version: 1,
    approvalId: "approval-1",
    runId: "run-1",
    runRevision: 3,
    stepId: "query-b-1",
    kind: "evidence-search",
    status: "pending",
    reason: "Read the outlier's events.",
    indexes: ["web"],
    sourcetypes: ["web:access"],
    risk: { usesAllIndexes: false, usesTransaction: false, usesJoin: false, usesMap: false, hasExplicitTimeBound: false, forbiddenCommands: [], evidence: [] },
    budgets: { remainingSearches: 3 },
    requestDigest: "digest",
    createdAt: AT,
    ...patch,
  }
}

/** One aggregate that surfaces three sources, then an evidence search into the largest, then a finding. */
function structuredEvents(): HuntEvent[] {
  return events([
    { type: "run.created", payload: { threatId: "web-scan" } },
    { type: "planner.action", payload: { line: "action        turn 1: RUN_AGGREGATE_SEARCH — ok; aggregate returned 2000 event(s)" } },
    { type: "query.guarded", stepId: "query-a-0", queryId: "query-a-0", payload: { line: `mcp-spl       query-a-0 — ${AGGREGATE_SPL}`, guardedSpl: AGGREGATE_SPL, operation: "aggregate", indexes: ["web"] } },
    { type: "permission.decided", stepId: "query-a-0", payload: { operation: "aggregate", decision: "allow", reason: "bounded SOC hunt read" } },
    {
      type: "query.started", stepId: "query-a-0", queryId: "query-a-0",
      payload: {
        line: "mcp-query     query-a-0 — aggregation guard=ALLOW status=pending",
        query: { id: "query-a-0", stage: "aggregate", concept: "http request", hypothesisId: "hypothesis-behavior-web-scan", indexes: ["web"], sourcetypes: ["web:access"], groupBy: ["src_ip"], entities: [], guard: "ALLOW", lookbackSeconds: 604800 },
      },
    },
    {
      type: "query.completed", stepId: "query-a-0", queryId: "query-a-0",
      payload: {
        line: "mcp-result    query-a-0 — status=ok events=2000 rows=3 elapsed=41ms",
        result: {
          id: "query-a-0", status: "ok", totalEvents: 2000, returnedRows: 3, elapsedMs: 41, entitiesTotal: 3,
          entities: [
            { field: "src_ip", value: "203.0.113.7", count: 1800, ratioToMedian: 71.19, shareOfTotal: 0.9, isLargest: true },
            { field: "src_ip", value: "10.0.0.5", count: 120, ratioToMedian: 1, shareOfTotal: 0.06, isLargest: false },
            { field: "src_ip", value: "10.0.0.6", count: 80, ratioToMedian: 0.7, shareOfTotal: 0.04, isLargest: false },
          ],
        },
      },
    },
    { type: "query.guarded", stepId: "query-b-1", queryId: "query-b-1", payload: { line: `mcp-spl       query-b-1 — ${EVIDENCE_SPL}`, guardedSpl: EVIDENCE_SPL, operation: "evidence", indexes: ["web"] } },
    {
      type: "query.started", stepId: "query-b-1", queryId: "query-b-1",
      payload: {
        line: "mcp-query     query-b-1 — evidence guard=ALLOW status=pending",
        query: { id: "query-b-1", stage: "evidence", concept: "http request", hypothesisId: "hypothesis-behavior-web-scan", indexes: ["web"], sourcetypes: ["web:access"], groupBy: [], entities: [{ field: "src_ip", value: "203.0.113.7" }], guard: "ALLOW" },
      },
    },
    { type: "query.completed", stepId: "query-b-1", queryId: "query-b-1", payload: { line: "mcp-result    query-b-1 — status=ok events=20 rows=20", result: { id: "query-b-1", status: "ok", totalEvents: 20, returnedRows: 20 } } },
    {
      type: "analysis.updated",
      payload: {
        line: "analysis      ev-0 — supporting confidence=75%; The source requested administrative paths.",
        analysis: { id: "ev-0", queryId: "query-b-1", hypothesisId: "hypothesis-behavior-web-scan", stance: "supporting", confidence: 0.75, finding: "The source requested administrative paths." },
      },
    },
  ])
}

function node(graph: HuntGraph, id: string): HuntGraphNode {
  const found = graph.nodes.find((candidate) => candidate.id === id)
  assert.notEqual(found, undefined, `no node ${id}; have ${graph.nodes.map((candidate) => candidate.id).join(", ")}`)
  return found!
}

function fact(target: HuntGraphNode, name: string): string | undefined {
  return target.facts.find((entry) => entry.name === name)?.value
}

function hasEdge(graph: HuntGraph, from: string, to: string, kind: string): boolean {
  return graph.edges.some((edge) => edge.from === from && edge.to === to && edge.kind === kind)
}

describe("hunt graph — from structured events", () => {
  const graph = buildHuntGraph(run(), structuredEvents(), [])

  it("has one node per thing the hunt touched", () => {
    assert.deepEqual(
      graph.nodes.map((entry) => entry.id).sort(),
      [
        "ana:ev-0",
        "ent:src_ip=10.0.0.5",
        "ent:src_ip=10.0.0.6",
        "ent:src_ip=203.0.113.7",
        "hyp:hypothesis-behavior-web-scan",
        "query:query-a-0",
        "query:query-b-1",
        "run",
        "tel:web/web:access",
      ],
    )
  })

  it("links the run to its hypothesis and the hypothesis to its queries", () => {
    assert.ok(hasEdge(graph, "run", "hyp:hypothesis-behavior-web-scan", "investigates"))
    assert.ok(hasEdge(graph, "hyp:hypothesis-behavior-web-scan", "query:query-a-0", "tests"))
    assert.ok(hasEdge(graph, "hyp:hypothesis-behavior-web-scan", "query:query-b-1", "tests"))
  })

  it("links both queries to the telemetry they searched", () => {
    assert.ok(hasEdge(graph, "query:query-a-0", "tel:web/web:access", "searches"))
    assert.ok(hasEdge(graph, "query:query-b-1", "tel:web/web:access", "searches"))
    const telemetry = node(graph, "tel:web/web:access")
    assert.equal(fact(telemetry, "Index"), "web")
    assert.equal(fact(telemetry, "Sourcetype"), "web:access")
    assert.equal(fact(telemetry, "Queries"), "2: #1 aggregate, #2 evidence")
    assert.equal(fact(telemetry, "Events matched"), "2020")
    assert.equal(fact(telemetry, "Fields grouped by"), "src_ip")
  })

  it("shows what the aggregate surfaced and what the evidence search drilled into", () => {
    assert.ok(hasEdge(graph, "query:query-a-0", "ent:src_ip=203.0.113.7", "surfaced"))
    assert.ok(hasEdge(graph, "query:query-a-0", "ent:src_ip=10.0.0.5", "surfaced"))
    assert.ok(hasEdge(graph, "ent:src_ip=203.0.113.7", "query:query-b-1", "drills"))
    assert.equal(hasEdge(graph, "ent:src_ip=10.0.0.5", "query:query-b-1", "drills"), false)
  })

  it("orders the queries and attaches the finding to the query it rests on", () => {
    assert.ok(hasEdge(graph, "query:query-a-0", "query:query-b-1", "next"))
    assert.ok(hasEdge(graph, "query:query-b-1", "ana:ev-0", "assessed"))
    const finding = node(graph, "ana:ev-0")
    assert.equal(finding.label, "The source requested administrati…")
    assert.equal(finding.state, "supporting")
    assert.equal(fact(finding, "Finding"), "The source requested administrative paths.")
    assert.equal(fact(finding, "Rests on"), "#2 evidence")
    assert.equal(
      graph.edges.some((edge) => edge.kind === "assessed" && (edge.from.startsWith("ent:") || edge.to.startsWith("ent:"))),
      false,
      "findings may rest on a query, hypothesis or run, never on an entity",
    )
  })

  it("carries the guarded SPL and the numbers of a query", () => {
    const aggregate = node(graph, "query:query-a-0")
    assert.equal(aggregate.label, "#1 aggregate")
    assert.equal(aggregate.state, "ok")
    assert.equal(aggregate.code, AGGREGATE_SPL)
    assert.equal(fact(aggregate, "Concept"), "http request")
    assert.equal(fact(aggregate, "Grouped by"), "src_ip")
    assert.equal(fact(aggregate, "Window"), "7 d")
    assert.equal(fact(aggregate, "Guard"), "ALLOW")
    assert.equal(fact(aggregate, "Permission"), "allow — bounded SOC hunt read")
    assert.equal(fact(aggregate, "Events matched"), "2000")
    assert.equal(fact(aggregate, "Elapsed"), "41 ms")
    assert.equal(fact(aggregate, "Entities surfaced"), "3")
    assert.equal(fact(node(graph, "query:query-b-1"), "Narrowed to"), "src_ip=203.0.113.7")
  })

  it("states an entity's standing with the measured numbers", () => {
    const outlier = node(graph, "ent:src_ip=203.0.113.7")
    assert.equal(outlier.label, "203.0.113.7")
    assert.equal(outlier.state, "drilled")
    assert.equal(fact(outlier, "Count"), "1800")
    assert.equal(fact(outlier, "Ratio to median"), "71.19×")
    assert.equal(fact(outlier, "Share of total"), "90%")
    assert.equal(fact(outlier, "Largest of its field"), "yes")
    assert.equal(fact(outlier, "Surfaced by"), "#1 aggregate")
    assert.equal(fact(outlier, "Drilled into by"), "#2 evidence")
    const ordinary = node(graph, "ent:src_ip=10.0.0.5")
    assert.equal(ordinary.state, "seen")
    assert.ok(outlier.weight > ordinary.weight)
  })

  it("describes the run", () => {
    const root = node(graph, "run")
    assert.equal(root.kind, "run")
    assert.equal(root.state, "investigating")
    assert.equal(fact(root, "Approval mode"), "manual")
    assert.equal(fact(root, "Queries"), "2")
    assert.equal(fact(root, "Planner actions"), "1")
  })

  it("is live while the hunt can still search, and versioned by revision and last event", () => {
    assert.equal(graph.live, true)
    assert.equal(graph.version, "7:10")
    assert.deepEqual(graph.hidden, { entities: 0 })
  })

  it("is deterministic", () => {
    assert.deepEqual(buildHuntGraph(run(), structuredEvents(), []), graph)
  })
})

describe("hunt graph — states", () => {
  it("a finished hunt is not live and its run node carries the verdict", () => {
    const done = buildHuntGraph(
      run({ state: "completed", status: "supported (concluded) — the analyzer returned supported" }),
      structuredEvents(),
      [],
    )
    assert.equal(done.live, false)
    assert.equal(node(done, "run").state, "supported")
    assert.equal(fact(node(done, "run"), "Verdict"), "supported")
  })

  it("a hunt that waits for a proposal review is not live either", () => {
    assert.equal(buildHuntGraph(run({ state: "awaiting-proposal-review" }), [], []).live, false)
  })

  it("a query that waits for approval says so", () => {
    const before = structuredEvents().slice(0, 8)
    const graph = buildHuntGraph(run({ state: "awaiting-evidence-approval" }), before, [approval({})])
    const query = node(graph, "query:query-b-1")
    assert.equal(query.state, "waiting")
    assert.equal(fact(query, "Approval"), "pending")
  })

  it("an approval the mode accepted is named as such", () => {
    const graph = buildHuntGraph(run(), structuredEvents(), [
      approval({
        status: "approved",
        decision: { kind: "allow-once", operatorId: "auto:soc-a", comment: "accepted automatically", decidedAt: AT, idempotencyKey: "auto-1", automatic: true },
      }),
    ])
    assert.equal(fact(node(graph, "query:query-b-1"), "Approval"), "approved — accepted by the approval mode, auto:soc-a")
  })

  it("a denied query and a failed query are told apart", () => {
    const denied = buildHuntGraph(run(), structuredEvents().slice(0, 8), [
      approval({ status: "denied", decision: { kind: "deny", operatorId: "soc-b", comment: "Too broad.", decidedAt: AT, idempotencyKey: "deny-1" } }),
    ])
    assert.equal(node(denied, "query:query-b-1").state, "denied")
    const failed = buildHuntGraph(
      run(),
      [
        ...structuredEvents().slice(0, 8),
        ...events([{ type: "query.failed", queryId: "query-b-1", payload: { line: "mcp-result    query-b-1 — status=error error=timeout" } }]).map((event) => ({ ...event, sequence: 9 })),
      ],
      [],
    )
    const query = node(failed, "query:query-b-1")
    assert.equal(query.state, "error")
    assert.equal(fact(query, "Failure"), "timeout")
  })

  it("a run without events is one node", () => {
    const graph = buildHuntGraph(run({ state: "awaiting-plan-approval" }), [], [])
    assert.deepEqual(graph.nodes.map((entry) => entry.id), ["run"])
    assert.deepEqual(graph.edges, [])
    assert.equal(graph.version, "7:0")
  })
})

describe("hunt graph — size", () => {
  it("keeps the largest entities, always keeps a drilled one, and says how many it left out", () => {
    const many = Array.from({ length: MAX_GRAPH_ENTITIES + 80 }, (_, index) => ({
      field: "src_ip",
      value: `198.51.100.${index}`,
      count: index + 1,
    }))
    const graph = buildHuntGraph(
      run(),
      events([
        { type: "query.started", queryId: "query-a-0", payload: { line: "mcp-query     query-a-0 — aggregation guard=ALLOW status=pending", query: { id: "query-a-0", stage: "aggregate", indexes: ["web"], sourcetypes: [], groupBy: ["src_ip"], entities: [] } } },
        { type: "query.completed", queryId: "query-a-0", payload: { line: "mcp-result    query-a-0 — status=ok events=1 rows=1", result: { id: "query-a-0", status: "ok", entities: many } } },
        // The smallest entity is the one the next search drills into.
        { type: "query.started", queryId: "query-b-1", payload: { line: "mcp-query     query-b-1 — evidence guard=ALLOW status=pending", query: { id: "query-b-1", stage: "evidence", indexes: ["web"], sourcetypes: [], groupBy: [], entities: [{ field: "src_ip", value: "198.51.100.0" }] } } },
      ]),
      [],
    )
    const entities = graph.nodes.filter((entry) => entry.kind === "entity")
    assert.equal(entities.length, MAX_GRAPH_ENTITIES)
    assert.equal(graph.hidden.entities, 80)
    assert.ok(entities.some((entry) => entry.id === "ent:src_ip=198.51.100.0"), "the drilled entity stays")
    assert.ok(entities.some((entry) => entry.id === `ent:src_ip=198.51.100.${MAX_GRAPH_ENTITIES + 79}`), "the largest stays")
    assert.equal(entities.some((entry) => entry.id === "ent:src_ip=198.51.100.1"), false, "a small undrilled one goes")
    for (const edge of graph.edges) {
      assert.ok(graph.nodes.some((entry) => entry.id === edge.from), `edge from a missing node: ${edge.id}`)
      assert.ok(graph.nodes.some((entry) => entry.id === edge.to), `edge to a missing node: ${edge.id}`)
    }
  })

  it("draws as many entities as the caller asks for, most important first, or all of them", () => {
    const many = Array.from({ length: 200 }, (_, index) => ({ field: "src_ip", value: `198.51.100.${index}`, count: index + 1, ratioToMedian: index === 3 ? 500 : 1 }))
    const graphWith = (entityLimit?: number) =>
      buildHuntGraph(
        run(),
        events([
          { type: "query.started", queryId: "query-a-0", payload: { line: "mcp-query     query-a-0 — aggregation guard=ALLOW status=pending", query: { id: "query-a-0", stage: "aggregate", indexes: ["web"], sourcetypes: [], groupBy: ["src_ip"], entities: [] } } },
          { type: "query.completed", queryId: "query-a-0", payload: { line: "mcp-result    query-a-0 — status=ok events=1 rows=1", result: { id: "query-a-0", status: "ok", entities: many } } },
        ]),
        [],
        entityLimit === undefined ? {} : { entityLimit },
      )
    const entitiesOf = (graph: ReturnType<typeof graphWith>) => graph.nodes.filter((entry) => entry.kind === "entity").map((entry) => entry.id)
    assert.equal(entitiesOf(graphWith()).length, MAX_GRAPH_ENTITIES)
    // The outlier ranks first though its count is small; then the largest counts.
    assert.deepEqual(entitiesOf(graphWith(3)).sort(), ["ent:src_ip=198.51.100.199", "ent:src_ip=198.51.100.198", "ent:src_ip=198.51.100.3"].sort())
    assert.equal(graphWith(3).hidden.entities, 197)
    assert.equal(entitiesOf(graphWith(Number.POSITIVE_INFINITY)).length, 200)
    assert.equal(graphWith(Number.POSITIVE_INFINITY).hidden.entities, 0)
  })

  it("reads an entity limit from a query string: a whole number, all, or the default", () => {
    assert.equal(entityLimitFrom(null, 120), 120)
    assert.equal(entityLimitFrom("", 120), 120)
    assert.equal(entityLimitFrom("40", 120), 40)
    assert.equal(entityLimitFrom("all", 120), Number.POSITIVE_INFINITY)
    for (const bad of ["0", "-5", "1.5", "lots", "1e3", "100001"]) assert.equal(entityLimitFrom(bad, 120), undefined, bad)
  })

  it("clips a long label and keeps the full value in the facts", () => {
    const long = "/a/very/long/request/path/that/does/not/fit/inside/a/node/label"
    const graph = buildHuntGraph(
      run(),
      events([
        { type: "query.completed", queryId: "query-a-0", payload: { line: "mcp-result    query-a-0 — status=ok events=1 rows=1", result: { id: "query-a-0", status: "ok", entities: [{ field: "uri_path", value: long, count: 4 }] } } },
      ]),
      [],
    )
    const entity = node(graph, `ent:uri_path=${long}`)
    assert.ok(entity.label.length <= 34)
    assert.ok(entity.label.endsWith("…"))
    assert.equal(fact(entity, "Value"), long)
  })
})

describe("hunt graph — events without structured data", () => {
  const legacy = events([
    { type: "query.guarded", stepId: "query-a-0", queryId: "query-a-0", payload: { line: `mcp-spl       query-a-0 — ${AGGREGATE_SPL}`, guardedSpl: AGGREGATE_SPL, operation: "aggregate", indexes: ["web"] } },
    { type: "query.started", stepId: "query-a-0", queryId: "query-a-0", payload: { line: "mcp-query     query-a-0 — aggregation guard=ALLOW status=pending" } },
    { type: "query.completed", stepId: "query-a-0", queryId: "query-a-0", payload: { line: "mcp-result    query-a-0 — status=ok events=2000 rows=3 elapsed=41ms" } },
    { type: "query.guarded", stepId: "query-b-1", queryId: "query-b-1", payload: { line: `mcp-spl       query-b-1 — ${EVIDENCE_SPL}`, guardedSpl: EVIDENCE_SPL, operation: "evidence", indexes: ["web"] } },
    { type: "query.started", stepId: "query-b-1", queryId: "query-b-1", payload: { line: "mcp-query     query-b-1 — evidence guard=REWRITE_REQUIRED status=pending" } },
    { type: "query.completed", stepId: "query-b-1", queryId: "query-b-1", payload: { line: "mcp-result    query-b-1 — status=rewritten events=20 rows=20" } },
    { type: "analysis.updated", payload: { line: "analysis      ev-0 — neutral confidence=40%; Matching events carry no distinguishing property." } },
  ])
  const graph = buildHuntGraph(run(), legacy, [])

  it("reads stage, guard and result numbers from the lines", () => {
    const aggregate = node(graph, "query:query-a-0")
    assert.equal(aggregate.label, "#1 aggregate")
    assert.equal(fact(aggregate, "Guard"), "ALLOW")
    assert.equal(fact(aggregate, "Events matched"), "2000")
    assert.equal(fact(aggregate, "Rows returned"), "3")
    assert.equal(fact(aggregate, "Elapsed"), "41 ms")
    const evidence = node(graph, "query:query-b-1")
    assert.equal(evidence.state, "ok")
    assert.equal(fact(evidence, "Guard"), "REWRITE_REQUIRED")
  })

  it("reads telemetry and group-by fields from the guarded SPL", () => {
    assert.ok(hasEdge(graph, "query:query-a-0", "tel:web/web:access", "searches"))
    assert.equal(fact(node(graph, "query:query-a-0"), "Grouped by"), "src_ip")
  })

  it("reads the entity an evidence search was narrowed to from its SPL", () => {
    assert.ok(hasEdge(graph, "ent:src_ip=203.0.113.7", "query:query-b-1", "drills"))
    const entity = node(graph, "ent:src_ip=203.0.113.7")
    assert.equal(entity.state, "drilled")
    assert.equal(fact(entity, "Count"), undefined, "no aggregate reported a count, so none is shown")
  })

  it("hangs the queries on the run when no hypothesis is named", () => {
    assert.ok(hasEdge(graph, "run", "query:query-a-0", "investigates"))
    assert.equal(graph.nodes.some((entry) => entry.kind === "hypothesis"), false)
  })

  it("does not guess which query a finding rests on", () => {
    assert.ok(hasEdge(graph, "run", "ana:ev-0", "assessed"))
    const finding = node(graph, "ana:ev-0")
    assert.equal(finding.label, "Matching events carry no distingu…")
    assert.equal(fact(finding, "Finding"), "Matching events carry no distinguishing property.")
    assert.equal(fact(finding, "Rests on"), undefined)
  })

  it("names an index searched without a sourcetype", () => {
    const bare = buildHuntGraph(
      run(),
      events([{ type: "query.guarded", stepId: "q", queryId: "q", payload: { line: "mcp-spl       q — search index=web | head 5", guardedSpl: "search index=web | head 5", operation: "evidence", indexes: ["web"] } }]),
      [],
    )
    const telemetry = node(bare, "tel:web/*")
    assert.equal(telemetry.label, "web")
    assert.equal(fact(telemetry, "Sourcetype"), "not named by the query")
  })
})
