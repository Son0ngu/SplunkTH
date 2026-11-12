/**
 * The cross-hunt graph: which hunts met the same telemetry, entity or
 * hypothesis.
 *
 * One hunt's graph is rebuilt from that hunt's durable events. This index
 * answers what no single hunt can: an entity drilled into today was already an
 * outlier in an earlier hunt. It is a graph kept in PostgreSQL: hunts and
 * shared nodes are the vertices, `graph_links` the edges, and a recursive query
 * walks from hunt to hunt through the entities they share.
 *
 * The index is derived. The JSON run store stays the record; emptying the
 * tables loses nothing, because `sync` rebuilds them from the runs on disk.
 */

import { createHash } from "node:crypto"

import type { SqlRow, Store } from "../../storage/database.ts"
import { textArray } from "../../storage/postgres.ts"
import {
  verdictWord,
  type HuntGraph,
  type HuntGraphEdge,
  type HuntGraphEdgeKind,
  type HuntGraphNode,
  type HuntGraphNodeKind,
} from "./hunt-graph.ts"
import { TERMINAL_HUNT_RUN_STATES, type HuntRunRecord, type HuntRunState } from "./types.ts"

/** The node kinds whose id means the same thing in every hunt. */
const SHARED_KINDS: ReadonlySet<HuntGraphNodeKind> = new Set(["hypothesis", "telemetry", "entity"])

/** How many hunts the cross-hunt view draws, newest first. */
export const MAX_OVERVIEW_RUNS = 40
/** How many hops a relation may take through shared entities. */
const MAX_HOPS = 2

export interface IndexedRun {
  readonly runId: string
  /** Changes whenever the run changes; `sync` re-indexes on a difference. */
  readonly version: string
  readonly title: string
  readonly state: string
  readonly verdict?: string
  readonly startedAt: string
}

export interface RelatedRun {
  readonly runId: string
  readonly title: string
  readonly state: string
  readonly verdict?: string
  readonly startedAt: string
}

export interface HuntGraphRelations {
  readonly runId: string
  /** Per node of this hunt's graph: the other hunts that met the same node, and how. */
  readonly nodes: Readonly<Record<string, readonly (RelatedRun & { readonly how: string })[]>>
  /**
   * The other hunts, closest first. `distance` 1 shares a node with this hunt;
   * 2 shares an entity with a hunt that shares an entity with this one.
   */
  readonly runs: readonly (RelatedRun & { readonly shared: number; readonly distance: number })[]
}

/**
 * A line record changes the run before its event is appended, so the run's
 * revision alone tells whether the graph could have changed.
 */
export function indexedRun(run: HuntRunRecord): IndexedRun {
  const verdict = verdictWord(run)
  return {
    runId: run.runId,
    version: String(run.revision),
    title: run.threat.title === "" ? run.threat.id : run.threat.title,
    state: run.state,
    ...(verdict === undefined ? {} : { verdict }),
    startedAt: run.startedAt,
  }
}

type Row = SqlRow

function clip(text: string): string {
  return text.length > 34 ? `${text.slice(0, 33)}…` : text
}

function relatedRun(row: Row): RelatedRun {
  return {
    runId: String(row["run_id"]),
    title: String(row["title"]),
    state: String(row["state"]),
    ...(row["verdict"] === null ? {} : { verdict: String(row["verdict"]) }),
    startedAt: String(row["started_at"]),
  }
}

/** A stronger meeting sorts first: a hunt that drilled into an entity outranks one that only saw it. */
const STRENGTH: Readonly<Record<string, number>> = { drilled: 3, outlier: 2, supporting: 2, refuting: 2 }

export class HuntGraphIndex {
  readonly #store: Store

  constructor(store: Store) {
    this.#store = store
  }

  async versionOf(runId: string): Promise<string | undefined> {
    const [row] = await this.#store.query("SELECT version FROM graph_runs WHERE run_id = $1", [runId])
    return row === undefined ? undefined : String(row["version"])
  }

  /** Replaces everything the index holds about one hunt. */
  async index(run: IndexedRun, graph: HuntGraph): Promise<void> {
    const shared = graph.nodes.filter((node) => SHARED_KINDS.has(node.kind))
    const queries = new Map<string, number>()
    for (const edge of graph.edges) {
      for (const end of [edge.from, edge.to]) queries.set(end, (queries.get(end) ?? 0) + 1)
    }
    const ids = textArray(shared.map((node) => node.id))
    await this.#store.transaction(async (tx) => {
      await tx.query("DELETE FROM graph_runs WHERE run_id = $1", [run.runId])
      await tx.query(
        "INSERT INTO graph_runs (run_id, version, title, state, verdict, started_at) VALUES ($1, $2, $3, $4, $5, $6)",
        [run.runId, run.version, run.title, run.state, run.verdict ?? null, run.startedAt],
      )
      if (shared.length === 0) return
      // One statement per table whatever the size of the graph.
      await tx.query(
        `INSERT INTO graph_nodes (id, kind, label)
         SELECT * FROM unnest($1::text[], $2::text[], $3::text[])
         ON CONFLICT (id) DO UPDATE SET label = excluded.label`,
        [ids, textArray(shared.map((node) => node.kind)), textArray(shared.map((node) => node.label))],
      )
      await tx.query(
        `INSERT INTO graph_links (run_id, node_id, state, queries)
         SELECT $1, * FROM unnest($2::text[], $3::text[], $4::int[])`,
        [
          run.runId,
          ids,
          textArray(shared.map((node) => node.state)),
          `{${shared.map((node) => queries.get(node.id) ?? 0).join(",")}}`,
        ],
      )
    })
  }

  async remove(runId: string): Promise<void> {
    await this.#store.query("DELETE FROM graph_runs WHERE run_id = $1", [runId])
  }

  /**
   * Brings the index in line with the runs on disk: indexes what is new or
   * changed, forgets what is gone. `graphOf` is called only for those.
   */
  async sync(
    runs: readonly IndexedRun[],
    graphOf: (runId: string) => HuntGraph | undefined,
  ): Promise<{ indexed: number; removed: number }> {
    const known = new Map(
      (await this.#store.query("SELECT run_id, version FROM graph_runs")).map(
        (row) => [String(row["run_id"]), String(row["version"])] as const,
      ),
    )
    let indexed = 0
    for (const run of runs) {
      if (known.get(run.runId) === run.version) continue
      const graph = graphOf(run.runId)
      if (graph === undefined) continue
      await this.index(run, graph)
      indexed += 1
    }
    const present = new Set(runs.map((run) => run.runId))
    const gone = [...known.keys()].filter((runId) => !present.has(runId))
    if (gone.length > 0) {
      await this.#store.transaction(async (tx) => {
        await tx.query("DELETE FROM graph_runs WHERE run_id = ANY($1::text[])", [textArray(gone)])
        // Shared nodes no hunt links to any more.
        await tx.query(
          "DELETE FROM graph_nodes n WHERE NOT EXISTS (SELECT 1 FROM graph_links l WHERE l.node_id = n.id)",
        )
      })
    }
    return { indexed, removed: gone.length }
  }

  async related(runId: string): Promise<HuntGraphRelations> {
    const nodes: Record<string, (RelatedRun & { how: string })[]> = {}
    const meetings = await this.#store.query(
      `SELECT mine.node_id, other.state AS how, r.run_id, r.title, r.state, r.verdict, r.started_at
         FROM graph_links mine
         JOIN graph_links other ON other.node_id = mine.node_id AND other.run_id <> mine.run_id
         JOIN graph_runs r ON r.run_id = other.run_id
        WHERE mine.run_id = $1
        ORDER BY mine.node_id, r.started_at DESC, r.run_id`,
      [runId],
    )
    for (const row of meetings) {
      const list = (nodes[String(row["node_id"])] ??= [])
      list.push({ ...relatedRun(row), how: String(row["how"]) })
    }
    for (const list of Object.values(nodes)) {
      list.sort((left, right) => (STRENGTH[right.how] ?? 0) - (STRENGTH[left.how] ?? 0))
    }

    // Hunt to hunt through shared entities only: telemetry is shared by nearly
    // every hunt on one estate, so walking through it relates everything.
    const reached = await this.#store.query(
      `WITH RECURSIVE reach (run_id, distance) AS (
         SELECT $1::text, 0
         UNION
         SELECT other.run_id, reach.distance + 1
           FROM reach
           JOIN graph_links mine ON mine.run_id = reach.run_id
           JOIN graph_nodes n ON n.id = mine.node_id AND n.kind = 'entity'
           JOIN graph_links other ON other.node_id = mine.node_id AND other.run_id <> mine.run_id
          WHERE reach.distance < ${MAX_HOPS}
       )
       SELECT reach.run_id, MIN(reach.distance) AS distance, r.title, r.state, r.verdict, r.started_at
         FROM reach JOIN graph_runs r ON r.run_id = reach.run_id
        WHERE reach.run_id <> $1
        GROUP BY reach.run_id, r.run_id`,
      [runId],
    )
    const direct = await this.#store.query(
      `SELECT other.run_id, COUNT(*) AS shared
         FROM graph_links mine
         JOIN graph_links other ON other.node_id = mine.node_id AND other.run_id <> mine.run_id
        WHERE mine.run_id = $1
        GROUP BY other.run_id`,
      [runId],
    )
    const shared = new Map(direct.map((row) => [String(row["run_id"]), Number(row["shared"])] as const))
    // A hunt that shares only telemetry is not on the entity walk, yet it is one step away.
    const missing = [...shared.keys()].filter((id) => !reached.some((row) => row["run_id"] === id))
    const others =
      missing.length === 0
        ? []
        : await this.#store.query(
            "SELECT run_id, title, state, verdict, started_at FROM graph_runs WHERE run_id = ANY($1::text[])",
            [textArray(missing)],
          )
    const runs = [...reached, ...others].map((row) => {
      const id = String(row["run_id"])
      return {
        ...relatedRun(row),
        shared: shared.get(id) ?? 0,
        distance: shared.has(id) ? 1 : Number(row["distance"] ?? MAX_HOPS),
      }
    })
    return {
      runId,
      nodes,
      runs: runs.sort(
        (left, right) =>
          left.distance - right.distance ||
          right.shared - left.shared ||
          right.startedAt.localeCompare(left.startedAt) ||
          left.runId.localeCompare(right.runId),
      ),
    }
  }

  /**
   * All hunts in one graph: every hunt, the telemetry and hypotheses it used,
   * and the entities that matter across hunts (met by two hunts, or drilled
   * into or an outlier in one).
   */
  /**
   * `entityLimit`: how many entities to draw, the most important first (the
   * strongest reading in any hunt, then how many hunts met it, then how many
   * searches did). Default: all of them.
   */
  async overview(limit: number = MAX_OVERVIEW_RUNS, entityLimit: number = Number.POSITIVE_INFINITY): Promise<HuntGraph> {
    const runs = await this.#store.query(
      `SELECT run_id, version, title, state, verdict, started_at, COUNT(*) OVER () AS total
         FROM graph_runs ORDER BY started_at DESC, run_id LIMIT $1`,
      [Math.max(0, limit)],
    )
    const total =
      runs.length > 0
        ? Number(runs[0]?.["total"])
        : Number((await this.#store.query("SELECT COUNT(*) AS n FROM graph_runs"))[0]?.["n"] ?? 0)
    const links = await this.#store.query(
      `SELECT l.run_id, l.node_id, l.state, l.queries, n.kind, n.label,
              (SELECT COUNT(*) FROM graph_links met WHERE met.node_id = l.node_id) AS hunts
         FROM graph_links l JOIN graph_nodes n ON n.id = l.node_id
        WHERE l.run_id = ANY($1::text[])
        ORDER BY l.node_id, l.run_id`,
      [textArray(runs.map((row) => String(row["run_id"])))],
    )

    const byNode = new Map<string, Row[]>()
    for (const row of links) {
      const id = String(row["node_id"])
      byNode.set(id, [...(byNode.get(id) ?? []), row])
    }
    const matters = (rows: readonly Row[]): boolean =>
      rows[0]?.["kind"] !== "entity" || rows.length > 1 || rows.some((row) => (STRENGTH[String(row["state"])] ?? 0) > 0)
    const candidates = [...byNode].filter(([, rows]) => matters(rows))
    const strongest = (rows: readonly Row[]): number => Math.max(0, ...rows.map((row) => STRENGTH[String(row["state"])] ?? 0))
    const searches = (rows: readonly Row[]): number => rows.reduce((sum, row) => sum + (Number(row["queries"]) || 0), 0)
    const entities = candidates
      .filter(([, rows]) => rows[0]?.["kind"] === "entity")
      .sort(
        ([leftId, left], [rightId, right]) =>
          strongest(right) - strongest(left) || right.length - left.length || searches(right) - searches(left) || leftId.localeCompare(rightId),
      )
    const keptEntities = new Set((Number.isFinite(entityLimit) ? entities.slice(0, entityLimit) : entities).map(([id]) => id))
    const kept = candidates.filter(([id, rows]) => rows[0]?.["kind"] !== "entity" || keptEntities.has(id))

    const nodes: HuntGraphNode[] = []
    const edges: HuntGraphEdge[] = []
    const titles = new Map(runs.map((row) => [String(row["run_id"]), String(row["title"])] as const))
    runs.forEach((row, index) => {
      const run = relatedRun(row)
      nodes.push({
        id: `run:${run.runId}`,
        kind: "run",
        // Hunts for one threat share a title; the start time tells them apart.
        label: clip(`${run.startedAt.slice(5, 16).replace("T", " ")} · ${run.title}`),
        state: run.verdict ?? run.state,
        weight: 0.9,
        facts: [
          { name: "Hunt", value: run.title },
          { name: "Run", value: run.runId },
          { name: "State", value: run.state },
          ...(run.verdict === undefined ? [] : [{ name: "Verdict", value: run.verdict }]),
          { name: "Started", value: run.startedAt },
        ],
        sequence: runs.length - index,
      })
    })
    for (const [id, rows] of kept) {
      const first = rows[0]
      if (first === undefined) continue
      const kind = String(first["kind"]) as HuntGraphNodeKind
      const strongest = [...rows].sort(
        (left, right) => (STRENGTH[String(right["state"])] ?? 0) - (STRENGTH[String(left["state"])] ?? 0),
      )[0]
      nodes.push({
        id,
        kind,
        label: String(first["label"]),
        state: String(strongest?.["state"] ?? first["state"]),
        weight: Math.min(1, 0.35 + 0.15 * rows.length),
        facts: [
          { name: kind === "entity" ? "Entity" : kind === "telemetry" ? "Telemetry" : "Hypothesis", value: id.replace(/^[a-z]+:/, "") },
          { name: "Hunts", value: String(Number(first["hunts"])) },
          ...rows.map((row) => ({
            name: titles.get(String(row["run_id"])) ?? String(row["run_id"]),
            value: `${String(row["state"])}, ${Number(row["queries"])} relation(s)`,
          })),
        ],
        sequence: 0,
      })
      for (const row of rows) {
        const from = `run:${String(row["run_id"])}`
        const edgeKind: HuntGraphEdgeKind =
          kind === "hypothesis" ? "investigates" : kind === "telemetry" ? "searches" : row["state"] === "drilled" ? "drills" : "surfaced"
        edges.push({ id: `${edgeKind}:${from}>${id}`, from, to: id, kind: edgeKind })
      }
    }
    const version = createHash("sha256")
      .update(runs.map((row) => `${String(row["run_id"])}@${String(row["version"])}`).join("\n"))
      .digest("hex")
      .slice(0, 16)
    return {
      runId: "*",
      version: `all:${Number.isFinite(entityLimit) ? entityLimit : "all"}:${version}`,
      live: runs.some(
        (row) => row["state"] !== "awaiting-proposal-review" && !TERMINAL_HUNT_RUN_STATES.has(String(row["state"]) as HuntRunState),
      ),
      nodes,
      edges,
      hidden: { entities: entities.length - keptEntities.size, ...(total > runs.length ? { runs: total - runs.length } : {}) },
    }
  }
}
