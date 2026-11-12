/**
 * Combines a chosen set of per-hunt graphs in the browser.
 *
 * Telemetry, entities and hypotheses have durable ids whose meaning crosses a
 * hunt boundary, so they are shared. Runs, queries and findings are evidence
 * from one execution and are namespaced to prevent two hunts' `q-1` or `ev-0`
 * nodes from becoming one node by accident.
 */

const SHARED_KINDS = new Set(["hypothesis", "telemetry", "entity"])
// No cap unless the person chooses one: entities are ordered by priority, so a chosen limit keeps the most important.
export const DEFAULT_MERGED_ENTITY_LIMIT = Number.POSITIVE_INFINITY
const STATE_STRENGTH = {
  drilled: 6,
  outlier: 5,
  supporting: 4,
  refuting: 4,
  supported: 4,
  refuted: 4,
  seen: 1,
  neutral: 1,
}

function mappedId(runId, node) {
  if (SHARED_KINDS.has(node.kind)) return node.id
  if (node.kind === "run") return `run:${runId}`
  return `${node.kind}:${runId}:${node.id}`
}

function withFact(facts, name, value) {
  return [...(facts ?? []).filter((fact) => fact.name !== name), { name, value }]
}

export function mergeHuntGraphs(entries, { entityLimit = DEFAULT_MERGED_ENTITY_LIMIT } = {}) {
  const nodes = new Map()
  const edges = new Map()
  const metBy = new Map()
  let hiddenEntities = 0

  for (const entry of entries) {
    const idMap = new Map(entry.graph.nodes.map((node) => [node.id, mappedId(entry.runId, node)]))
    hiddenEntities += Number(entry.graph.hidden?.entities ?? 0)

    for (const source of entry.graph.nodes) {
      const id = idMap.get(source.id)
      if (id === undefined) continue
      const existing = nodes.get(id)
      const facts = SHARED_KINDS.has(source.kind)
        ? [...(source.facts ?? [])]
        : withFact(source.facts, "Hunt", entry.title)
      const candidate = { ...source, id, facts }
      if (existing === undefined) {
        nodes.set(id, candidate)
      } else if (SHARED_KINDS.has(source.kind)) {
        const stronger = (STATE_STRENGTH[source.state] ?? 0) > (STATE_STRENGTH[existing.state] ?? 0)
        nodes.set(id, {
          ...existing,
          state: stronger ? source.state : existing.state,
          weight: Math.max(existing.weight, source.weight),
          sequence: Math.max(existing.sequence, source.sequence),
        })
      }
      if (SHARED_KINDS.has(source.kind)) {
        const hunts = metBy.get(id) ?? new Map()
        hunts.set(entry.runId, entry.title)
        metBy.set(id, hunts)
      }
    }

    for (const source of entry.graph.edges) {
      const from = idMap.get(source.from)
      const to = idMap.get(source.to)
      if (from === undefined || to === undefined) continue
      const id = `${source.kind}:${from}>${to}`
      edges.set(id, { ...source, id, from, to })
    }
  }

  for (const [id, hunts] of metBy) {
    const node = nodes.get(id)
    if (node === undefined) continue
    const titles = [...hunts.values()]
    nodes.set(id, {
      ...node,
      facts: withFact(withFact(node.facts, "Hunts in view", String(titles.length)), "Seen in", titles.join(", ")),
    })
  }

  const entityNodes = [...nodes.values()]
    .filter((node) => node.kind === "entity")
    .sort((left, right) =>
      (STATE_STRENGTH[right.state] ?? 0) - (STATE_STRENGTH[left.state] ?? 0) ||
      right.weight - left.weight ||
      left.id.localeCompare(right.id))
  const boundedLimit = Number.isFinite(entityLimit)
    ? Math.max(0, Math.floor(entityLimit))
    : Number.POSITIVE_INFINITY
  const removedEntities = new Set(entityNodes.slice(boundedLimit).map((node) => node.id))
  const limitVersion = Number.isFinite(boundedLimit) ? String(boundedLimit) : "all"

  return {
    runId: "selected",
    version: `selected:${limitVersion}:${entries.map((entry) => `${entry.runId}@${entry.graph.version}`).join("|")}`,
    live: entries.some((entry) => entry.graph.live === true),
    nodes: [...nodes.values()].filter((node) => !removedEntities.has(node.id)),
    edges: [...edges.values()].filter((edge) => !removedEntities.has(edge.from) && !removedEntities.has(edge.to)),
    hidden: { entities: hiddenEntities + removedEntities.size },
  }
}
