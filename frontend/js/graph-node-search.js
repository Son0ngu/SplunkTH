/**
 * Finds graph nodes without ever rendering the entire graph as one native
 * select menu. Labels rank first, while facts and guarded SPL remain useful
 * secondary search material for analysts who know an IOC but not its node.
 */

function searchable(value) {
  return String(value ?? "")
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLocaleLowerCase()
}

function nodeText(node) {
  return [
    node.label,
    node.kind,
    node.state,
    node.code,
    ...(node.facts ?? []).flatMap((fact) => [fact.name, fact.value]),
  ].map(searchable).join("\n")
}

export function searchGraphNodes(nodes, query, { hiddenKinds = new Set(), maxResults = 30 } = {}) {
  const wanted = searchable(query).trim()
  if (wanted === "") return []
  const maximum = Math.max(1, Math.floor(maxResults))

  return nodes
    .filter((node) => !hiddenKinds.has(node.kind))
    .map((node, order) => {
      const label = searchable(node.label)
      const kind = searchable(node.kind)
      const text = nodeText(node)
      const score = label === wanted
        ? 0
        : label.startsWith(wanted)
          ? 1
          : label.includes(wanted)
            ? 2
            : kind.startsWith(wanted)
              ? 3
              : text.includes(wanted)
                ? 4
                : -1
      return { node, order, score }
    })
    .filter((entry) => entry.score >= 0)
    .sort((left, right) => left.score - right.score || left.node.label.localeCompare(right.node.label) || left.order - right.order)
    .slice(0, maximum)
    .map((entry) => entry.node)
}
