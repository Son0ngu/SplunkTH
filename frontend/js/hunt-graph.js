/**
 * The hunt graph tile: the 3D canvas, its controls, and the panel that says
 * what a clicked node is and what it is connected to.
 *
 * The server builds the graph from the hunt's durable events; this module only
 * shows it. It asks for the graph with the version it already holds, so a poll
 * that finds nothing new costs a few bytes and no drawing.
 */

import { get } from "./api.js"
import { createGraph3d } from "./graph3d.js"
import { h, pill, replaceContent } from "./ui.js"

const KINDS = [
  ["hypothesis", "Hypotheses"],
  ["query", "Queries"],
  ["telemetry", "Telemetry"],
  ["entity", "Entities"],
  ["analysis", "Findings"],
]
const KIND_NAME = {
  run: "Hunt",
  hypothesis: "Hypothesis",
  query: "Query",
  telemetry: "Telemetry",
  entity: "Entity",
  analysis: "Finding",
}
/** How a relation reads from its source's side and from its target's side. */
const RELATION = {
  investigates: ["Investigates", "Part of"],
  tests: ["Tested by", "Tests"],
  searches: ["Searches", "Searched by"],
  surfaced: ["Surfaced", "Surfaced by"],
  drills: ["Drilled into by", "Drills into"],
  assessed: ["Finding", "Rests on"],
  next: ["Followed by", "Follows"],
}
const POLL_MS = 1_500
const POLL_HIDDEN_MS = 5_000
/** The cross-hunt answers change only when a hunt does; while one is live they are re-read this often. */
const RELATED_MS = 10_000
const SCOPES = [
  ["run", "This hunt", "Hunt graph · live relations between queries"],
  ["all", "All hunts", "All hunts · the telemetry, entities and hypotheses they share"],
]

/** How another hunt met a node, read from that hunt's side. */
const MET = { drilled: "drilled into there", outlier: "an outlier there", seen: "seen there", telemetry: "searched there" }

const runHref = (id) => `#/hunts?run=${encodeURIComponent(id)}`
const outcome = (run) => run.verdict ?? run.state

export function createHuntGraph() {
  let runId
  let graph
  let scope = "run"
  let related
  let relatedAt = 0
  let pollGeneration = 0
  const hidden = new Set()

  const title = h("div", { class: "tile-label" }, SCOPES[0][2])
  const scopeButtons = SCOPES.map(([id, label]) =>
    h("button", { type: "button", class: "segment", "aria-pressed": String(id === scope), dataset: { scope: id }, onClick: () => setScope(id) }, label),
  )

  const status = h("span", { class: "pill pill--neutral" }, "no run")
  const counts = h("span", { class: "small muted" }, "")
  const panel = h("aside", { class: "graph-panel", "aria-live": "polite" })
  const empty = h("div", { class: "graph-empty" })
  const jump = h("select", { class: "graph-jump", "aria-label": "Jump to node", onChange: () => {
    if (jump.value !== "") engine.select(jump.value, { focus: true })
  } })

  const engine = createGraph3d({ onSelect: (node) => renderPanel(node) })

  const kindChips = KINDS.map(([kind, label]) =>
    h(
      "button",
      { type: "button", class: "chip graph-kind", "aria-pressed": "true", onClick: (event) => toggleKind(kind, event.currentTarget) },
      h("span", { class: `swatch swatch--${kind}`, "aria-hidden": "true" }),
      label,
    ),
  )
  const labelsButton = h("button", { type: "button", class: "chip", "aria-pressed": "true", onClick: () => {
    const next = labelsButton.getAttribute("aria-pressed") !== "true"
    labelsButton.setAttribute("aria-pressed", String(next))
    engine.setLabels(next)
  } }, "Labels")
  const rotateButton = h("button", { type: "button", class: "chip", "aria-pressed": "false", onClick: () => {
    const wanted = rotateButton.getAttribute("aria-pressed") !== "true"
    rotateButton.setAttribute("aria-pressed", String(engine.setAutoRotate(wanted)))
  } }, "Rotate")

  const node = h(
    "section",
    { class: "tile tile--full graph-tile" },
    h(
      "div",
      { class: "tile-head" },
      h("div", {}, title, counts),
      h("div", { class: "graph-head-actions" }, h("div", { class: "segmented", role: "group", "aria-label": "Graph scope" }, scopeButtons), status),
    ),
    h(
      "div",
      { class: "graph-toolbar" },
      h("div", { class: "graph-kinds", role: "group", "aria-label": "Show or hide node kinds" }, kindChips),
      h(
        "div",
        { class: "graph-actions" },
        jump,
        labelsButton,
        rotateButton,
        h("button", { type: "button", class: "icon-btn", "aria-label": "Zoom out", onClick: () => engine.zoomBy(1.25) }, "−"),
        h("button", { type: "button", class: "icon-btn", "aria-label": "Zoom in", onClick: () => engine.zoomBy(0.8) }, "+"),
        h("button", { type: "button", onClick: () => engine.fit() }, "Fit"),
      ),
    ),
    h(
      "div",
      { class: "graph-body" },
      h(
        "div",
        { class: "graph-stage" },
        engine.element,
        empty,
        h("p", { class: "graph-hint" }, "Drag to rotate · Shift-drag to pan · click the graph, then scroll to zoom · click a node for details"),
      ),
      panel,
    ),
  )
  renderPanel(undefined)
  renderEmpty()

  function toggleKind(kind, chip) {
    if (hidden.has(kind)) hidden.delete(kind)
    else hidden.add(kind)
    chip.setAttribute("aria-pressed", String(!hidden.has(kind)))
    engine.setHiddenKinds(hidden)
  }

  function renderEmpty() {
    const quiet = graph === undefined || graph.nodes.length <= 1
    empty.hidden = !quiet
    if (!quiet) return
    const [heading, text] =
      scope === "all"
        ? ["No hunt yet", "Every hunt appears here with the telemetry, entities and hypotheses it met, so what two hunts share is one node between them."]
        : runId === undefined
          ? ["No run selected", "Start a hunt or open one from the run history."]
          : ["No query yet", "The graph grows as the agent searches: each guarded query, the telemetry it reads, the entities it surfaces and what the next query drills into."]
    replaceContent(empty, h("h3", {}, heading), h("p", {}, text))
  }

  /** The other hunts as links: a click opens that hunt. */
  function runLinks(runs, detail) {
    return h(
      "div",
      { class: "graph-links" },
      runs.map((run) =>
        h(
          "a",
          { class: "graph-run-link", href: runHref(run.runId), title: run.runId },
          h("span", { class: "graph-run-title" }, h("span", { class: "swatch swatch--run", "aria-hidden": "true" }), run.title),
          h("span", { class: "small muted" }, `${detail(run)} · ${String(run.startedAt).slice(0, 16).replace("T", " ")}`),
        ),
      ),
    )
  }

  function renderJump() {
    const selected = engine.selectedId ?? ""
    replaceContent(
      jump,
      h("option", { value: "" }, "Jump to node…"),
      [["run", "Hunt"], ...KINDS].map(([kind, label]) => {
        const members = (graph?.nodes ?? []).filter((entry) => entry.kind === kind)
        return members.length === 0
          ? null
          : h("optgroup", { label }, members.map((entry) => h("option", { value: entry.id }, entry.label)))
      }),
    )
    jump.value = selected
  }

  function renderPanel(selected) {
    jump.value = selected?.id ?? ""
    if (selected === undefined) {
      const nodes = graph?.nodes ?? []
      replaceContent(
        panel,
        h("div", { class: "tile-label" }, "Overview"),
        nodes.length <= 1
          ? h("p", { class: "small muted" }, "Nothing to inspect yet.")
          : h(
              "ul",
              { class: "list-clean graph-legend" },
              [["run", "Hunt"], ...KINDS].map(([kind, label]) => {
                const count = nodes.filter((entry) => entry.kind === kind).length
                return count === 0 ? null : h("li", {}, h("span", { class: `swatch swatch--${kind}`, "aria-hidden": "true" }), h("span", {}, label), h("strong", {}, String(count)))
              }),
            ),
        (graph?.hidden?.entities ?? 0) > 0
          ? h("p", { class: "small muted" }, `${graph.hidden.entities} smaller entities are not drawn. Each query's detail states how many it surfaced.`)
          : null,
        (graph?.hidden?.runs ?? 0) > 0
          ? h("p", { class: "small muted" }, `${graph.hidden.runs} older hunts are not drawn.`)
          : null,
        scope === "all"
          ? h("p", { class: "small muted" }, "A node between two hunts is something both met. Entities appear when two hunts met them, or one drilled into them or found them an outlier.")
          : h("p", { class: "small muted" }, "Orange entities were drilled into by an evidence search; amber ones are outliers of their field. A query's ring shows its state."),
        scope === "run" && (related?.runs.length ?? 0) > 0
          ? h(
              "div",
              {},
              h("div", { class: "tile-label graph-panel-section" }, `Related hunts · ${related.runs.length}`),
              runLinks(related.runs, (run) =>
                run.distance === 1
                  ? `${outcome(run)} · shares ${run.shared} node${run.shared === 1 ? "" : "s"}`
                  : `${outcome(run)} · through an entity of another hunt`,
              ),
            )
          : null,
      )
      return
    }
    const elsewhere = scope === "run" ? (related?.nodes[selected.id] ?? []) : []
    const openRun = scope === "all" && selected.kind === "run" ? selected.id.replace(/^run:/, "") : undefined
    const related_ = relations(selected.id)
    replaceContent(
      panel,
      h("div", { class: "graph-panel-head" }, h("span", { class: `swatch swatch--${selected.kind}`, "aria-hidden": "true" }), h("span", { class: "tile-label" }, KIND_NAME[selected.kind] ?? selected.kind), pill(selected.state)),
      h("h3", { class: "graph-panel-title" }, selected.label),
      h(
        "dl",
        { class: "fact-list" },
        selected.facts.map((fact) => [h("dt", {}, fact.name), h("dd", {}, fact.value)]),
      ),
      selected.code === undefined
        ? null
        : h("div", {}, h("div", { class: "tile-label graph-panel-section" }, "Guarded SPL"), h("pre", { class: "code" }, selected.code)),
      openRun === undefined ? null : h("a", { class: "button-link", href: runHref(openRun) }, "Open this hunt"),
      elsewhere.length === 0
        ? null
        : h(
            "div",
            {},
            h("div", { class: "tile-label graph-panel-section" }, `Other hunts that met this · ${elsewhere.length}`),
            runLinks(elsewhere, (run) => `${MET[run.how] ?? `${run.how} there`} · ${outcome(run)}`),
          ),
      related_.length === 0
        ? null
        : h(
            "div",
            {},
            h("div", { class: "tile-label graph-panel-section" }, "Connected"),
            related_.map(([phrase, members]) =>
              h(
                "div",
                { class: "graph-relation" },
                h("div", { class: "small muted" }, `${phrase} · ${members.length}`),
                h(
                  "div",
                  { class: "graph-links" },
                  members.map((member) =>
                    h(
                      "button",
                      { type: "button", class: "graph-link", onClick: () => engine.select(member.id, { focus: true }) },
                      h("span", { class: `swatch swatch--${member.kind}`, "aria-hidden": "true" }),
                      member.label,
                    ),
                  ),
                ),
              ),
            ),
          ),
      h("button", { type: "button", class: "graph-clear", onClick: () => engine.select(undefined) }, "Clear selection"),
    )
  }

  /** The selected node's neighbours, grouped by how the relation reads from its side. */
  function relations(id) {
    const groups = new Map()
    const byId = new Map(graph.nodes.map((entry) => [entry.id, entry]))
    for (const edge of graph.edges) {
      const outgoing = edge.from === id
      if (!outgoing && edge.to !== id) continue
      const other = byId.get(outgoing ? edge.to : edge.from)
      if (other === undefined) continue
      const phrase = (RELATION[edge.kind] ?? [edge.kind, edge.kind])[outgoing ? 0 : 1]
      if (!groups.has(phrase)) groups.set(phrase, [])
      groups.get(phrase).push(other)
    }
    return [...groups.entries()]
  }

  function apply(next) {
    graph = next
    engine.setGraph(next)
    status.textContent = next.live ? "live" : "complete"
    status.className = `pill pill--${next.live ? "info" : "neutral"}`
    counts.textContent = `${next.nodes.length} nodes · ${next.edges.length} relations`
    renderJump()
    renderEmpty()
    renderSelected()
    if (scope === "run" && (!next.live || Date.now() - relatedAt > RELATED_MS)) void loadRelated(pollGeneration, runId)
  }

  /** Refresh the open panel: a selected query may have gained its result. */
  function renderSelected() {
    renderPanel(graph?.nodes.find((entry) => entry.id === engine.selectedId))
  }

  /** What other hunts met the nodes of this one. Absent when the index cannot answer. */
  async function loadRelated(generation, id) {
    relatedAt = Date.now()
    try {
      const payload = await get(`/api/hunts/${encodeURIComponent(id)}/graph/related`)
      if (!node.isConnected || generation !== pollGeneration) return
      related = payload.data
      renderSelected()
    } catch {
      // The hunt's own graph stays usable without the cross-hunt answers.
    }
  }

  function setScope(next) {
    if (next === scope) return
    scope = next
    for (const button of scopeButtons) button.setAttribute("aria-pressed", String(button.dataset.scope === scope))
    title.textContent = SCOPES.find(([id]) => id === scope)?.[2] ?? ""
    start()
  }

  /** Clears the stage and starts polling the current scope. */
  function start() {
    graph = undefined
    related = undefined
    relatedAt = 0
    pollGeneration += 1
    const generation = pollGeneration
    engine.reset()
    status.textContent = scope === "run" && runId === undefined ? "no run" : "loading"
    status.className = "pill pill--neutral"
    counts.textContent = ""
    renderJump()
    renderEmpty()
    renderPanel(undefined)
    if (scope === "run" && runId === undefined) return
    // The tile may not be in the document yet; start once it is.
    window.setTimeout(() => {
      if (node.isConnected && generation === pollGeneration) void poll(generation, graphPath())
    }, 0)
  }

  function graphPath() {
    return scope === "all" ? "/api/graph" : `/api/hunts/${encodeURIComponent(runId)}/graph`
  }

  async function poll(generation, path) {
    let version
    // Every poll of the cross-hunt graph makes the server compare all runs.
    const pace = scope === "all" ? 3 : 1
    while (node.isConnected && generation === pollGeneration) {
      let live = true
      try {
        const query = version === undefined ? "" : `?version=${encodeURIComponent(version)}`
        const payload = await get(`${path}${query}`)
        if (!node.isConnected || generation !== pollGeneration) return
        const data = payload.data ?? {}
        version = data.version
        if (data.unchanged !== true) apply(data)
        live = graph?.live === true
      } catch (error) {
        if (!node.isConnected || generation !== pollGeneration) return
        status.textContent = "unavailable"
        status.className = "pill pill--open"
        counts.textContent = error.message
      }
      if (!live) return
      await new Promise((resolve) => window.setTimeout(resolve, (document.hidden ? POLL_HIDDEN_MS : POLL_MS) * pace))
    }
  }

  return {
    node,
    /** Shows a run's graph and keeps it current while the run is live. */
    show(id) {
      if (id === runId) return
      runId = id
      if (scope === "run") start()
    },
    /** Fetches now instead of waiting for the next poll: a finished run stops polling. */
    refresh() {
      if (runId === undefined || graph?.live !== false) return
      pollGeneration += 1
      void poll(pollGeneration, graphPath())
    },
  }
}
