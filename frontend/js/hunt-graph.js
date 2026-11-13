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
import { searchGraphNodes } from "./graph-node-search.js"
import { DEFAULT_MERGED_ENTITY_LIMIT, mergeHuntGraphs } from "./hunt-graph-merge.js"
import { h, makeCollapsible, pill, replaceContent } from "./ui.js"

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
const RELATED_MS = 30_000
const MAX_SELECTED_HUNTS = 6
const NODE_SEARCH_RESULTS = 30
const ENTITY_LIMITS = [40, 80, 120, 240, 480, 1000]
const ENTITY_LIMIT_KEY = "splunkth.graphEntityLimit"

/** The person's chosen entity limit, kept between visits; all entities when none was chosen. */
function rememberedEntityLimit() {
  try {
    const value = localStorage.getItem(ENTITY_LIMIT_KEY)
    return value !== null && ENTITY_LIMITS.includes(Number(value)) ? Number(value) : DEFAULT_MERGED_ENTITY_LIMIT
  } catch {
    return DEFAULT_MERGED_ENTITY_LIMIT
  }
}
const SCOPES = [
  ["run", "This hunt", "Hunt graph · live relations between queries"],
  ["selected", "Selected", "Selected hunts · compare their evidence paths and shared nodes"],
  ["all", "All hunts", "All hunts · the telemetry, entities and hypotheses they share"],
]

/** How another hunt met a node, read from that hunt's side. */
const MET = { drilled: "drilled into there", outlier: "an outlier there", seen: "seen there", telemetry: "searched there" }

const runHref = (id) => `#/hunts?run=${encodeURIComponent(id)}`
const outcome = (run) => run.verdict ?? run.state
let graphSearchSequence = 0

export function createHuntGraph({ runs = [] } = {}) {
  let runId
  let graph
  let scope = "run"
  let availableRuns = [...runs]
  const selectedRunIds = new Set()
  const selectedGraphs = new Map()
  let related
  let relatedAt = 0
  let pollGeneration = 0
  let mergedEntityLimit = rememberedEntityLimit()
  let jumpMatches = []
  let activeJumpIndex = -1
  const hidden = new Set()

  const title = h("div", { class: "tile-label" }, SCOPES[0][2])
  const scopeButtons = SCOPES.map(([id, label]) =>
    h("button", { type: "button", class: "segment", "aria-pressed": String(id === scope), dataset: { scope: id }, onClick: () => setScope(id) }, label),
  )
  const selectedScopeButton = scopeButtons.find((button) => button.dataset.scope === "selected")

  const pickerSummary = h("summary", {}, "Choose hunts")
  const pickerList = h("div", { class: "graph-hunt-options" })
  const pickerNotice = h("p", { class: "small muted graph-hunt-notice" }, `Choose up to ${MAX_SELECTED_HUNTS} hunts.`)
  const pickerApply = h("button", { type: "button", class: "btn-primary", onClick: () => applySelection() }, "Compare selection")
  const picker = h(
    "details",
    { class: "graph-hunt-picker" },
    pickerSummary,
    h(
      "div",
      { class: "graph-hunt-menu" },
      h("div", { class: "tile-label" }, "Combine hunt graphs"),
      h("p", { class: "small muted" }, "Telemetry, entities and hypotheses are shared. Queries and findings stay attached to their own run."),
      pickerNotice,
      pickerList,
      h("div", { class: "graph-hunt-menu-actions" }, pickerApply),
    ),
  )

  const status = h("span", { class: "pill pill--neutral" }, "no run")
  const counts = h("span", { class: "small muted" }, "")
  const panel = h("aside", { class: "graph-panel", "aria-live": "polite" })
  const empty = h("div", { class: "graph-empty" })
  const searchResultsId = `graph-node-results-${++graphSearchSequence}`
  const jumpResults = h("div", { class: "graph-node-results", id: searchResultsId, role: "listbox", hidden: true })
  const jumpInput = h("input", {
    class: "graph-jump",
    type: "search",
    placeholder: "Search nodes…",
    autocomplete: "off",
    spellcheck: "false",
    role: "combobox",
    "aria-label": "Search and jump to a graph node",
    "aria-autocomplete": "list",
    "aria-controls": searchResultsId,
    "aria-expanded": "false",
    onInput: () => renderJumpResults(),
    onFocus: () => renderJumpResults(),
    onKeyDown: (event) => handleJumpKey(event),
    onBlur: () => window.setTimeout(() => {
      if (!jumpSearch.contains(document.activeElement)) closeJumpResults()
    }, 0),
  })
  const jumpSearch = h("div", { class: "graph-node-search" }, jumpInput, jumpResults)
  const entityLimitSelect = h(
    "select",
    {
      class: "graph-limit-select",
      "aria-label": "How many entities to draw, most important first",
      title: "Entities are drawn most important first: drilled into, then outliers, then the most active.",
      onChange: () => {
        mergedEntityLimit = entityLimitSelect.value === "all" ? Number.POSITIVE_INFINITY : Number(entityLimitSelect.value)
        try {
          if (entityLimitSelect.value === "all") localStorage.removeItem(ENTITY_LIMIT_KEY)
          else localStorage.setItem(ENTITY_LIMIT_KEY, entityLimitSelect.value)
        } catch {
          // The choice holds for this page without storage.
        }
        if (scope === "selected" && graph !== undefined) applySelectedGraphs()
        else if (scope === "all") start()
      },
    },
    h("option", { value: "all", selected: !Number.isFinite(mergedEntityLimit) }, "All"),
    ENTITY_LIMITS.map((limit) => h("option", { value: String(limit), selected: limit === mergedEntityLimit }, `Top ${limit}`)),
  )
  const entityLimitControl = h(
    "label",
    { class: "graph-limit-control", hidden: true, title: "How many entities the combined graph draws, most important first." },
    h("span", {}, "Entities"),
    entityLimitSelect,
  )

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
  const fullscreenButton = h(
    "button",
    { type: "button", class: "icon-btn graph-fullscreen", "aria-label": "Enter graph fullscreen", title: "Enter graph fullscreen", onClick: () => void toggleFullscreen() },
    fullscreenIcon(false),
  )

  const node = h(
    "section",
    { class: "tile tile--full graph-tile" },
    h(
      "div",
      { class: "tile-head" },
      h("div", {}, title, counts),
      h("div", { class: "graph-head-actions" }, h("div", { class: "segmented", role: "group", "aria-label": "Graph scope" }, scopeButtons), picker, status),
    ),
    h(
      "div",
      { class: "graph-toolbar" },
      h("div", { class: "graph-kinds", role: "group", "aria-label": "Show or hide node kinds" }, kindChips),
      h(
        "div",
        { class: "graph-actions" },
        entityLimitControl,
        jumpSearch,
        labelsButton,
        rotateButton,
        h("button", { type: "button", class: "icon-btn", "aria-label": "Zoom out", onClick: () => engine.zoomBy(1.25) }, "−"),
        h("button", { type: "button", class: "icon-btn", "aria-label": "Zoom in", onClick: () => engine.zoomBy(0.8) }, "+"),
        h("button", { type: "button", onClick: () => engine.fit() }, "Fit"),
        fullscreenButton,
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
  makeCollapsible(node, { label: "hunt graph" })
  node.addEventListener("fullscreenchange", updateFullscreenButton)
  renderPanel(undefined)
  renderEmpty()
  renderPicker()

  function renderPicker() {
    const known = new Set(availableRuns.map((run) => run.runId))
    for (const id of [...selectedRunIds]) if (!known.has(id)) selectedRunIds.delete(id)
    replaceContent(
      pickerList,
      availableRuns.length === 0
        ? h("p", { class: "small muted" }, "No durable hunts are available.")
        : availableRuns.map((run) => {
            const id = String(run.runId)
            const checked = selectedRunIds.has(id)
            return h(
              "label",
              { class: "graph-hunt-option" },
              h("input", {
                type: "checkbox",
                value: id,
                checked,
                onChange: (event) => {
                  if (event.currentTarget.checked && selectedRunIds.size >= MAX_SELECTED_HUNTS) {
                    event.currentTarget.checked = false
                    pickerNotice.textContent = `A comparison is limited to ${MAX_SELECTED_HUNTS} hunts so the 3D layout stays responsive.`
                  } else if (event.currentTarget.checked) {
                    selectedRunIds.add(id)
                  } else {
                    selectedRunIds.delete(id)
                  }
                  updatePickerLabel()
                },
              }),
              h(
                "span",
                {},
                h("strong", {}, run.threat?.title ?? run.threat?.id ?? id),
                h("small", {}, `${new Date(run.startedAt).toLocaleString()} · ${outcome(run)}`),
              ),
            )
          }),
    )
    updatePickerLabel()
  }

  function updatePickerLabel() {
    const count = selectedRunIds.size
    const atLimit = count >= MAX_SELECTED_HUNTS
    for (const input of pickerList.querySelectorAll("input[type=checkbox]")) input.disabled = atLimit && !input.checked
    pickerSummary.textContent = count === 0 ? "Choose hunts" : `${count} selected`
    if (selectedScopeButton !== undefined) selectedScopeButton.textContent = count === 0 ? "Selected" : `Selected · ${count}`
    pickerApply.disabled = count === 0
    if (!atLimit) pickerNotice.textContent = `Choose up to ${MAX_SELECTED_HUNTS} hunts.`
  }

  function applySelection() {
    if (selectedRunIds.size === 0) return
    picker.removeAttribute("open")
    if (scope === "selected") start()
    else setScope("selected")
  }

  function isFullscreen() {
    return document.fullscreenElement === node || node.classList.contains("graph-tile--fullscreen")
  }

  async function toggleFullscreen() {
    if (document.fullscreenElement === node) {
      await document.exitFullscreen()
    } else if (document.fullscreenElement !== null) {
      return
    } else if (typeof node.requestFullscreen === "function") {
      try {
        await node.requestFullscreen()
      } catch {
        node.classList.toggle("graph-tile--fullscreen")
      }
    } else {
      node.classList.toggle("graph-tile--fullscreen")
    }
    updateFullscreenButton()
  }

  function updateFullscreenButton() {
    const active = isFullscreen()
    fullscreenButton.setAttribute("aria-label", active ? "Exit graph fullscreen" : "Enter graph fullscreen")
    fullscreenButton.title = active ? "Exit graph fullscreen" : "Enter graph fullscreen"
    replaceContent(fullscreenButton, fullscreenIcon(active))
  }

  function toggleKind(kind, chip) {
    if (hidden.has(kind)) hidden.delete(kind)
    else hidden.add(kind)
    chip.setAttribute("aria-pressed", String(!hidden.has(kind)))
    engine.setHiddenKinds(hidden)
    if (!jumpResults.hidden) renderJumpResults()
  }

  function renderEmpty() {
    const quiet = graph === undefined || graph.nodes.length <= 1
    empty.hidden = !quiet
    if (!quiet) return
    const [heading, text] =
      scope === "all"
        ? ["No hunt yet", "Every hunt appears here with the telemetry, entities and hypotheses it met, so what two hunts share is one node between them."]
        : scope === "selected"
          ? ["Choose hunts to compare", "Select two or more durable hunts to see their shared telemetry, entities and hypotheses without mixing their queries or findings."]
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

  function closeJumpResults() {
    jumpResults.hidden = true
    jumpInput.setAttribute("aria-expanded", "false")
    jumpInput.removeAttribute("aria-activedescendant")
    jumpMatches = []
    activeJumpIndex = -1
  }

  function setActiveJump(index) {
    const options = [...jumpResults.querySelectorAll("[role=option]")]
    if (options.length === 0) {
      activeJumpIndex = -1
      jumpInput.removeAttribute("aria-activedescendant")
      return
    }
    activeJumpIndex = Math.max(0, Math.min(index, options.length - 1))
    options.forEach((option, optionIndex) => option.setAttribute("aria-selected", String(optionIndex === activeJumpIndex)))
    const active = options[activeJumpIndex]
    jumpInput.setAttribute("aria-activedescendant", active.id)
    active.scrollIntoView({ block: "nearest" })
  }

  function selectJumpNode(entry) {
    jumpInput.value = entry.label
    closeJumpResults()
    engine.select(entry.id, { focus: true })
  }

  function renderJumpResults() {
    const query = jumpInput.value.trim()
    if (query === "") {
      closeJumpResults()
      return
    }
    const matches = searchGraphNodes(graph?.nodes ?? [], query, { hiddenKinds: hidden, maxResults: NODE_SEARCH_RESULTS + 1 })
    const truncated = matches.length > NODE_SEARCH_RESULTS
    jumpMatches = matches.slice(0, NODE_SEARCH_RESULTS)
    activeJumpIndex = -1
    replaceContent(
      jumpResults,
      jumpMatches.length === 0
        ? h("div", { class: "graph-node-search-empty", role: "status" }, "No matching node")
        : jumpMatches.map((entry, index) =>
            h(
              "button",
              {
                type: "button",
                class: "graph-node-result",
                id: `${searchResultsId}-option-${index}`,
                role: "option",
                "aria-selected": "false",
                onMouseDown: (event) => event.preventDefault(),
                onMouseEnter: () => setActiveJump(index),
                onClick: () => selectJumpNode(entry),
              },
              h("span", { class: `swatch swatch--${entry.kind}`, "aria-hidden": "true" }),
              h("span", { class: "graph-node-result-copy" }, h("strong", {}, entry.label), h("small", {}, `${KIND_NAME[entry.kind] ?? entry.kind} · ${entry.state}`)),
            ),
          ),
      truncated ? h("div", { class: "graph-node-search-more" }, `First ${NODE_SEARCH_RESULTS} matches · type more characters to narrow`) : null,
    )
    jumpResults.hidden = false
    jumpInput.setAttribute("aria-expanded", "true")
  }

  function handleJumpKey(event) {
    if (event.key === "Escape") {
      closeJumpResults()
      return
    }
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp" && event.key !== "Enter") return
    if (jumpResults.hidden) renderJumpResults()
    if (jumpMatches.length === 0) return
    event.preventDefault()
    if (event.key === "Enter") {
      selectJumpNode(jumpMatches[activeJumpIndex < 0 ? 0 : activeJumpIndex])
      return
    }
    const step = event.key === "ArrowDown" ? 1 : -1
    const start = activeJumpIndex < 0 ? (step > 0 ? -1 : jumpMatches.length) : activeJumpIndex
    setActiveJump(start + step)
  }

  function renderJump() {
    if (document.activeElement === jumpInput || jumpSearch.contains(document.activeElement)) {
      if (jumpInput.value.trim() !== "") renderJumpResults()
      return
    }
    const selected = (graph?.nodes ?? []).find((entry) => entry.id === engine.selectedId)
    jumpInput.value = selected?.label ?? ""
    closeJumpResults()
  }

  function renderPanel(selected) {
    if (document.activeElement !== jumpInput) jumpInput.value = selected?.label ?? ""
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
          ? h("p", { class: "small muted" }, `${graph.hidden.entities} lower-priority entities are not drawn. Raise the entity limit to see them.`)
          : null,
        (graph?.hidden?.runs ?? 0) > 0
          ? h("p", { class: "small muted" }, `${graph.hidden.runs} older hunts are not drawn.`)
          : null,
        scope === "all"
          ? h("p", { class: "small muted" }, "A node between two hunts is something both met. Entities appear when two hunts met them, or one drilled into them or found them an outlier.")
          : scope === "selected"
            ? h("p", { class: "small muted" }, "Shared telemetry, entities and hypotheses appear once. Every query and finding remains attached to the hunt that produced it.")
            : h("p", { class: "small muted" }, "Orange entities were drilled into by an evidence search; amber ones are outliers of their field. Purple triangles are findings; their ring shows stance."),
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
    const openRun = scope !== "run" && selected.kind === "run" ? selected.id.replace(/^run:/, "") : undefined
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
    if (next === "selected" && selectedRunIds.size === 0 && runId !== undefined) selectedRunIds.add(runId)
    scope = next
    for (const button of scopeButtons) button.setAttribute("aria-pressed", String(button.dataset.scope === scope))
    title.textContent = SCOPES.find(([id]) => id === scope)?.[2] ?? ""
    entityLimitControl.hidden = scope === "run"
    updatePickerLabel()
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
    if ((scope === "run" && runId === undefined) || (scope === "selected" && selectedRunIds.size === 0)) return
    // The tile may not be in the document yet; start once it is.
    window.setTimeout(() => {
      if (!node.isConnected || generation !== pollGeneration) return
      if (scope === "selected") void pollSelected(generation)
      else void poll(generation, graphPath())
    }, 0)
  }

  function graphPath() {
    return scope === "all"
      ? `/api/graph?entities=${Number.isFinite(mergedEntityLimit) ? mergedEntityLimit : "all"}`
      : `/api/hunts/${encodeURIComponent(runId)}/graph`
  }

  function applySelectedGraphs() {
    const entries = availableRuns
      .filter((run) => selectedRunIds.has(String(run.runId)))
      .map((run) => {
        const id = String(run.runId)
        return { runId: id, title: run.threat?.title ?? run.threat?.id ?? id, graph: selectedGraphs.get(id) }
      })
      .filter((entry) => entry.graph !== undefined)
    const combined = mergeHuntGraphs(entries, { entityLimit: mergedEntityLimit })
    apply(combined)
    return combined
  }

  async function pollSelected(generation) {
    while (node.isConnected && generation === pollGeneration) {
      let live = true
      try {
        const entries = availableRuns.filter((run) => selectedRunIds.has(String(run.runId)))
        await Promise.all(
          entries.map(async (run) => {
            const id = String(run.runId)
            const known = selectedGraphs.get(id)
            // Every entity of each hunt: the person's limit is applied once, across the combination.
            const version = known === undefined ? "" : `&version=${encodeURIComponent(known.version)}`
            const payload = await get(`/api/hunts/${encodeURIComponent(id)}/graph?entities=all${version}`)
            if (payload.data?.unchanged !== true) selectedGraphs.set(id, payload.data)
          }),
        )
        if (!node.isConnected || generation !== pollGeneration) return
        const combined = applySelectedGraphs()
        live = combined.live
      } catch (error) {
        if (!node.isConnected || generation !== pollGeneration) return
        status.textContent = "unavailable"
        status.className = "pill pill--open"
        counts.textContent = error.message
      }
      if (!live) return
      await new Promise((resolve) => window.setTimeout(resolve, document.hidden ? POLL_HIDDEN_MS : POLL_MS))
    }
  }

  async function poll(generation, path) {
    let version
    // Every poll of the cross-hunt graph makes the server compare all runs.
    const pace = scope === "all" ? 3 : 1
    while (node.isConnected && generation === pollGeneration) {
      let live = true
      try {
        const query = version === undefined ? "" : `${path.includes("?") ? "&" : "?"}version=${encodeURIComponent(version)}`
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
      if (selectedRunIds.size === 0) selectedRunIds.add(id)
      renderPicker()
      if (scope === "run") start()
    },
    setRuns(entries) {
      availableRuns = [...entries]
      renderPicker()
    },
    /** Fetches now instead of waiting for the next poll: a finished run stops polling. */
    refresh() {
      if ((scope === "run" && runId === undefined) || graph?.live !== false) return
      pollGeneration += 1
      if (scope === "selected") void pollSelected(pollGeneration)
      else void poll(pollGeneration, graphPath())
    },
  }
}

function fullscreenIcon(inward) {
  return h(
    "span",
    { class: `graph-fullscreen-icon${inward ? " graph-fullscreen-icon--inward" : ""}`, "aria-hidden": "true" },
    h("span", {}, inward ? "↘" : "↖"),
    h("span", {}, inward ? "↙" : "↗"),
    h("span", {}, inward ? "↗" : "↙"),
    h("span", {}, inward ? "↖" : "↘"),
  )
}
