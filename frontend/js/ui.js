/** Small DOM and line-parsing helpers. No framework, no dependency. */

export function h(tag, attrs = {}, ...children) {
  const node = document.createElement(tag)
  for (const [key, value] of Object.entries(attrs ?? {})) {
    if (value === undefined || value === null || value === false) continue
    if (key === "class") node.className = value
    else if (key === "text") node.textContent = value
    else if (key === "dataset") Object.assign(node.dataset, value)
    // The page's CSP (style-src 'self') discards a style attribute; properties set one by one are allowed.
    else if (key === "style") for (const [property, set] of Object.entries(value)) node.style.setProperty(property, set)
    else if (key.startsWith("on") && typeof value === "function") {
      node.addEventListener(key.slice(2).toLowerCase(), value)
    } else node.setAttribute(key, value === true ? "" : String(value))
  }
  node.append(...domChildren(children))
  return node
}

/**
 * DOM's native replaceChildren stringifies nullish arguments. Views use null
 * as the absence of an optional panel, so all dynamic replacement goes through
 * this boundary just like h() does.
 */
export function replaceContent(node, ...children) {
  node.replaceChildren(...domChildren(children))
}

export function clear(node) {
  node.replaceChildren()
}

function domChildren(children) {
  return children
    .flat(Infinity)
    .filter((child) => child !== undefined && child !== null && child !== false)
    .map((child) => (child instanceof Node ? child : document.createTextNode(String(child))))
}

export function linesOf(payload) {
  return Array.isArray(payload?.lines) ? payload.lines : []
}

function splitLine(line) {
  const match = /^(\S+)\s+(.*)$/.exec(line)
  return match === null ? [line, ""] : [match[1], match[2]]
}

/** Parse `key=value` pairs; a value may contain spaces until the next key. */
export function parseKv(text) {
  const out = {}
  const re = /(?:^|\s)([A-Za-z_][\w.-]*)=(.*?)(?=\s+[A-Za-z_][\w.-]*=|$)/g
  let match
  while ((match = re.exec(text)) !== null) {
    out[match[1]] = match[2].trim().replace(/^"(.*)"$/, "$1")
  }
  return out
}

export function statusKind(text) {
  const value = String(text ?? "").toLowerCase()
  if (value.includes("support")) return "supported"
  if (value.includes("refut")) return "refuted"
  if (value.includes("awaiting") || value.includes("open") || value.includes("needs-work") || value.includes("queued")) return "open"
  if (value.includes("insufficient") || value.includes("environment") || value.includes("unknown")) return "env"
  if (value.includes("match") || value.includes("allow") || value.includes("running") || value.includes("planning") || value.includes("profiling") || value.includes("investigating") || value.includes("concluding")) return "info"
  return "neutral"
}

export function pill(text, kind = statusKind(text)) {
  return h("span", { class: `pill pill--${kind}` }, text)
}

export function tile({ span = "4", label, value, meta, body, actions, inset = false }) {
  const className = ["tile", span === "6" ? "tile--half" : span === "8" ? "tile--wide" : span === "12" ? "tile--full" : "", inset ? "tile--inset" : ""].filter(Boolean).join(" ")
  // A state pill belongs in the head, beside the label it qualifies; any other value is the tile's figure.
  const badge = label !== undefined && value instanceof Element && value.classList.contains("pill")
  return h(
    "section",
    { class: className },
    label === undefined ? null : h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, label), badge ? value : null),
    value === undefined || badge ? null : h("div", { class: "tile-value" }, value),
    meta === undefined ? null : h("div", { class: "tile-meta" }, meta),
    body === undefined ? null : h("div", { class: "tile-body" }, body),
    actions === undefined ? null : h("div", { class: "tile-actions" }, actions),
  )
}

let collapsibleSequence = 0

/**
 * Turns an existing card into an accessible expandable/collapsible panel.
 * The card and all of its live controls stay mounted; collapsing only hides
 * the content wrapper, so typed values, scroll positions and event handlers
 * are preserved.
 */
export function makeCollapsible(node, { label = "panel", collapsed = false } = {}) {
  if (node.classList.contains("collapsible-panel")) return { node, content: node.querySelector(":scope > .collapsible-panel-content") }
  const head = [...node.children].find((child) => child.classList?.contains("tile-head"))
  if (head === undefined) throw new Error("a collapsible panel needs a direct tile-head")
  const id = `collapsible-panel-${++collapsibleSequence}`
  const content = h("div", { class: "collapsible-panel-content", id })
  for (const child of [...node.children]) if (child !== head) content.append(child)
  const icon = h("span", { class: "panel-toggle-icon", "aria-hidden": "true" }, "⌃")
  const text = h("span", { class: "panel-toggle-text" })
  const toggle = h("button", {
    type: "button",
    class: "panel-toggle",
    "aria-controls": id,
    onClick: () => setCollapsed(node.dataset.collapsed !== "true"),
  }, icon, text)
  head.append(toggle)
  node.append(content)
  node.classList.add("collapsible-panel")

  function setCollapsed(next) {
    node.dataset.collapsed = String(next)
    content.hidden = next
    toggle.setAttribute("aria-expanded", String(!next))
    toggle.setAttribute("aria-label", `${next ? "Expand" : "Collapse"} ${label}`)
    toggle.title = `${next ? "Expand" : "Collapse"} ${label}`
    text.textContent = next ? "Expand" : "Collapse"
  }

  setCollapsed(collapsed)
  return { node, content, toggle, setCollapsed }
}

/** Gathers nodes already on the page into one full-width tile, standing where the first of them stood. */
export function wrapTile(first, ...rest) {
  const wrapper = h("section", { class: "tile tile--full" })
  first.replaceWith(wrapper)
  wrapper.append(first, ...rest)
  return wrapper
}

/** A page's introduction: a heading row, or with `hero` the page's largest tile. */
export function pageIntro(kicker, title, description, actions, { hero = false } = {}) {
  return h(
    "section",
    { class: hero ? "page-intro tile tile--hero" : "page-intro span-all" },
    h("div", { class: "page-intro-copy" }, h("div", { class: "eyebrow" }, kicker), h("h2", {}, title), description === undefined ? null : h("p", {}, description)),
    actions === undefined ? null : h("div", { class: "page-intro-actions" }, actions),
  )
}

export function table(headers, rows, options = {}) {
  const head = h("thead", {}, h("tr", {}, headers.map((header) => h("th", { scope: "col" }, header))))
  const body = h(
    "tbody",
    {},
    rows.length === 0
      ? h("tr", {}, h("td", { colspan: headers.length, class: "muted" }, options.empty ?? "Nothing to show."))
      : rows.map((row) => h("tr", {}, row.map((cell) => h("td", {}, cell)))),
  )
  return h("div", { class: options.scroll === true ? "table-wrap table-wrap--scroll" : "table-wrap" }, h("table", {}, head, body))
}

export function codeBlock(text, label) {
  return h(
    "div",
    {},
    label === undefined ? null : h("div", { class: "code-head" }, h("span", { class: "tile-label" }, label)),
    h("pre", { class: "code" }, text ?? ""),
  )
}

export function logBlock(lines) {
  return h("pre", { class: "log", "aria-label": "Command output" }, (lines ?? []).join("\n"))
}

const TRACE_GROUPS = {
  All: /./,
  Planner: /\s(action|progress|plan|phase)\s/,
  Permission: /\s(permission|approval)\s/,
  Query: /\smcp-(spl|query|result)\s/,
  Analysis: /\s(analysis|verdict|record|detection)\s/,
}

/** How close to the end counts as "reading the latest lines", in pixels. */
const TAIL_SLACK = 28

/**
 * The live trace: a scrolling log with category chips.
 *
 * One instance lives for as long as its run is on screen, and `update` only
 * appends. That is the whole fix for the log that could not be scrolled: it
 * used to be rebuilt on every poll, which threw the reader back to the top and
 * reset the chosen filter once a second. Now the reader's place is kept; the
 * log follows new lines only while the reader is already at the end, and
 * otherwise offers a button to jump there.
 */
export function createTrace() {
  let all = []
  let filter = "All"
  let unseen = 0
  const log = h("div", { class: "log trace-log", role: "log", tabindex: "0", "aria-label": "Hunt trace" })
  const jump = h("button", { type: "button", class: "trace-jump", hidden: true, onClick: () => toEnd() })
  const chips = Object.keys(TRACE_GROUPS).map((name) =>
    h("button", { type: "button", class: "chip", "aria-pressed": String(name === "All"), onClick: () => select(name) }, name),
  )

  const atEnd = () => log.scrollHeight - log.scrollTop - log.clientHeight <= TAIL_SLACK
  const lineNode = (line) => h("div", { class: "log-line" }, line)

  function toEnd() {
    log.scrollTop = log.scrollHeight
    unseen = 0
    jump.hidden = true
  }

  function redraw() {
    const kept = all.filter((line) => TRACE_GROUPS[filter].test(line))
    replaceContent(
      log,
      kept.length === 0 ? h("div", { class: "log-line muted" }, `No ${filter.toLowerCase()} events yet.`) : kept.map(lineNode),
    )
    toEnd()
  }

  function select(name) {
    filter = name
    for (const chip of chips) chip.setAttribute("aria-pressed", String(chip.textContent === name))
    redraw()
  }

  log.addEventListener("scroll", () => {
    if (atEnd()) {
      unseen = 0
      jump.hidden = true
    }
  })

  return {
    node: h(
      "div",
      { class: "trace" },
      h("div", { class: "trace-filters", role: "group", "aria-label": "Filter trace" }, chips),
      h("div", { class: "trace-frame" }, log, jump),
    ),
    /** `lines` is the whole trace so far; only what is new is added to the page. */
    update(lines) {
      const grown =
        all.length > 0 && lines.length >= all.length && lines[0] === all[0] && lines[all.length - 1] === all[all.length - 1]
      if (!grown) {
        const first = all.length === 0
        all = [...lines]
        redraw()
        if (first) window.requestAnimationFrame(toEnd)
        return
      }
      const added = lines.slice(all.length)
      if (added.length === 0) return
      all = [...lines]
      const fresh = added.filter((line) => TRACE_GROUPS[filter].test(line))
      if (fresh.length === 0) return
      const follow = atEnd()
      if (log.firstElementChild?.classList.contains("muted")) replaceContent(log)
      log.append(...fresh.map(lineNode))
      if (follow) {
        toEnd()
      } else {
        unseen += fresh.length
        jump.textContent = `↓ ${unseen} new`
        jump.hidden = false
      }
    },
  }
}

export function emptyState(title, text, action) {
  return h(
    "div",
    { class: "empty" },
    h("h3", {}, title),
    h("p", {}, text),
    action === undefined ? null : h("div", { class: "tile-actions" }, action),
  )
}

export function errorState(message, retry) {
  return h(
    "div",
    { class: "error" },
    h("h3", {}, "Request failed"),
    h("p", { class: "code" }, message),
    retry === undefined ? null : h("div", { class: "tile-actions" }, h("button", { onClick: retry }, "Retry")),
  )
}

export function loadingState(label = "Loading…") {
  return h("div", { class: "loading", role: "status" }, h("p", {}, label))
}

export function toast(message, kind = "info") {
  const node = document.getElementById("toast")
  if (!node) return
  node.textContent = message
  node.className = kind === "error" ? "toast toast--error" : "toast"
  node.hidden = false
  window.clearTimeout(toast.timer)
  toast.timer = window.setTimeout(() => {
    node.hidden = true
  }, kind === "error" ? 7000 : 4000)
}

// ── line parsers, one per command ───────────────────────────────────────────

export function parseProgram(lines) {
  const result = { store: "", gapsSummary: "", gaps: [], metrics: {}, findings: [], report: "", caveats: [] }
  for (const line of lines) {
    const [key, rest] = splitLine(line)
    if (key === "store") {
      result.store = rest
    } else if (key === "gaps") {
      result.gapsSummary = rest
    } else if (key === "gap") {
      const match = /^(\S+)\s+\[([^\]]+)\]\s+(\S+)\s+×(\d+)\s+—\s+(.*?)(?:\s+\(remedy: (.*)\))?$/.exec(rest)
      if (match !== null) {
        result.gaps.push({ id: match[1], kind: match[2], status: match[3], occurrences: Number(match[4]), detail: match[5], remedy: match[6] ?? "" })
      }
    } else if (key === "metrics") {
      const hunts = /hunts\s+(\d+)/.exec(rest)
      const supported = /supported\s+(\d+)/.exec(rest)
      const refuted = /refuted\s+(\d+)/.exec(rest)
      const inconclusive = /inconclusive\s+(\d+)/.exec(rest)
      const env = /insufficient-environment\s+(\d+)/.exec(rest)
      const candidates = /candidates\s+(\d+)/.exec(rest)
      const limited = /environment-limited\s+(\d+)%/.exec(rest)
      result.metrics = {
        hunts: Number(hunts?.[1] ?? 0),
        supported: Number(supported?.[1] ?? 0),
        refuted: Number(refuted?.[1] ?? 0),
        inconclusive: Number(inconclusive?.[1] ?? 0),
        insufficient: Number(env?.[1] ?? 0),
        candidates: Number(candidates?.[1] ?? 0),
        environmentLimited: Number(limited?.[1] ?? 0),
      }
    } else if (key === "finding") {
      result.findings.push(rest)
    } else if (key === "report") {
      result.report = rest
    } else if (key === "caveat") {
      result.caveats.push(rest)
    }
  }
  return result
}

export function parseDataAll(lines) {
  const result = { indexes: [], sourcetypes: [], models: [], source: "", summary: "", warnings: [], errors: [] }
  for (const line of lines) {
    const [key, rest] = splitLine(line)
    if (key === "index") {
      const [name, ...kvText] = rest.split(/\s+/)
      result.indexes.push({ name, ...parseKv(kvText.join(" ")) })
    } else if (key === "sourcetype") {
      const [name, ...kvText] = rest.split(/\s+/)
      result.sourcetypes.push({ name, ...parseKv(kvText.join(" ")) })
    } else if (key === "datamodel") {
      const [name, ...kvText] = rest.split(/\s+/)
      result.models.push({ name, ...parseKv(kvText.join(" ")) })
    } else if (key === "datamodel-src") {
      result.source = rest
    } else if (key === "summary") {
      result.summary = rest
    } else if (key === "warning") {
      result.warnings.push(rest)
    } else if (key === "error" || key === "cannot") {
      result.errors.push(`${key} ${rest}`)
    }
  }
  return result
}

export function parseCollect(lines) {
  const result = { matches: [], notFound: "", summary: "", errors: [] }
  for (const line of lines) {
    const [key, rest] = splitLine(line)
    if (key === "match") result.matches.push(parseKv(rest))
    else if (key === "not-found") result.notFound = rest
    else if (key === "summary") result.summary = rest
    else if (key === "error" || key === "cannot") result.errors.push(`${key} ${rest}`)
  }
  return result
}

export function parseBaseline(lines) {
  const result = { profile: "", offers: [], baseline: "", guard: "", spl: "", outliers: [], ambiguous: "", warnings: [] }
  for (const line of lines) {
    const [key, rest] = splitLine(line)
    if (key === "profile") result.profile = rest
    else if (key === "offer") {
      const match = /^(\S+)\s+(\d+)%\s+(usable|excluded)\s+—\s+(.*)$/.exec(rest)
      if (match !== null) result.offers.push({ name: match[1], coverage: Number(match[2]), usable: match[3] === "usable", reason: match[4] })
    } else if (key === "baseline") result.baseline = rest
    else if (key === "guard") result.guard = rest
    else if (key === "spl") result.spl = rest
    else if (key === "outlier") {
      const match = /^(\S+)\s+—\s+exclusive\s+(\d+)\/(\d+)\s+\((\d+)%\),\s+(\d+)\s+event\(s\):\s+(.*)$/.exec(rest)
      if (match !== null) result.outliers.push({ entity: match[1], exclusive: Number(match[2]), distinct: Number(match[3]), share: Number(match[4]), events: Number(match[5]), reason: match[6] })
    } else if (key === "ambiguous") result.ambiguous = rest
    else if (key === "warning") result.warnings.push(rest)
  }
  return result
}

export function parseHunt(lines) {
  const result = {}
  for (const line of lines) {
    const [key, rest] = splitLine(line)
    if (key === "cannot") {
      const [word, ...tail] = rest.split(/\s+/)
      result[`cannot ${word}`] = tail.join(" ")
    } else {
      result[key] = rest
    }
  }
  return result
}
