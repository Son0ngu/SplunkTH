import { get } from "./api.js"
import { h, loadingState, errorState, replaceContent, toast } from "./ui.js"
import {
  baseline,
  data,
  decisions,
  hunts,
  notFound,
  overview,
  program,
  proposal,
  proposals,
  status,
} from "./views.js"

const ROUTES = [
  { route: "overview", title: "Overview", href: "#/overview", view: overview },
  { route: "hunts", title: "Hunts", href: "#/hunts", view: hunts },
  { route: "decisions", title: "Decisions", href: "#/decisions", view: decisions },
  { route: "proposals", title: "Proposals", href: "#/proposals", view: proposals },
  { route: "program", title: "Program", href: "#/program", view: program },
  { route: "data", title: "Data", href: "#/data", view: data },
  { route: "baseline", title: "Baseline", href: "#/baseline", view: baseline },
  { route: "status", title: "Status", href: "#/status", view: status },
]

const app = document.getElementById("app")
const titleNode = document.getElementById("page-title")
const rail = document.getElementById("rail")
const menu = document.getElementById("menu")
const palette = document.getElementById("palette")
const paletteInput = document.getElementById("palette-input")
const paletteList = document.getElementById("palette-list")
const envPill = document.getElementById("env-pill")
const consoleStateText = document.getElementById("console-state-text")
const themeButton = document.getElementById("theme")
let renderGeneration = 0

function parseHash() {
  const raw = window.location.hash.replace(/^#\/?/, "")
  const [path, query = ""] = raw.split("?")
  const segments = path.split("/").filter((entry) => entry !== "")
  return { route: segments[0] ?? "overview", segments, params: new URLSearchParams(query) }
}

function setActive(route) {
  for (const link of document.querySelectorAll("[data-route]")) {
    const active = link.getAttribute("data-route") === route
    if (active) link.setAttribute("aria-current", "page")
    else link.removeAttribute("aria-current")
  }
}

async function render() {
  const generation = ++renderGeneration
  const { route, segments, params } = parseHash()
  const known = ROUTES.find((entry) => entry.route === route)
  setActive(route)
  titleNode.textContent = known?.title ?? "Not found"
  replaceContent(app, loadingState())
  try {
    let nodes
    if (route === "proposal") {
      nodes = await proposal(params.get("name") ?? "")
    } else if (known === undefined) {
      nodes = notFound()
    } else {
      nodes = await known.view(segments, params)
    }
    if (generation !== renderGeneration) return
    replaceContent(app, ...(Array.isArray(nodes) ? nodes.flat(Infinity) : [nodes]))
    window.scrollTo({ top: 0 })
  } catch (error) {
    if (generation !== renderGeneration) return
    replaceContent(app, errorState(error.message, () => void render()))
    toast(error.message, "error")
  }
}

async function loadEnvironment() {
  try {
    const payload = await get("/api/status")
    const data = payload.data ?? {}
    const ready = data.ready === true
    if (typeof data.version === "string") document.getElementById("app-version").textContent = `v${data.version} · private loopback`
    const label = ready
      ? "LIVE · READY"
      : data.evidence === "unreachable"
        ? "MCP UNREACHABLE"
        : data.evidence === "ready" && data.model === "not-configured"
          ? "MODEL REQUIRED"
          : "SETUP REQUIRED"
    envPill.textContent = label
    envPill.className = ready ? "pill pill--supported" : data.evidence === "unreachable" ? "pill pill--refuted" : "pill pill--open"
    consoleStateText.textContent = ready ? "Runtime ready" : "Runtime attention"
  } catch {
    envPill.textContent = "OFFLINE"
    envPill.className = "pill pill--refuted"
    consoleStateText.textContent = "API offline"
  }
}

function setTheme(theme) {
  document.documentElement.dataset.theme = theme
  themeButton.textContent = theme === "dark" ? "◐" : "◑"
  themeButton.setAttribute("aria-label", theme === "dark" ? "Switch to light theme" : "Switch to dark theme")
  try {
    localStorage.setItem("splunkth.theme", theme)
  } catch {
    // private windows may refuse storage
  }
}

function initTheme() {
  let theme = "dark"
  try {
    theme = localStorage.getItem("splunkth.theme") === "light" ? "light" : "dark"
  } catch {
    // keep dark
  }
  setTheme(theme)
}

function buildPalette() {
  replaceContent(
    paletteList,
    ...ROUTES.map((entry) =>
      h("a", { href: entry.href, onClick: () => palette.close() }, entry.title),
    ),
  )
}

function filterPalette(value) {
  const needle = value.trim().toLowerCase()
  for (const link of paletteList.querySelectorAll("a")) {
    link.hidden = needle !== "" && !link.textContent.toLowerCase().includes(needle)
  }
}

function openPalette() {
  if (!palette.open) palette.showModal()
  paletteInput.value = ""
  filterPalette("")
  paletteInput.focus()
}

// Tapping the dimmed page (the scrim sits on .main) closes the drawer.
document.querySelector(".main").addEventListener("click", (event) => {
  if (rail.classList.contains("rail--open") && !menu.contains(event.target)) {
    rail.classList.remove("rail--open")
    menu.setAttribute("aria-expanded", "false")
  }
})
menu.addEventListener("click", () => {
  const open = rail.classList.toggle("rail--open")
  menu.setAttribute("aria-expanded", String(open))
})
for (const link of document.querySelectorAll("[data-route]")) {
  link.addEventListener("click", () => {
    rail.classList.remove("rail--open")
    menu.setAttribute("aria-expanded", "false")
  })
}

themeButton.addEventListener("click", () => {
  setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark")
})
document.getElementById("palette-open").addEventListener("click", openPalette)
paletteInput.addEventListener("input", () => filterPalette(paletteInput.value))
paletteInput.addEventListener("keydown", (event) => {
  if (event.key === "Enter") {
    const first = [...paletteList.querySelectorAll("a")].find((link) => !link.hidden)
    if (first !== undefined) {
      event.preventDefault()
      first.click()
    }
  }
})
window.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && rail.classList.contains("rail--open")) {
    rail.classList.remove("rail--open")
    menu.setAttribute("aria-expanded", "false")
    menu.focus()
  }
  if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
    event.preventDefault()
    openPalette()
  }
})
window.addEventListener("hashchange", () => void render())

initTheme()
buildPalette()
void loadEnvironment()
void render()
