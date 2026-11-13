import { can, get, loadSession, login, logout } from "./api.js"
import { h, loadingState, errorState, replaceContent, toast } from "./ui.js"
import {
  access,
  baseline,
  data,
  decisions,
  hunts,
  knownBenign,
  notFound,
  observables,
  vocabulary,
  overview,
  program,
  profile,
  proposal,
  proposals,
  status,
} from "./views.js"

const ROUTES = [
  { route: "overview", title: "Overview", href: "#/overview", view: overview },
  { route: "hunts", title: "Hunts", href: "#/hunts", view: hunts, capability: "hunt.read" },
  { route: "decisions", title: "Decisions", href: "#/decisions", view: decisions, capability: "data.unmask" },
  { route: "proposals", title: "Proposals", href: "#/proposals", view: proposals, capability: "hunt.read" },
  { route: "program", title: "Program", href: "#/program", view: program, capability: "hunt.read" },
  { route: "data", title: "Data", href: "#/data", view: data, capability: "data.read" },
  { route: "baseline", title: "Baseline", href: "#/baseline", view: baseline, capability: "hunt.start" },
  { route: "known-benign", title: "Known benign", href: "#/known-benign", view: knownBenign, capability: "hunt.read" },
  { route: "vocabulary", title: "Brief vocabulary", href: "#/vocabulary", view: vocabulary, capability: "hunt.read" },
  { route: "observables", title: "Exploit intel", href: "#/observables", view: observables, capability: "intel.read" },
  { route: "status", title: "Status", href: "#/status", view: status },
  { route: "profile", title: "Profile", href: "#/profile", view: profile },
  { route: "access", title: "Access", href: "#/access", view: access, capability: "admin.platform" },
]

const shell = document.getElementById("app-shell")
const loginScreen = document.getElementById("login-screen")
const loginForm = document.getElementById("login-form")
const loginError = document.getElementById("login-error")
const app = document.getElementById("app")
const titleNode = document.getElementById("page-title")
const rail = document.getElementById("rail")
const menu = document.getElementById("menu")
const palette = document.getElementById("palette")
const paletteInput = document.getElementById("palette-input")
const paletteList = document.getElementById("palette-list")
const consoleStateText = document.getElementById("console-state-text")
const themeButton = document.getElementById("theme")
const favicon = document.getElementById("app-favicon")
const accountMenu = document.getElementById("account-menu")
const accountTheme = document.getElementById("account-theme")
const accountSignout = document.getElementById("account-signout")
let renderGeneration = 0
let authenticated = false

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
  if (!authenticated) return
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
    } else if (known.capability !== undefined && !can(known.capability)) {
      nodes = errorState(`Not available for your role. This page requires ${known.capability}.`)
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
    consoleStateText.textContent = ready ? "Runtime ready" : "Runtime attention"
  } catch {
    consoleStateText.textContent = "API offline"
  }
}

const THEMES = ["dark", "light", "graphite"]
const THEME_ICONS = { dark: "◐", light: "◑", graphite: "●" }

function nextTheme() {
  const index = THEMES.indexOf(document.documentElement.dataset.theme ?? "dark")
  return THEMES[(index + 1) % THEMES.length]
}

function setTheme(theme) {
  document.documentElement.dataset.theme = theme
  favicon.href = `/icons/favicon-${theme}.svg`
  themeButton.textContent = THEME_ICONS[theme]
  accountTheme.querySelector("span").textContent = THEME_ICONS[theme]
  themeButton.setAttribute("aria-label", `Switch to ${nextTheme()} theme`)
  try {
    localStorage.setItem("splunkth.theme", theme)
  } catch {
    // private windows may refuse storage
  }
}

function initTheme() {
  let theme = "dark"
  try {
    const stored = localStorage.getItem("splunkth.theme")
    if (THEMES.includes(stored)) theme = stored
  } catch {
    // keep dark
  }
  setTheme(theme)
}

function buildPalette() {
  replaceContent(
    paletteList,
    ...ROUTES.filter((entry) => entry.capability === undefined || can(entry.capability)).map((entry) =>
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

function initials(name) {
  const words = String(name ?? "SOC").trim().split(/\s+/).filter(Boolean)
  return (words.length > 1 ? `${words[0][0]}${words.at(-1)[0]}` : words[0]?.slice(0, 2) ?? "SO").toUpperCase()
}

function fillAccount(session) {
  const user = session.user ?? {}
  const avatar = initials(user.displayName)
  document.getElementById("account-name").textContent = user.displayName ?? user.username ?? "SOC operator"
  document.getElementById("account-popover-name").textContent = user.displayName ?? user.username ?? "SOC operator"
  document.getElementById("account-username").textContent = user.username === undefined ? session.authMode : `@${user.username}`
  document.getElementById("account-role").textContent = Array.isArray(user.roles) && user.roles.length > 0 ? user.roles.join(", ") : "no role"
  document.getElementById("account-avatar").textContent = avatar
  document.getElementById("account-avatar-large").textContent = avatar
}

function showLogin(message = "") {
  authenticated = false
  shell.hidden = true
  loginScreen.hidden = false
  loginError.hidden = message === ""
  loginError.textContent = message
  document.getElementById("login-password").value = ""
  window.setTimeout(() => document.getElementById("login-username").focus(), 0)
}

async function showConsole(session) {
  authenticated = true
  fillAccount(session)
  loginScreen.hidden = true
  shell.hidden = false
  for (const route of ROUTES) {
    const allowed = route.capability === undefined || can(route.capability)
    for (const link of document.querySelectorAll(`[data-route="${route.route}"]`)) link.hidden = !allowed
  }
  buildPalette()
  await Promise.all([loadEnvironment(), render()])
}

async function boot() {
  try {
    const session = await loadSession()
    if (session?.authenticated === true) await showConsole(session)
    else showLogin()
  } catch (error) {
    showLogin(error.message)
  }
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
  setTheme(nextTheme())
})
accountTheme.addEventListener("click", () => {
  setTheme(nextTheme())
  accountMenu.removeAttribute("open")
})
accountSignout.addEventListener("click", async () => {
  accountSignout.disabled = true
  try {
    await logout()
  } catch {
    // A lost session is already signed out from the browser's point of view.
  } finally {
    accountSignout.disabled = false
    accountMenu.removeAttribute("open")
    showLogin()
  }
})
for (const link of document.querySelectorAll("[data-account-close]")) {
  link.addEventListener("click", () => accountMenu.removeAttribute("open"))
}
loginForm.addEventListener("submit", async (event) => {
  event.preventDefault()
  const submit = loginForm.querySelector("button[type=submit]")
  const data = new FormData(loginForm)
  submit.disabled = true
  submit.textContent = "Signing in…"
  loginError.hidden = true
  try {
    await showConsole(await login(String(data.get("username") ?? ""), String(data.get("password") ?? "")))
  } catch (error) {
    showLogin(error.message)
  } finally {
    submit.disabled = false
    submit.textContent = "Sign in"
  }
})
window.addEventListener("splunkth:auth-required", () => showLogin("Your session expired. Sign in again."))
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
void boot()
