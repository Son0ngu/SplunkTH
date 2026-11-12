/**
 * A 3D node graph on a 2D canvas: drawing and input. The mathematics lives in
 * graph3d-core.js.
 *
 * WHY IT DOES NOT LAG
 *
 * Nothing here runs on a timer. A frame is drawn only when something changed:
 * the layout is still settling, the camera is moving, the pointer did
 * something, or new data arrived. Once the layout reports it has settled, the
 * canvas costs nothing until the next change. Frames also stop while the
 * canvas is scrolled out of view or the tab is hidden. The graph itself is
 * bounded by the server (it caps the entity nodes), so the quadratic layout
 * and the per-frame draw stay well inside a frame.
 */

import {
  bounds,
  createCamera,
  createLayout,
  fitDistance,
  orbit,
  pan,
  pick,
  project,
  stepLayout,
  syncLayout,
  zoom,
} from "./graph3d-core.js"

const BASE_RADIUS = { run: 13, hypothesis: 10.5, query: 9.5, telemetry: 10.5, entity: 6, analysis: 9.5 }
const LABEL_RANK = { run: 0, hypothesis: 1, query: 2, telemetry: 3, analysis: 4, entity: 5 }
const MAX_LABELS = 46
const PULSE_MS = 1600
const TWEEN_MS = 380
const CLICK_SLOP = 4

/** CSS custom properties the graph is drawn with, read again when the theme changes. */
const PALETTE_VARIABLES = {
  run: "--graph-run",
  hypothesis: "--graph-hypothesis",
  query: "--graph-query",
  telemetry: "--graph-telemetry",
  entity: "--graph-entity",
  outlier: "--graph-outlier",
  drilled: "--graph-drilled",
  analysis: "--graph-analysis",
  edge: "--graph-edge",
  edgeStrong: "--graph-edge-strong",
  label: "--text-primary",
  labelMuted: "--text-secondary",
  backdrop: "--surface-inset",
  accent: "--accent",
  ok: "--status-supported",
  bad: "--status-refuted",
  wait: "--status-open",
  info: "--status-info",
  idle: "--status-env",
}

/** How each kind of relation is stroked. Drawn in this order, one path per kind. */
const EDGE_STYLES = [
  ["next", { color: "edge", width: 1, alpha: 0.5, dash: [3, 5] }],
  ["investigates", { color: "edge", width: 1.1, alpha: 0.75, dash: [] }],
  ["tests", { color: "edge", width: 1.1, alpha: 0.75, dash: [] }],
  ["searches", { color: "telemetry", width: 1.1, alpha: 0.5, dash: [] }],
  ["surfaced", { color: "edge", width: 0.9, alpha: 0.6, dash: [] }],
  ["assessed", { color: "analysis", width: 1.1, alpha: 0.6, dash: [] }],
  ["drills", { color: "drilled", width: 1.6, alpha: 0.9, dash: [] }],
]

const STATE_COLOR = {
  ok: "ok",
  supported: "ok",
  supporting: "ok",
  pending: "info",
  waiting: "wait",
  error: "bad",
  denied: "bad",
  failed: "bad",
  refuted: "bad",
  refuting: "bad",
  cancelled: "idle",
  neutral: "idle",
  inconclusive: "wait",
}

export function createGraph3d({ onSelect = () => {} } = {}) {
  const canvas = document.createElement("canvas")
  canvas.className = "graph-canvas"
  canvas.tabIndex = 0
  canvas.setAttribute("role", "application")
  canvas.setAttribute(
    "aria-label",
    "Hunt graph. Drag to rotate, shift-drag to pan, scroll to zoom after clicking the graph. Arrow keys rotate, plus and minus zoom, F fits the view. Every node is also listed in the Jump to node menu.",
  )
  const context = canvas.getContext("2d")
  const reducedMotion = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches === true

  const layout = createLayout()
  const camera = createCamera()
  const viewport = { width: 300, height: 150 }
  let pixelRatio = 1
  let graph = { nodes: [], edges: [] }
  let nodeById = new Map()
  let neighbours = new Map()
  let hiddenKinds = new Set()
  let showLabels = true
  let autoRotate = false
  let selectedId
  let hoveredId
  let drawn = []
  let palette = readPalette()
  let font = `600 11px ${getComputedStyle(document.body).fontFamily}`

  let frameHandle = 0
  let lastFrameAt = 0
  let frames = 0
  let onScreen = true
  let destroyed = false
  /** Until the user moves the camera it follows the graph as it grows. */
  let following = true
  let tween
  let knownSequence = -1
  const births = new Map()

  // ── data ───────────────────────────────────────────────────────────────
  function setGraph(next) {
    const firstLoad = knownSequence < 0
    const now = performance.now()
    for (const node of next.nodes) {
      if (!firstLoad && node.sequence > knownSequence && !reducedMotion) births.set(node.id, now)
    }
    knownSequence = Math.max(knownSequence, 0, ...next.nodes.map((node) => node.sequence))
    graph = next
    nodeById = new Map(next.nodes.map((node) => [node.id, node]))
    neighbours = new Map(next.nodes.map((node) => [node.id, new Set()]))
    for (const edge of next.edges) {
      neighbours.get(edge.from)?.add(edge.to)
      neighbours.get(edge.to)?.add(edge.from)
    }
    for (const id of births.keys()) if (!nodeById.has(id)) births.delete(id)
    if (selectedId !== undefined && !nodeById.has(selectedId)) select(undefined)
    if (hoveredId !== undefined && !nodeById.has(hoveredId)) hoveredId = undefined
    syncLayout(layout, next)
    if (firstLoad) {
      // Settle before the first paint so the graph does not explode into view.
      stepLayout(layout, next, 220)
      frameCamera(false)
    }
    invalidate()
  }

  function reset() {
    layout.points.clear()
    layout.alpha = 0
    births.clear()
    knownSequence = -1
    following = true
    tween = undefined
    selectedId = undefined
    hoveredId = undefined
    graph = { nodes: [], edges: [] }
    nodeById = new Map()
    neighbours = new Map()
    Object.assign(camera, createCamera())
    invalidate()
  }

  // ── frames ─────────────────────────────────────────────────────────────
  function invalidate() {
    if (destroyed || frameHandle !== 0 || !onScreen || document.hidden) return
    frameHandle = requestAnimationFrame(frame)
  }

  function frame(time) {
    frameHandle = 0
    if (destroyed || !canvas.isConnected) return
    const elapsed = lastFrameAt === 0 ? 16 : Math.min(64, time - lastFrameAt)
    lastFrameAt = time

    // Settling takes the same wall-clock time whatever the frame rate: a
    // throttled or slow tab runs more layout steps per frame, and so draws
    // fewer frames, instead of animating for longer.
    const moving = stepLayout(layout, graph, Math.max(1, Math.min(6, Math.round(elapsed / 8))))
    let again = moving
    if (tween !== undefined) {
      const progress = Math.min(1, (time - tween.startedAt) / TWEEN_MS)
      const eased = 1 - (1 - progress) ** 3
      for (const key of ["tx", "ty", "tz", "distance"]) camera[key] = tween.from[key] + (tween.to[key] - tween.from[key]) * eased
      if (progress >= 1) tween = undefined
      else again = true
    } else if (following && moving) {
      // Ease toward the framing of the settling graph instead of jumping to it.
      const target = framing()
      for (const key of ["tx", "ty", "tz", "distance"]) camera[key] += (target[key] - camera[key]) * 0.12
    }
    if (autoRotate && dragging === undefined) {
      camera.yaw += elapsed * 0.00022
      again = true
    }
    for (const [id, bornAt] of births) {
      if (time - bornAt > PULSE_MS) births.delete(id)
      else again = true
    }

    draw(time)
    frames += 1
    canvas.dataset.frames = String(frames)
    if (again) invalidate()
    else lastFrameAt = 0
  }

  function framing() {
    const box = bounds(layout)
    return { tx: box.x, ty: box.y, tz: box.z, distance: fitDistance(box.radius, viewport) }
  }

  function frameCamera(animated) {
    const target = framing()
    if (!animated || reducedMotion) {
      Object.assign(camera, target)
      tween = undefined
    } else {
      tween = { from: { ...camera }, to: target, startedAt: performance.now() }
    }
    invalidate()
  }

  // ── drawing ────────────────────────────────────────────────────────────
  function draw(time) {
    const { width, height } = viewport
    context.setTransform(pixelRatio, 0, 0, pixelRatio, 0, 0)
    context.clearRect(0, 0, width, height)

    const items = new Map()
    let near = Infinity
    let far = -Infinity
    for (const node of graph.nodes) {
      if (hiddenKinds.has(node.kind)) continue
      const point = layout.points.get(node.id)
      if (point === undefined) continue
      const projected = project(point, camera, viewport)
      if (projected === null) continue
      const radius = Math.max(2.5, Math.min(30, (BASE_RADIUS[node.kind] ?? 7) * (0.62 + 0.6 * node.weight) * projected.scale))
      items.set(node.id, { id: node.id, node, x: projected.x, y: projected.y, scale: projected.scale, depth: projected.depth, radius })
      near = Math.min(near, projected.depth)
      far = Math.max(far, projected.depth)
    }
    const span = Math.max(1, far - near)
    const focusId = selectedId ?? hoveredId
    const focusSet = focusId === undefined ? undefined : neighbours.get(focusId)
    const fade = (item) => {
      const fog = 1 - 0.55 * ((item.depth - near) / span)
      if (focusSet === undefined || item.id === focusId || focusSet.has(item.id)) return fog
      return fog * 0.28
    }

    // Edges first, batched by look so the canvas state changes a handful of times.
    const strong = []
    context.lineCap = "round"
    for (const [kind, style] of EDGE_STYLES) {
      context.beginPath()
      let any = false
      for (const edge of graph.edges) {
        if (edge.kind !== kind) continue
        const from = items.get(edge.from)
        const to = items.get(edge.to)
        if (from === undefined || to === undefined) continue
        if (focusId !== undefined && (edge.from === focusId || edge.to === focusId)) {
          strong.push({ edge, from, to })
          continue
        }
        context.moveTo(from.x, from.y)
        context.lineTo(to.x, to.y)
        any = true
      }
      if (!any) continue
      context.setLineDash(style.dash)
      context.lineWidth = style.width
      context.strokeStyle = palette[style.color]
      context.globalAlpha = focusId === undefined ? style.alpha : style.alpha * 0.35
      context.stroke()
    }
    context.setLineDash([])
    context.globalAlpha = 1
    for (const { edge, from, to } of strong) {
      context.beginPath()
      context.moveTo(from.x, from.y)
      context.lineTo(to.x, to.y)
      context.lineWidth = 1.8
      context.strokeStyle = edge.kind === "drills" ? palette.drilled : palette.edgeStrong
      context.stroke()
      arrowHead(from, to)
    }

    // Nodes, far to near, so nearer ones cover farther ones.
    const ordered = [...items.values()].sort((left, right) => right.depth - left.depth)
    for (const item of ordered) {
      const alpha = fade(item)
      context.globalAlpha = alpha
      context.fillStyle = fillOf(item.node)
      shape(item.node.kind, item.x, item.y, item.radius)
      context.fill()
      const ring = ringOf(item.node)
      if (ring !== undefined) {
        context.lineWidth = Math.max(1.4, item.radius * 0.22)
        context.strokeStyle = ring
        context.stroke()
      }
      const bornAt = births.get(item.id)
      if (bornAt !== undefined) {
        const progress = Math.min(1, (time - bornAt) / PULSE_MS)
        context.globalAlpha = alpha * (1 - progress)
        context.beginPath()
        context.arc(item.x, item.y, item.radius + 4 + 20 * progress, 0, Math.PI * 2)
        context.lineWidth = 1.5
        context.strokeStyle = palette.accent
        context.stroke()
      }
    }
    context.globalAlpha = 1
    for (const id of [hoveredId, selectedId]) {
      const item = id === undefined ? undefined : items.get(id)
      if (item === undefined) continue
      context.beginPath()
      context.arc(item.x, item.y, item.radius + (id === selectedId ? 6 : 4), 0, Math.PI * 2)
      context.lineWidth = id === selectedId ? 2 : 1.2
      context.strokeStyle = palette.accent
      context.stroke()
    }

    if (showLabels) drawLabels(ordered, focusId, focusSet, fade)
    drawn = ordered
    canvas.dataset.nodes = String(ordered.length)
  }

  function arrowHead(from, to) {
    const dx = to.x - from.x
    const dy = to.y - from.y
    const length = Math.hypot(dx, dy)
    if (length < to.radius + 14) return
    const ux = dx / length
    const uy = dy / length
    const tipX = to.x - ux * (to.radius + 3)
    const tipY = to.y - uy * (to.radius + 3)
    context.beginPath()
    context.moveTo(tipX, tipY)
    context.lineTo(tipX - ux * 8 - uy * 4, tipY - uy * 8 + ux * 4)
    context.lineTo(tipX - ux * 8 + uy * 4, tipY - uy * 8 - ux * 4)
    context.closePath()
    context.fillStyle = context.strokeStyle
    context.fill()
  }

  /** One outline per kind, so kinds differ by shape and not by colour alone. */
  function shape(kind, x, y, radius) {
    context.beginPath()
    if (kind === "hypothesis") {
      polygon(x, y, radius * 1.18, 4, Math.PI / 2)
    } else if (kind === "telemetry") {
      polygon(x, y, radius * 1.1, 6, 0)
    } else if (kind === "analysis") {
      polygon(x, y, radius * 1.25, 3, -Math.PI / 2)
    } else if (kind === "query") {
      const side = radius * 1.7
      if (typeof context.roundRect === "function") context.roundRect(x - side / 2, y - side / 2, side, side, radius * 0.38)
      else context.rect(x - side / 2, y - side / 2, side, side)
    } else {
      context.arc(x, y, radius, 0, Math.PI * 2)
    }
  }

  function polygon(x, y, radius, sides, rotation) {
    for (let index = 0; index < sides; index += 1) {
      const angle = rotation + (index * Math.PI * 2) / sides
      const px = x + radius * Math.cos(angle)
      const py = y + radius * Math.sin(angle)
      if (index === 0) context.moveTo(px, py)
      else context.lineTo(px, py)
    }
    context.closePath()
  }

  function fillOf(node) {
    if (node.kind === "entity") return palette[node.state === "drilled" ? "drilled" : node.state === "outlier" ? "outlier" : "entity"]
    // A finding keeps its semantic purple even when its stance is neutral.
    // State belongs on the ring; using the neutral grey as the fill made a
    // triangular finding look like an entity in a dense cluster.
    if (node.kind === "analysis") return palette.analysis
    return palette[node.kind] ?? palette.entity
  }

  function ringOf(node) {
    if (node.kind === "query" || node.kind === "run" || node.kind === "analysis") return palette[STATE_COLOR[node.state] ?? "info"]
    return undefined
  }

  function drawLabels(ordered, focusId, focusSet, fade) {
    const candidates = []
    for (const item of ordered) {
      const focused = item.id === focusId || item.id === selectedId || item.id === hoveredId
      const related = focusSet?.has(item.id) === true
      const notable = item.node.kind !== "entity" || item.node.state !== "seen" || item.scale > 1.05
      if (!focused && !related && !notable) continue
      if (!focused && !related && item.radius < 3.4) continue
      candidates.push({ item, priority: focused ? -2 : related ? -1 : LABEL_RANK[item.node.kind] ?? 9 })
    }
    candidates.sort((left, right) => left.priority - right.priority || left.item.depth - right.item.depth)
    context.font = font
    context.textAlign = "center"
    context.textBaseline = "top"
    context.lineJoin = "round"
    const taken = []
    let count = 0
    for (const { item, priority } of candidates) {
      if (count >= MAX_LABELS) break
      const text = item.node.label
      const textWidth = context.measureText(text).width
      const box = { left: item.x - textWidth / 2 - 3, right: item.x + textWidth / 2 + 3, top: item.y + item.radius + 4, bottom: item.y + item.radius + 19 }
      if (priority >= 0 && taken.some((other) => box.left < other.right && box.right > other.left && box.top < other.bottom && box.bottom > other.top)) continue
      taken.push(box)
      count += 1
      context.globalAlpha = priority < 0 ? 1 : Math.max(0.55, fade(item))
      context.lineWidth = 3
      context.strokeStyle = palette.backdrop
      context.strokeText(text, item.x, box.top)
      context.fillStyle = priority < 0 ? palette.label : palette.labelMuted
      context.fillText(text, item.x, box.top)
    }
    context.globalAlpha = 1
  }

  // ── selection and camera commands ──────────────────────────────────────
  function select(id, { focus = false } = {}) {
    selectedId = id !== undefined && nodeById.has(id) ? id : undefined
    onSelect(selectedId === undefined ? undefined : nodeById.get(selectedId))
    if (focus && selectedId !== undefined) {
      const point = layout.points.get(selectedId)
      if (point !== undefined) {
        following = false
        const to = { tx: point.x, ty: point.y, tz: point.z, distance: Math.min(camera.distance, 420) }
        if (reducedMotion) Object.assign(camera, to)
        else tween = { from: { ...camera }, to, startedAt: performance.now() }
      }
    }
    invalidate()
  }

  function fit() {
    following = true
    frameCamera(true)
  }

  function userMoved() {
    following = false
    tween = undefined
  }

  // ── pointer, wheel, keyboard ───────────────────────────────────────────
  const pointers = new Map()
  let dragging
  let pinch

  function local(event) {
    const box = canvas.getBoundingClientRect()
    return { x: event.clientX - box.left, y: event.clientY - box.top }
  }

  canvas.addEventListener("pointerdown", (event) => {
    canvas.focus({ preventScroll: true })
    canvas.setPointerCapture(event.pointerId)
    pointers.set(event.pointerId, { x: event.clientX, y: event.clientY })
    if (pointers.size === 2) {
      const [a, b] = [...pointers.values()]
      pinch = { distance: Math.hypot(a.x - b.x, a.y - b.y), x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 }
      dragging = undefined
      return
    }
    dragging = {
      x: event.clientX,
      y: event.clientY,
      travelled: 0,
      pan: event.shiftKey || event.button === 1 || event.button === 2,
    }
    canvas.style.cursor = "grabbing"
  })

  canvas.addEventListener("pointermove", (event) => {
    if (pointers.has(event.pointerId)) pointers.set(event.pointerId, { x: event.clientX, y: event.clientY })
    if (pinch !== undefined && pointers.size === 2) {
      const [a, b] = [...pointers.values()]
      const distance = Math.hypot(a.x - b.x, a.y - b.y)
      const x = (a.x + b.x) / 2
      const y = (a.y + b.y) / 2
      userMoved()
      if (distance > 0) zoom(camera, pinch.distance / distance)
      pan(camera, x - pinch.x, y - pinch.y, viewport)
      pinch = { distance, x, y }
      invalidate()
      return
    }
    if (dragging !== undefined) {
      const dx = event.clientX - dragging.x
      const dy = event.clientY - dragging.y
      dragging.travelled += Math.abs(dx) + Math.abs(dy)
      dragging.x = event.clientX
      dragging.y = event.clientY
      if (dragging.travelled > CLICK_SLOP) {
        userMoved()
        if (dragging.pan) pan(camera, dx, dy, viewport)
        else orbit(camera, dx, dy)
        invalidate()
      }
      return
    }
    const at = local(event)
    const id = pick(drawn, at.x, at.y)
    canvas.style.cursor = id === undefined ? "grab" : "pointer"
    if (id !== hoveredId) {
      hoveredId = id
      invalidate()
    }
  })

  function release(event) {
    pointers.delete(event.pointerId)
    if (pointers.size < 2) pinch = undefined
    const drag = dragging
    dragging = undefined
    canvas.style.cursor = hoveredId === undefined ? "grab" : "pointer"
    if (drag === undefined || event.type !== "pointerup") return
    if (drag.travelled <= CLICK_SLOP && !drag.pan) {
      const at = local(event)
      select(pick(drawn, at.x, at.y))
    }
  }
  canvas.addEventListener("pointerup", release)
  canvas.addEventListener("pointercancel", release)
  canvas.addEventListener("pointerleave", () => {
    if (dragging === undefined && hoveredId !== undefined) {
      hoveredId = undefined
      invalidate()
    }
  })
  canvas.addEventListener("contextmenu", (event) => event.preventDefault())
  canvas.addEventListener("dblclick", (event) => {
    const at = local(event)
    const id = pick(drawn, at.x, at.y)
    if (id === undefined) fit()
    else select(id, { focus: true })
  })

  // The wheel zooms only once the graph has focus (after a click or a Tab), or
  // with Ctrl held. Otherwise it scrolls the page as it does everywhere else:
  // a graph that swallows the wheel as the pointer passes over it traps the
  // reader halfway down the page.
  canvas.addEventListener(
    "wheel",
    (event) => {
      if (document.activeElement !== canvas && !event.ctrlKey) return
      event.preventDefault()
      userMoved()
      zoom(camera, Math.exp(Math.max(-120, Math.min(120, event.deltaY)) * 0.0016))
      invalidate()
    },
    { passive: false },
  )

  canvas.addEventListener("keydown", (event) => {
    const step = event.shiftKey ? 60 : 24
    if (event.key === "ArrowLeft") orbit(camera, -step, 0)
    else if (event.key === "ArrowRight") orbit(camera, step, 0)
    else if (event.key === "ArrowUp") orbit(camera, 0, -step)
    else if (event.key === "ArrowDown") orbit(camera, 0, step)
    else if (event.key === "+" || event.key === "=") zoom(camera, 0.85)
    else if (event.key === "-" || event.key === "_") zoom(camera, 1.18)
    else if (event.key === "f" || event.key === "F") {
      event.preventDefault()
      fit()
      return
    } else if (event.key === "Escape") {
      select(undefined)
      return
    } else return
    event.preventDefault()
    userMoved()
    invalidate()
  })

  // ── size, visibility, theme ────────────────────────────────────────────
  function resize() {
    const box = canvas.getBoundingClientRect()
    if (box.width < 2 || box.height < 2) return
    pixelRatio = Math.min(window.devicePixelRatio || 1, 2)
    viewport.width = box.width
    viewport.height = box.height
    const width = Math.round(box.width * pixelRatio)
    const height = Math.round(box.height * pixelRatio)
    if (canvas.width !== width || canvas.height !== height) {
      canvas.width = width
      canvas.height = height
    }
    if (following) Object.assign(camera, framing())
    invalidate()
  }

  const resizeObserver = new ResizeObserver(resize)
  resizeObserver.observe(canvas)
  const intersectionObserver = new IntersectionObserver((entries) => {
    onScreen = entries.some((entry) => entry.isIntersecting)
    if (onScreen) invalidate()
  })
  intersectionObserver.observe(canvas)
  const onVisibility = () => {
    if (!document.hidden) invalidate()
  }
  document.addEventListener("visibilitychange", onVisibility)
  const themeObserver = new MutationObserver(() => {
    palette = readPalette()
    font = `600 11px ${getComputedStyle(document.body).fontFamily}`
    invalidate()
  })
  themeObserver.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] })

  function destroy() {
    destroyed = true
    cancelAnimationFrame(frameHandle)
    resizeObserver.disconnect()
    intersectionObserver.disconnect()
    themeObserver.disconnect()
    document.removeEventListener("visibilitychange", onVisibility)
  }

  canvas.style.cursor = "grab"

  return {
    element: canvas,
    setGraph,
    reset,
    select,
    fit,
    destroy,
    zoomBy(factor) {
      userMoved()
      zoom(camera, factor)
      invalidate()
    },
    setHiddenKinds(kinds) {
      hiddenKinds = new Set(kinds)
      if (selectedId !== undefined && hiddenKinds.has(nodeById.get(selectedId)?.kind)) select(undefined)
      invalidate()
    },
    setLabels(visible) {
      showLabels = visible
      invalidate()
    },
    setAutoRotate(enabled) {
      autoRotate = enabled && !reducedMotion
      invalidate()
      return autoRotate
    },
    get selectedId() {
      return selectedId
    },
  }
}

function readPalette() {
  const style = getComputedStyle(document.documentElement)
  const palette = {}
  for (const [name, variable] of Object.entries(PALETTE_VARIABLES)) {
    palette[name] = style.getPropertyValue(variable).trim() || "#8ba39c"
  }
  return palette
}
