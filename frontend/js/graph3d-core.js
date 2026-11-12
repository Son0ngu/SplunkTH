/**
 * The mathematics of the 3D graph, with no DOM in it: a force layout that
 * settles and then stops, an orbit camera, perspective projection and picking.
 * Kept free of the browser so `tests/frontend-graph3d.test.ts` can run it.
 *
 * Everything is deterministic. A node's starting place comes from its id, so
 * the same hunt always unfolds the same way and a reload does not reshuffle it.
 */

/** Distance an edge of each kind wants to be, in layout units. */
const REST_LENGTH = {
  investigates: 95,
  tests: 85,
  searches: 120,
  surfaced: 72,
  drills: 72,
  // Findings sit farther from the query than surfaced entities. This keeps
  // the two semantic layers visually distinct when a query has a dense fanout.
  assessed: 128,
  next: 105,
}
const DEFAULT_REST = 90
const REPULSION = 5200
const SPRING = 0.035
const CENTERING = 0.006
const DAMPING = 0.82
const MAX_SPEED = 26
/** Below this the layout is treated as settled and stops costing anything. */
export const ALPHA_MIN = 0.012
const ALPHA_DECAY = 0.985
const ALPHA_REHEAT = 0.55

/** A number in [0, 1) derived from a string: FNV-1a, then a final mix. */
export function seeded(text, salt = 0) {
  let hash = (2166136261 ^ salt) >>> 0
  for (let index = 0; index < text.length; index += 1) {
    hash ^= text.charCodeAt(index)
    hash = Math.imul(hash, 16777619) >>> 0
  }
  hash ^= hash >>> 15
  hash = Math.imul(hash, 2246822519) >>> 0
  hash ^= hash >>> 13
  return (hash >>> 0) / 4294967296
}

export function createLayout() {
  return { points: new Map(), alpha: 0 }
}

/**
 * Makes the layout hold exactly the graph's nodes. A node that is new starts
 * beside a neighbour that is already placed, so the picture grows where the
 * hunt grew and nothing that was settled jumps. Returns true when something
 * was added or removed.
 */
export function syncLayout(layout, graph) {
  const wanted = new Set(graph.nodes.map((node) => node.id))
  let changed = false
  for (const id of layout.points.keys()) {
    if (!wanted.has(id)) {
      layout.points.delete(id)
      changed = true
    }
  }
  const neighbours = new Map()
  for (const edge of graph.edges) {
    if (!neighbours.has(edge.from)) neighbours.set(edge.from, [])
    if (!neighbours.has(edge.to)) neighbours.set(edge.to, [])
    neighbours.get(edge.from).push(edge.to)
    neighbours.get(edge.to).push(edge.from)
  }
  for (const node of graph.nodes) {
    if (layout.points.has(node.id)) continue
    const anchor = (neighbours.get(node.id) ?? []).map((id) => layout.points.get(id)).find((point) => point !== undefined)
    const theta = seeded(node.id, 1) * Math.PI * 2
    const phi = Math.acos(2 * seeded(node.id, 2) - 1)
    const radius = anchor === undefined ? (layout.points.size === 0 ? 0 : 130) : 36
    layout.points.set(node.id, {
      x: (anchor?.x ?? 0) + radius * Math.sin(phi) * Math.cos(theta),
      y: (anchor?.y ?? 0) + radius * Math.cos(phi),
      z: (anchor?.z ?? 0) + radius * Math.sin(phi) * Math.sin(theta),
      vx: 0,
      vy: 0,
      vz: 0,
    })
    changed = true
  }
  if (changed) layout.alpha = Math.max(layout.alpha, ALPHA_REHEAT)
  return changed
}

/**
 * Advances the simulation. Returns true while it is still moving; once it
 * returns false the caller can stop asking for frames.
 */
export function stepLayout(layout, graph, iterations = 1) {
  if (layout.alpha < ALPHA_MIN) return false
  const ids = graph.nodes.map((node) => node.id).filter((id) => layout.points.has(id))
  const points = ids.map((id) => layout.points.get(id))
  const count = points.length
  const fx = new Float64Array(count)
  const fy = new Float64Array(count)
  const fz = new Float64Array(count)
  const indexOf = new Map(ids.map((id, index) => [id, index]))

  for (let iteration = 0; iteration < iterations && layout.alpha >= ALPHA_MIN; iteration += 1) {
    fx.fill(0)
    fy.fill(0)
    fz.fill(0)
    // Every pair repels. Quadratic, and at a few hundred nodes that is well
    // under a millisecond; the node count is capped where the graph is built.
    for (let a = 0; a < count; a += 1) {
      const pa = points[a]
      for (let b = a + 1; b < count; b += 1) {
        const pb = points[b]
        let dx = pa.x - pb.x
        let dy = pa.y - pb.y
        let dz = pa.z - pb.z
        let distanceSquared = dx * dx + dy * dy + dz * dz
        if (distanceSquared < 1) {
          // Two nodes on the same spot: push them apart along a fixed axis.
          dx = 1
          dy = 0.5
          dz = 0.25
          distanceSquared = 1.3125
        }
        const distance = Math.sqrt(distanceSquared)
        const force = Math.min(REPULSION / distanceSquared, 60) / distance
        fx[a] += dx * force
        fy[a] += dy * force
        fz[a] += dz * force
        fx[b] -= dx * force
        fy[b] -= dy * force
        fz[b] -= dz * force
      }
    }
    for (const edge of graph.edges) {
      const a = indexOf.get(edge.from)
      const b = indexOf.get(edge.to)
      if (a === undefined || b === undefined) continue
      const pa = points[a]
      const pb = points[b]
      const dx = pb.x - pa.x
      const dy = pb.y - pa.y
      const dz = pb.z - pa.z
      const distance = Math.sqrt(dx * dx + dy * dy + dz * dz) || 1
      const pull = (SPRING * (distance - (REST_LENGTH[edge.kind] ?? DEFAULT_REST))) / distance
      fx[a] += dx * pull
      fy[a] += dy * pull
      fz[a] += dz * pull
      fx[b] -= dx * pull
      fy[b] -= dy * pull
      fz[b] -= dz * pull
    }
    for (let index = 0; index < count; index += 1) {
      const point = points[index]
      point.vx = (point.vx + (fx[index] - point.x * CENTERING) * layout.alpha) * DAMPING
      point.vy = (point.vy + (fy[index] - point.y * CENTERING) * layout.alpha) * DAMPING
      point.vz = (point.vz + (fz[index] - point.z * CENTERING) * layout.alpha) * DAMPING
      const speed = Math.hypot(point.vx, point.vy, point.vz)
      if (speed > MAX_SPEED) {
        const scale = MAX_SPEED / speed
        point.vx *= scale
        point.vy *= scale
        point.vz *= scale
      }
      point.x += point.vx
      point.y += point.vy
      point.z += point.vz
    }
    layout.alpha *= ALPHA_DECAY
  }
  return layout.alpha >= ALPHA_MIN
}

/** The centre of the placed nodes and the radius of the sphere that holds them. */
export function bounds(layout) {
  let x = 0
  let y = 0
  let z = 0
  const count = layout.points.size
  if (count === 0) return { x: 0, y: 0, z: 0, radius: 0 }
  for (const point of layout.points.values()) {
    x += point.x
    y += point.y
    z += point.z
  }
  x /= count
  y /= count
  z /= count
  let radius = 0
  for (const point of layout.points.values()) {
    radius = Math.max(radius, Math.hypot(point.x - x, point.y - y, point.z - z))
  }
  return { x, y, z, radius }
}

// ── camera ────────────────────────────────────────────────────────────────

export const MIN_DISTANCE = 60
export const MAX_DISTANCE = 2600
const MAX_PITCH = 1.45
/** Focal length as a share of the viewport height. */
const FOCAL = 0.95

export function createCamera() {
  return { yaw: 0.6, pitch: 0.35, distance: 520, tx: 0, ty: 0, tz: 0 }
}

export function orbit(camera, dx, dy) {
  camera.yaw += dx * 0.0085
  camera.pitch = Math.max(-MAX_PITCH, Math.min(MAX_PITCH, camera.pitch + dy * 0.0085))
}

export function zoom(camera, factor) {
  camera.distance = Math.max(MIN_DISTANCE, Math.min(MAX_DISTANCE, camera.distance * factor))
}

/** Moves the point the camera looks at, in the plane of the screen. */
export function pan(camera, dx, dy, viewport) {
  const unit = camera.distance / (viewport.height * FOCAL)
  const cosYaw = Math.cos(camera.yaw)
  const sinYaw = Math.sin(camera.yaw)
  const cosPitch = Math.cos(camera.pitch)
  const sinPitch = Math.sin(camera.pitch)
  // Screen-right and screen-down expressed in world axes: the transpose of the
  // rotation `project` applies.
  camera.tx -= (dx * cosYaw - dy * sinPitch * sinYaw) * unit
  camera.ty -= dy * cosPitch * unit
  camera.tz -= (-dx * sinYaw - dy * sinPitch * cosYaw) * unit
}

/** The distance at which a sphere of this radius fills the viewport. */
export function fitDistance(radius, viewport) {
  const smaller = Math.max(1, Math.min(viewport.width, viewport.height))
  const wanted = ((radius + 40) * viewport.height * FOCAL) / (smaller * 0.46)
  return Math.max(MIN_DISTANCE * 2.2, Math.min(MAX_DISTANCE, wanted))
}

/**
 * World point to screen point. `scale` is pixels per layout unit at that depth;
 * the result is null for a point behind the camera.
 */
export function project(point, camera, viewport) {
  const x = point.x - camera.tx
  const y = point.y - camera.ty
  const z = point.z - camera.tz
  const cosYaw = Math.cos(camera.yaw)
  const sinYaw = Math.sin(camera.yaw)
  const cosPitch = Math.cos(camera.pitch)
  const sinPitch = Math.sin(camera.pitch)
  const x1 = x * cosYaw - z * sinYaw
  const z1 = x * sinYaw + z * cosYaw
  const y1 = y * cosPitch - z1 * sinPitch
  const z2 = y * sinPitch + z1 * cosPitch
  const depth = z2 + camera.distance
  if (depth < 12) return null
  const scale = (viewport.height * FOCAL) / depth
  return { x: viewport.width / 2 + x1 * scale, y: viewport.height / 2 + y1 * scale, scale, depth }
}

/**
 * The node under a screen point. `drawn` is the list the renderer produced:
 * `{ id, x, y, radius, depth }`. Among nodes that cover the point the nearest
 * to the camera wins, which is the one the eye sees on top.
 */
export function pick(drawn, x, y, slack = 5) {
  let best
  for (const node of drawn) {
    const reach = node.radius + slack
    const dx = node.x - x
    const dy = node.y - y
    if (dx * dx + dy * dy > reach * reach) continue
    if (best === undefined || node.depth < best.depth) best = node
  }
  return best?.id
}
