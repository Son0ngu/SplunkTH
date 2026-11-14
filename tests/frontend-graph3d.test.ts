/**
 * The 3D graph's mathematics: layout, camera, projection, picking.
 *
 * The module is browser code with no DOM in it, loaded here as it is served.
 * These tests are what stands behind "the graph does not lag": the layout
 * settles and then reports that it has stopped, so the page stops drawing.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

interface Point { x: number; y: number; z: number; vx: number; vy: number; vz: number }
interface Layout { points: Map<string, Point>; alpha: number }
interface Camera { yaw: number; pitch: number; distance: number; tx: number; ty: number; tz: number }
interface Graph { nodes: { id: string }[]; edges: { from: string; to: string; kind: string }[] }
interface Core {
  ALPHA_MIN: number
  MIN_DISTANCE: number
  MAX_DISTANCE: number
  seeded(text: string, salt?: number): number
  createLayout(): Layout
  syncLayout(layout: Layout, graph: Graph): boolean
  stepLayout(layout: Layout, graph: Graph, iterations?: number): boolean
  bounds(layout: Layout): { x: number; y: number; z: number; radius: number }
  createCamera(): Camera
  orbit(camera: Camera, dx: number, dy: number): void
  zoom(camera: Camera, factor: number): void
  pan(camera: Camera, dx: number, dy: number, viewport: { width: number; height: number }): void
  fitDistance(radius: number, viewport: { width: number; height: number }): number
  project(point: { x: number; y: number; z: number }, camera: Camera, viewport: { width: number; height: number }): { x: number; y: number; scale: number; depth: number } | null
  pick(drawn: { id: string; x: number; y: number; radius: number; depth: number }[], x: number, y: number, slack?: number): string | undefined
}

// A computed specifier: the file is plain JavaScript served to the browser,
// and the type checker has no declaration for it.
const core = (await import(new URL("../frontend/js/graph3d-core.js", import.meta.url).href)) as Core

const VIEW = { width: 1000, height: 600 }

function chain(count: number): Graph {
  const nodes = Array.from({ length: count }, (_, index) => ({ id: `n${index}` }))
  const edges = nodes.slice(1).map((node, index) => ({ from: `n${index}`, to: node.id, kind: "next" }))
  return { nodes, edges }
}

function settle(layout: Layout, graph: Graph, limit = 5_000): number {
  let steps = 0
  while (core.stepLayout(layout, graph, 1)) {
    steps += 1
    assert.ok(steps < limit, "the layout did not settle")
  }
  return steps
}

function distance(a: Point, b: Point): number {
  return Math.hypot(a.x - b.x, a.y - b.y, a.z - b.z)
}

describe("graph3d — layout", () => {
  it("places a node deterministically from its id", () => {
    assert.equal(core.seeded("query:a"), core.seeded("query:a"))
    assert.notEqual(core.seeded("query:a"), core.seeded("query:b"))
    assert.notEqual(core.seeded("query:a", 1), core.seeded("query:a", 2))
    for (const id of ["a", "b", "run", "ent:src_ip=203.0.113.7"]) {
      const value = core.seeded(id)
      assert.ok(value >= 0 && value < 1)
    }
  })

  it("two builds of the same graph settle to the same positions", () => {
    const graph = chain(12)
    const first = core.createLayout()
    const second = core.createLayout()
    core.syncLayout(first, graph)
    core.syncLayout(second, graph)
    settle(first, graph)
    settle(second, graph)
    assert.deepEqual([...first.points.entries()], [...second.points.entries()])
  })

  it("settles and then stops asking for frames", () => {
    const graph = chain(40)
    const layout = core.createLayout()
    core.syncLayout(layout, graph)
    const steps = settle(layout, graph)
    assert.ok(steps > 10, "it moved before it settled")
    assert.equal(core.stepLayout(layout, graph, 1), false)
    assert.equal(core.stepLayout(layout, graph, 50), false)
    assert.ok(layout.alpha < core.ALPHA_MIN)
  })

  it("keeps every position finite and the graph within reach", () => {
    const graph = chain(120)
    const layout = core.createLayout()
    core.syncLayout(layout, graph)
    settle(layout, graph)
    for (const point of layout.points.values()) {
      assert.ok(Number.isFinite(point.x) && Number.isFinite(point.y) && Number.isFinite(point.z))
    }
    assert.ok(core.bounds(layout).radius < 4_000)
  })

  it("separates nodes that start on the same spot", () => {
    const graph: Graph = { nodes: [{ id: "a" }, { id: "b" }], edges: [] }
    const layout = core.createLayout()
    layout.points.set("a", { x: 0, y: 0, z: 0, vx: 0, vy: 0, vz: 0 })
    layout.points.set("b", { x: 0, y: 0, z: 0, vx: 0, vy: 0, vz: 0 })
    layout.alpha = 0.5
    settle(layout, graph)
    assert.ok(distance(layout.points.get("a")!, layout.points.get("b")!) > 20)
  })

  it("pulls connected nodes closer than unconnected ones", () => {
    const graph: Graph = {
      nodes: [{ id: "a" }, { id: "b" }, { id: "c" }, { id: "d" }],
      edges: [{ from: "a", to: "b", kind: "surfaced" }],
    }
    const layout = core.createLayout()
    core.syncLayout(layout, graph)
    settle(layout, graph)
    const linked = distance(layout.points.get("a")!, layout.points.get("b")!)
    const unlinked = distance(layout.points.get("c")!, layout.points.get("d")!)
    assert.ok(linked < unlinked, `linked ${linked} should be closer than unlinked ${unlinked}`)
  })

  it("a new node starts beside its neighbour and settled nodes barely move", () => {
    const graph = chain(8)
    const layout = core.createLayout()
    core.syncLayout(layout, graph)
    settle(layout, graph)
    const before = new Map([...layout.points].map(([id, point]) => [id, { ...point }]))

    const grown: Graph = {
      nodes: [...graph.nodes, { id: "new" }],
      edges: [...graph.edges, { from: "n7", to: "new", kind: "surfaced" }],
    }
    assert.equal(core.syncLayout(layout, grown), true)
    const born = layout.points.get("new")!
    assert.ok(distance(born, layout.points.get("n7")!) <= 37, "born next to its neighbour")
    assert.ok(layout.alpha >= core.ALPHA_MIN, "the layout woke up")
    settle(layout, grown)
    // The far end of the chain is the part that should not be disturbed.
    assert.ok(distance(layout.points.get("n0")!, before.get("n0") as Point) < 60)
  })

  it("an unchanged graph does not wake the layout", () => {
    const graph = chain(6)
    const layout = core.createLayout()
    core.syncLayout(layout, graph)
    settle(layout, graph)
    assert.equal(core.syncLayout(layout, graph), false)
    assert.equal(core.stepLayout(layout, graph, 1), false)
  })

  it("drops a node that left the graph", () => {
    const layout = core.createLayout()
    core.syncLayout(layout, chain(5))
    assert.equal(core.syncLayout(layout, chain(3)), true)
    assert.deepEqual([...layout.points.keys()], ["n0", "n1", "n2"])
  })

  it("stays within a frame's budget at the graph's size cap", () => {
    // 300 nodes is more than the server ever sends (it caps entities at 120).
    const nodes = Array.from({ length: 300 }, (_, index) => ({ id: `n${index}` }))
    const edges = nodes.slice(1).map((node, index) => ({ from: `n${Math.floor(index / 4)}`, to: node.id, kind: "surfaced" }))
    const graph = { nodes, edges }
    // The fastest of five equal batches, each on a fresh layout: another process holding the
    // CPU slows a batch (the suite runs its files side by side), a cubic loop slows them all.
    let perFrame = Infinity
    for (let batch = 0; batch < 5; batch += 1) {
      const layout = core.createLayout()
      core.syncLayout(layout, graph)
      const started = performance.now()
      for (let frame = 0; frame < 30; frame += 1) core.stepLayout(layout, graph, 2)
      perFrame = Math.min(perFrame, (performance.now() - started) / 30)
    }
    // Generous: this guards against an accidental cubic loop, not jitter.
    assert.ok(perFrame < 12, `one frame of layout took ${perFrame.toFixed(2)} ms`)
  })

  it("measures the placed nodes", () => {
    const layout = core.createLayout()
    assert.deepEqual(core.bounds(layout), { x: 0, y: 0, z: 0, radius: 0 })
    layout.points.set("a", { x: -10, y: 0, z: 0, vx: 0, vy: 0, vz: 0 })
    layout.points.set("b", { x: 10, y: 0, z: 0, vx: 0, vy: 0, vz: 0 })
    assert.deepEqual(core.bounds(layout), { x: 0, y: 0, z: 0, radius: 10 })
  })
})

describe("graph3d — camera", () => {
  it("projects the look-at point to the centre of the viewport", () => {
    const camera = core.createCamera()
    camera.tx = 30
    camera.ty = -20
    camera.tz = 5
    const projected = core.project({ x: 30, y: -20, z: 5 }, camera, VIEW)
    assert.ok(projected !== null)
    assert.ok(Math.abs(projected.x - 500) < 1e-9)
    assert.ok(Math.abs(projected.y - 300) < 1e-9)
    assert.ok(Math.abs(projected.depth - camera.distance) < 1e-9)
  })

  it("draws nearer things larger", () => {
    const camera = core.createCamera()
    camera.yaw = 0
    camera.pitch = 0
    const near = core.project({ x: 0, y: 0, z: -100 }, camera, VIEW)
    const far = core.project({ x: 0, y: 0, z: 100 }, camera, VIEW)
    assert.ok(near !== null && far !== null)
    assert.ok(near.scale > far.scale)
    assert.ok(near.depth < far.depth)
  })

  it("does not project a point behind the camera", () => {
    const camera = core.createCamera()
    camera.yaw = 0
    camera.pitch = 0
    assert.equal(core.project({ x: 0, y: 0, z: -(camera.distance + 50) }, camera, VIEW), null)
  })

  it("rotating keeps a point at the same distance from the centre of rotation", () => {
    const camera = core.createCamera()
    const point = { x: 80, y: 40, z: -30 }
    const before = core.project(point, camera, VIEW)
    core.orbit(camera, 140, -60)
    const after = core.project(point, camera, VIEW)
    assert.ok(before !== null && after !== null)
    assert.notEqual(Math.round(before.x), Math.round(after.x))
    // The look-at point itself does not move on screen.
    const centre = core.project({ x: 0, y: 0, z: 0 }, camera, VIEW)
    assert.ok(centre !== null && Math.abs(centre.x - 500) < 1e-9 && Math.abs(centre.y - 300) < 1e-9)
  })

  it("limits the pitch so the view cannot flip over", () => {
    const camera = core.createCamera()
    core.orbit(camera, 0, 100_000)
    assert.ok(camera.pitch < Math.PI / 2)
    core.orbit(camera, 0, -200_000)
    assert.ok(camera.pitch > -Math.PI / 2)
  })

  it("limits the zoom at both ends", () => {
    const camera = core.createCamera()
    core.zoom(camera, 0.000001)
    assert.equal(camera.distance, core.MIN_DISTANCE)
    core.zoom(camera, 1_000_000)
    assert.equal(camera.distance, core.MAX_DISTANCE)
  })

  it("panning moves what is under the pointer by the pointer's movement", () => {
    for (const [yaw, pitch] of [[0, 0], [0.6, 0.35], [-2.1, -0.9], [1.3, 1.1]] as const) {
      const camera = core.createCamera()
      camera.yaw = yaw
      camera.pitch = pitch
      const point = { x: camera.tx, y: camera.ty, z: camera.tz }
      const before = core.project(point, camera, VIEW)
      core.pan(camera, 37, -22, VIEW)
      const after = core.project(point, camera, VIEW)
      assert.ok(before !== null && after !== null)
      assert.ok(Math.abs(after.x - before.x - 37) < 1e-6, `x moved ${after.x - before.x} at yaw ${yaw}, pitch ${pitch}`)
      assert.ok(Math.abs(after.y - before.y + 22) < 1e-6, `y moved ${after.y - before.y} at yaw ${yaw}, pitch ${pitch}`)
    }
  })

  it("fits a sphere inside the viewport", () => {
    const camera = core.createCamera()
    camera.yaw = 0
    camera.pitch = 0
    camera.distance = core.fitDistance(200, VIEW)
    for (const point of [{ x: 200, y: 0, z: 0 }, { x: -200, y: 0, z: 0 }, { x: 0, y: 200, z: 0 }, { x: 0, y: -200, z: 0 }]) {
      const projected = core.project(point, camera, VIEW)
      assert.ok(projected !== null)
      assert.ok(projected.x > 0 && projected.x < VIEW.width && projected.y > 0 && projected.y < VIEW.height)
    }
    assert.ok(core.fitDistance(0, VIEW) >= core.MIN_DISTANCE)
    assert.ok(core.fitDistance(1e9, VIEW) <= core.MAX_DISTANCE)
  })
})

describe("graph3d — picking", () => {
  const drawn = [
    { id: "far", x: 100, y: 100, radius: 12, depth: 900 },
    { id: "near", x: 104, y: 100, radius: 8, depth: 300 },
    { id: "alone", x: 400, y: 300, radius: 6, depth: 500 },
  ]

  it("picks the node under the pointer", () => {
    assert.equal(core.pick(drawn, 401, 299), "alone")
  })

  it("picks the nearest to the camera when nodes overlap", () => {
    assert.equal(core.pick(drawn, 102, 100), "near")
  })

  it("allows a few pixels of slack around a small node", () => {
    assert.equal(core.pick(drawn, 410, 300), "alone")
    assert.equal(core.pick(drawn, 414, 300), undefined)
  })

  it("picks nothing on empty space", () => {
    assert.equal(core.pick(drawn, 700, 500), undefined)
    assert.equal(core.pick([], 0, 0), undefined)
  })
})
