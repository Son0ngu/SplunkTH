import assert from "node:assert/strict"
import { describe, test } from "node:test"

type Node = {
  id: string
  kind: string
  label: string
  state: string
  facts?: Array<{ name: string; value: string }>
  code?: string
}

const { searchGraphNodes } = (await import(
  new URL("../frontend/js/graph-node-search.js", import.meta.url).href
)) as {
  searchGraphNodes: (
    nodes: Node[],
    query: string,
    options?: { hiddenKinds?: Set<string>; maxResults?: number },
  ) => Node[]
}

const nodes: Node[] = [
  { id: "entity:ip", kind: "entity", label: "40.80.148.42", state: "outlier", facts: [{ name: "Field", value: "c_ip" }] },
  { id: "query:1", kind: "query", label: "#1 aggregate", state: "completed", code: "index=botsv1 c_ip=40.80.148.42 | stats count" },
  { id: "finding:1", kind: "analysis", label: "Rare web scanner", state: "supported", facts: [{ name: "Confidence", value: "92%" }] },
]

describe("graph node search", () => {
  test("does not return every node for an empty query", () => {
    assert.deepEqual(searchGraphNodes(nodes, ""), [])
    assert.deepEqual(searchGraphNodes(nodes, "   "), [])
  })

  test("finds labels first and can search facts or guarded SPL", () => {
    assert.equal(searchGraphNodes(nodes, "40.80")[0]?.id, "entity:ip")
    assert.equal(searchGraphNodes(nodes, "confidence")[0]?.id, "finding:1")
    assert.equal(searchGraphNodes(nodes, "index=botsv1")[0]?.id, "query:1")
  })

  test("respects hidden kinds and limits rendered results", () => {
    const many = Array.from({ length: 50 }, (_, index) => ({
      id: `entity:${index}`,
      kind: "entity",
      label: `matching entity ${String(index).padStart(2, "0")}`,
      state: "seen",
    }))
    assert.equal(searchGraphNodes(many, "matching", { maxResults: 30 }).length, 30)
    assert.deepEqual(searchGraphNodes(nodes, "40.80", { hiddenKinds: new Set(["entity"]) }), [nodes[1]])
  })
})
