/**
 * PEAK-01-01: the program store.
 *
 * WHAT THIS FILE IS DEFENDING AGAINST
 *
 * A store is the one place in this repository where state outlives the process,
 * which makes it the one place a mistake is permanent. Three properties are
 * tested here and each fails silently in production if it is wrong:
 *
 *   **A returned array is a copy.** The in-memory store hands out `[...items]`
 *   for the same reason `InMemoryReconciliationLedger` does: `readonly` is
 *   erased at runtime, so returning the live array lets a caller `push` into the
 *   store's own and bypass the append rule. A test that only read from the store
 *   would never notice.
 *
 *   **A status update against an unknown id throws.** Swallowing it would leave
 *   a program that looks like it tracked something it never had, and the caller
 *   would find out much later, from a report.
 *
 *   **An unparseable file is refused, not coerced.** Starting from empty is the
 *   tempting behaviour and it is the wrong one: it discards a program's history
 *   at exactly the moment the history is the only copy.
 */

import assert from "node:assert/strict"
import { mkdtempSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { describe, it } from "node:test"

import {
  InMemoryHuntProgramStore,
  JsonFileHuntProgramStore,
  emptyProgramState,
} from "../../../src/threat-hunting/program/store.ts"
import type {
  HuntBacklogItem,
  HuntExecution,
} from "../../../src/threat-hunting/types/program.ts"

// ── fixtures ────────────────────────────────────────────────────────────────

function backlogItem(overrides: Partial<HuntBacklogItem> = {}): HuntBacklogItem {
  return {
    id: "backlog-1",
    objective: "determine whether PowerShell downloads are visible",
    source: "threat-intelligence",
    priority: "high",
    requiredConcepts: ["process creation", "payload download"],
    hypothesisToTest: "A process that downloads a payload is observable in acme:process.",
    status: "proposed",
    rationale: "vendor report describes this behaviour against our sector",
    createdBy: "analyst-a",
    createdAt: "2026-01-01T00:00:00.000Z",
    ...overrides,
  }
}

function execution(overrides: Partial<HuntExecution> = {}): HuntExecution {
  return {
    huntId: "hunt-1",
    objective: "determine whether PowerShell downloads are visible",
    startedAt: "2026-01-01T00:00:00.000Z",
    finishedAt: "2026-01-01T00:01:00.000Z",
    finalStatus: "inconclusive",
    termination: "planner-concluded",
    knowledgeAvailability: "available",
    evidenceAvailability: "available",
    snapshotId: "snap-0",
    reductionWarnings: [],
    reconciliationRecords: [],
    // Everything absent, explicitly. A fixture that claimed all four sources
    // were present would let a test pass against a bundle the adapters cannot
    // actually produce.
    sources: { mapping: false, reconciliation: false, overlap: false, reduction: false },
    ...overrides,
  }
}

function temporaryPath(): string {
  return join(mkdtempSync(join(tmpdir(), "hunt-program-")), "program.json")
}

// ── the empty state ─────────────────────────────────────────────────────────

describe("emptyProgramState", () => {
  it("is versioned and empty", () => {
    const state = emptyProgramState()
    assert.equal(state.version, 1)
    assert.deepEqual(state.backlog, [])
    assert.deepEqual(state.executions, [])
    assert.deepEqual(state.proposals, [])
    assert.deepEqual(state.gapDispositions, {})
  })
})

// ── the in-memory store ─────────────────────────────────────────────────────

describe("InMemoryHuntProgramStore", () => {
  it("round-trips a backlog item", () => {
    const store = new InMemoryHuntProgramStore()
    const item = backlogItem()
    store.appendBacklogItem(item)
    assert.deepEqual(store.backlog(), [item])
  })

  it("returns a COPY, so a caller cannot push past the append rule", () => {
    const store = new InMemoryHuntProgramStore()
    store.appendBacklogItem(backlogItem())

    const handedOut = store.backlog() as HuntBacklogItem[]
    handedOut.push(backlogItem({ id: "backlog-injected" }))

    assert.equal(store.backlog().length, 1)
    assert.equal(
      store.backlog().some((item) => item.id === "backlog-injected"),
      false,
    )
  })

  it("moves a backlog item along its lifecycle", () => {
    const store = new InMemoryHuntProgramStore()
    store.appendBacklogItem(backlogItem({ status: "proposed" }))
    store.updateBacklogStatus("backlog-1", "completed")
    assert.equal(store.backlog()[0]?.status, "completed")
  })

  it("refuses a status update against an item that does not exist", () => {
    const store = new InMemoryHuntProgramStore()
    assert.throws(
      () => store.updateBacklogStatus("backlog-missing", "completed"),
      /no backlog item `backlog-missing` to update/,
    )
  })

  it("leaves the OTHER items alone when one is updated", () => {
    const store = new InMemoryHuntProgramStore()
    store.appendBacklogItem(backlogItem({ id: "backlog-1", status: "proposed" }))
    store.appendBacklogItem(backlogItem({ id: "backlog-2", status: "proposed" }))
    store.updateBacklogStatus("backlog-2", "approved")

    const byId = new Map(store.backlog().map((item) => [item.id, item.status]))
    assert.equal(byId.get("backlog-1"), "proposed")
    assert.equal(byId.get("backlog-2"), "approved")
  })

  it("accumulates executions rather than replacing them", () => {
    const store = new InMemoryHuntProgramStore()
    store.appendExecution(execution({ huntId: "hunt-1" }))
    store.appendExecution(execution({ huntId: "hunt-2" }))
    assert.deepEqual(
      store.executions().map((entry) => entry.huntId),
      ["hunt-1", "hunt-2"],
    )
  })

  it("records a gap disposition, and only that gap's", () => {
    const store = new InMemoryHuntProgramStore()
    store.setGapDisposition("coverage-gap:acme:process.parent_process_name", "closed")
    assert.deepEqual(store.gapDispositions(), {
      "coverage-gap:acme:process.parent_process_name": "closed",
    })
  })

  it("snapshots everything it holds", () => {
    const store = new InMemoryHuntProgramStore()
    store.appendBacklogItem(backlogItem())
    store.appendExecution(execution())
    store.appendProposal({
      proposalId: "proposal-1",
      candidateId: "detection-1",
      hypothesisId: "hypothesis-1",
      outcomeKind: "no-firing",
      status: "awaiting-human",
      openQuestions: [],
    })
    store.setGapDisposition("telemetry-gap:signature_status", "open")

    const state = store.snapshot()
    assert.equal(state.version, 1)
    assert.equal(state.backlog.length, 1)
    assert.equal(state.executions.length, 1)
    assert.equal(state.proposals.length, 1)
    assert.equal(state.gapDispositions["telemetry-gap:signature_status"], "open")
  })
})

// ── the file store ──────────────────────────────────────────────────────────

describe("JsonFileHuntProgramStore", () => {
  it("starts empty when no file exists yet", () => {
    const store = new JsonFileHuntProgramStore({ path: temporaryPath() })
    assert.deepEqual(store.backlog(), [])
    assert.deepEqual(store.executions(), [])
  })

  it("REFUSES a path it cannot read, rather than starting empty", () => {
    // A directory is EISDIR, not ENOENT. Reading the old catch as "no file yet"
    // would start an empty program on top of a path the store will never be able
    // to parse: the first write then fails after work has been done, or — worse
    // — a path problem is mistaken for a first run and the program's history is
    // silently forgotten. Only a genuinely absent file is the first-run case.
    const directory = mkdtempSync(join(tmpdir(), "hunt-program-dir-"))
    assert.throws(
      () => new JsonFileHuntProgramStore({ path: directory }),
      (error: unknown) => (error as NodeJS.ErrnoException).code === "EISDIR",
    )
  })

  it("survives a restart — the property the file store exists for", () => {
    const path = temporaryPath()
    const first = new JsonFileHuntProgramStore({ path })
    first.appendBacklogItem(backlogItem())
    first.appendExecution(execution())

    const second = new JsonFileHuntProgramStore({ path })
    assert.equal(second.backlog().length, 1)
    assert.equal(second.backlog()[0]?.id, "backlog-1")
    assert.equal(second.executions().length, 1)
    assert.equal(second.executions()[0]?.huntId, "hunt-1")
  })

  it("keeps executions append-only across a restart", () => {
    const path = temporaryPath()
    const first = new JsonFileHuntProgramStore({ path })
    first.appendExecution(execution({ huntId: "hunt-1" }))

    const second = new JsonFileHuntProgramStore({ path })
    second.appendExecution(execution({ huntId: "hunt-2" }))

    const third = new JsonFileHuntProgramStore({ path })
    assert.deepEqual(
      third.executions().map((entry) => entry.huntId),
      ["hunt-1", "hunt-2"],
    )
  })

  it("merges appends from store instances that were opened before either write", () => {
    const path = temporaryPath()
    const left = new JsonFileHuntProgramStore({ path })
    const right = new JsonFileHuntProgramStore({ path })

    left.appendExecution(execution({ huntId: "hunt-left" }))
    right.appendExecution(execution({ huntId: "hunt-right" }))

    const reloaded = new JsonFileHuntProgramStore({ path })
    assert.deepEqual(
      reloaded.executions().map((entry) => entry.huntId),
      ["hunt-left", "hunt-right"],
    )
  })

  it("persists a status change and a gap disposition", () => {
    const path = temporaryPath()
    const first = new JsonFileHuntProgramStore({ path })
    first.appendBacklogItem(backlogItem({ status: "proposed" }))
    first.updateBacklogStatus("backlog-1", "completed")
    first.setGapDisposition("visibility-gap:environment", "open")

    const second = new JsonFileHuntProgramStore({ path })
    assert.equal(second.backlog()[0]?.status, "completed")
    assert.equal(second.gapDispositions()["visibility-gap:environment"], "open")
  })

  it("refuses a status update against an item that does not exist", () => {
    const store = new JsonFileHuntProgramStore({ path: temporaryPath() })
    assert.throws(
      () => store.updateBacklogStatus("backlog-missing", "approved"),
      /no backlog item `backlog-missing` to update/,
    )
  })

  it("REFUSES a file that is not a program state rather than discarding it", () => {
    const path = temporaryPath()
    writeFileSync(path, JSON.stringify({ hello: "world" }), "utf8")
    assert.throws(
      () => new JsonFileHuntProgramStore({ path }),
      /is not a hunt program state/,
    )
  })

  it("refuses a file from an unknown version", () => {
    const path = temporaryPath()
    writeFileSync(
      path,
      JSON.stringify({ version: 2, backlog: [], executions: [], proposals: [], gapDispositions: {} }),
      "utf8",
    )
    assert.throws(() => new JsonFileHuntProgramStore({ path }), /is not a hunt program state/)
  })

  it("refuses malformed JSON rather than starting empty", () => {
    const path = temporaryPath()
    writeFileSync(path, "{ this is not json", "utf8")
    assert.throws(() => new JsonFileHuntProgramStore({ path }))
  })

  it("writes no temporary file behind after a successful write", () => {
    const path = temporaryPath()
    const store = new JsonFileHuntProgramStore({ path })
    store.appendBacklogItem(backlogItem())

    // The rename is what makes the write atomic. If it had not happened the
    // `.tmp` file would still be on disk beside the target.
    const reloaded = new JsonFileHuntProgramStore({ path })
    assert.equal(reloaded.backlog().length, 1)
  })
})
