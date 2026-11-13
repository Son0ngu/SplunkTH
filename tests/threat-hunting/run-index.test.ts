/**
 * The hunt list paged by PostgreSQL. The run files stay the record: the index
 * follows each write of the run store and is rebuilt from the files by a sync.
 *
 * Fixture: a run store in a temporary directory, with runs started one minute
 * apart, so the newest is the last created.
 */

import assert from "node:assert/strict"
import { mkdtempSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { describe, it, test } from "node:test"

import { PostgresHuntRunIndex } from "../../src/threat-hunting/runtime/run-index-store.ts"
import { HuntRunStore } from "../../src/threat-hunting/runtime/run-store.ts"
import type { HuntRunRecord } from "../../src/threat-hunting/runtime/types.ts"
import type { ThreatInput } from "../../src/threat-hunting/types/threat.ts"
import { NEEDS_DATABASE, withTestStore } from "../support/test-database.ts"

const THREAT: ThreatInput = { id: "index-test", kind: "threat-intelligence", title: "Indexed hunt", text: "A hunt the list shows." }

function runs(count: number): HuntRunStore {
  const store = new HuntRunStore(mkdtempSync(join(tmpdir(), "splunkth-run-index-")))
  for (let minute = 0; minute < count; minute += 1) {
    store.create({ runId: `run-${minute}`, threat: THREAT, startedBy: "soc", planner: "deepseek", startedAt: `2026-11-13T08:${String(minute).padStart(2, "0")}:00.000Z` })
  }
  return store
}

describe("the run store's observers", () => {
  it("are told each write and each removal, and an observer that throws never fails the write", () => {
    const store = runs(0)
    const told: [string, string | undefined][] = []
    store.observe(() => {
      throw new Error("index down")
    })
    store.observe((runId, run) => told.push([runId, run?.state]))
    const created = store.create({ runId: "run-a", threat: THREAT, startedBy: "soc", planner: "deepseek", startedAt: "2026-11-13T08:00:00.000Z" })
    store.update("run-a", created.revision, (current) => ({ ...current, state: "planning", status: "planning" }))
    store.remove("run-a")
    assert.deepEqual(told, [["run-a", "queued"], ["run-a", "planning"], ["run-a", undefined]])
  })
})

describe("the hunt list in PostgreSQL", { skip: NEEDS_DATABASE }, () => {
  test("is unready until a sync, then pages newest first and follows writes and removals in order", async () => {
    await withTestStore(async (database) => {
      const files = runs(5)
      const index = new PostgresHuntRunIndex(async () => database)
      files.observe((runId, run) => index.follow(runId, run))
      assert.equal(await index.page(1, 2), undefined)

      await index.sync(files.list(Number.MAX_SAFE_INTEGER))
      const first = await index.page(1, 2)
      assert.deepEqual(first?.runs.map((run) => run.runId), ["run-4", "run-3"])
      assert.deepEqual([first?.total, first?.pages], [5, 3])
      // A page past the end is the last page.
      assert.deepEqual((await index.page(9, 2))?.runs.map((run) => run.runId), ["run-0"])

      const current = files.get("run-4") as HuntRunRecord
      files.update("run-4", current.revision, (run) => ({ ...run, state: "completed", status: "done", lines: ["a long trace"] }))
      files.remove("run-3")
      const after = await index.page(1, 2)
      assert.deepEqual(after?.runs.map((run) => [run.runId, run.state]), [["run-4", "completed"], ["run-2", "queued"]])
      assert.equal(after?.runs[0]?.lines, undefined, "the list carries no trace lines")
      assert.equal(after?.total, 4)
    })
  })

  test("a sync deletes runs whose files are gone and writes only changed ones", async () => {
    await withTestStore(async (database) => {
      const files = runs(3)
      const index = new PostgresHuntRunIndex(async () => database)
      await index.sync(files.list(Number.MAX_SAFE_INTEGER))
      // Another process removed a run and changed one, with nobody following.
      files.remove("run-0")
      const changed = files.get("run-1") as HuntRunRecord
      files.update("run-1", changed.revision, (run) => ({ ...run, status: "changed elsewhere" }))
      await index.sync(files.list(Number.MAX_SAFE_INTEGER))
      const page = await index.page(1, 10)
      assert.deepEqual(page?.runs.map((run) => [run.runId, run.status]), [["run-2", "queued"], ["run-1", "changed elsewhere"]])
    })
  })

  test("a write that fails leaves the index unready, and the next sync makes it ready again", async () => {
    await withTestStore(async (database) => {
      const files = runs(2)
      let down = false
      const index = new PostgresHuntRunIndex(async () => {
        if (down) throw new Error("database down")
        return database
      })
      await index.sync(files.list(Number.MAX_SAFE_INTEGER))
      down = true
      index.follow("run-1", undefined)
      await index.settled()
      assert.equal(index.ready, false)
      down = false
      assert.equal(await index.page(1, 10), undefined)
      await index.sync(files.list(Number.MAX_SAFE_INTEGER))
      assert.deepEqual((await index.page(1, 10))?.runs.map((run) => run.runId), ["run-1", "run-0"])
    })
  })
})
