import assert from "node:assert/strict"
import { appendFileSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { describe, it } from "node:test"

import { HuntApprovalStore } from "../../src/threat-hunting/runtime/approval-store.ts"
import { HuntCheckpointStore } from "../../src/threat-hunting/runtime/checkpoint-store.ts"
import { HuntEventStore } from "../../src/threat-hunting/runtime/event-store.ts"
import { HuntRunStore, StaleRunRevisionError } from "../../src/threat-hunting/runtime/run-store.ts"
import type { HuntApprovalRequest } from "../../src/threat-hunting/runtime/types.ts"
import type { HuntExecution } from "../../src/threat-hunting/types/program.ts"
import type { ThreatInput } from "../../src/threat-hunting/types/threat.ts"

const THREAT: ThreatInput = {
  id: "runtime-test",
  kind: "threat-intelligence",
  title: "Suspicious credential access",
  text: "A process accesses credential material on a Windows host.",
}

function root(): string {
  return mkdtempSync(join(tmpdir(), "splunkth-runtime-store-"))
}

describe("the investigation ledger on disk", () => {
  it("is kept without the secrets its ranked values held, as the run's events are", () => {
    const store = new HuntRunStore(root())
    store.create({ runId: "run-1", threat: THREAT, startedBy: "soc-a", planner: "deepseek", startedAt: "2026-11-11T00:00:00.000Z" })
    assert.equal(store.ledger("run-1"), undefined)
    const entry = (value: string) => ({ entityId: `uri_path:${value}`, field: "uri_path", value, count: 9, outlierOn: [], steps: [] })
    store.writeLedger("run-1", { version: 1, entries: [entry("/reset?password=Hunter2!x"), entry("/index.php")], omitted: 0, sources: [{ index: "web", sourcetype: "web:access" }] })
    const kept = store.ledger("run-1")
    // The value and its id are redacted alike, so the id an event carries for it still names this row.
    assert.deepEqual(kept?.entries.map((row) => [row.entityId, row.value]), [["uri_path:/reset?password=[redacted]", "/reset?password=[redacted]"], ["uri_path:/index.php", "/index.php"]])
    assert.equal(JSON.stringify(kept).includes("Hunter2"), false)
  })
})

describe("durable hunt run store", () => {
  it("creates v2 state, advances revisions with CAS and refuses stale writes", () => {
    const store = new HuntRunStore(root())
    const created = store.create({
      runId: "run-1",
      threat: THREAT,
      startedBy: "soc-a",
      planner: "deepseek",
      startedAt: "2026-11-11T00:00:00.000Z",
    })
    assert.equal(created.revision, 1)
    assert.equal(created.state, "queued")

    const planning = store.update("run-1", 1, (current) => ({
      ...current,
      state: "planning",
      status: "planning the hunt",
      updatedAt: "2026-11-11T00:00:01.000Z",
    }))
    assert.equal(planning.revision, 2)
    assert.equal(store.get("run-1")?.state, "planning")
    assert.throws(
      () =>
        store.update("run-1", 1, (current) => ({
          ...current,
          state: "failed",
          updatedAt: "2026-11-11T00:00:02.000Z",
        })),
      StaleRunRevisionError,
    )
  })

  it("reads legacy flat artifacts without rewriting them", () => {
    const directory = root()
    const runs = join(directory, "runs")
    const store = new HuntRunStore(directory)
    store.create({
      runId: "placeholder",
      threat: THREAT,
      startedBy: "test",
      planner: "test",
      startedAt: "2026-11-11T00:00:00.000Z",
    })
    writeFileSync(
      join(runs, "legacy.json"),
      JSON.stringify({
        version: 1,
        runId: "legacy",
        threat: THREAT,
        state: "completed",
        startedAt: "2026-11-10T00:00:00.000Z",
        completedAt: "2026-11-10T00:01:00.000Z",
        status: "inconclusive",
        lines: ["verdict inconclusive"],
      }),
    )
    const legacy = store.get("legacy")
    assert.equal(legacy?.version, 2)
    assert.equal(legacy?.revision, 0)
    assert.equal(legacy?.state, "completed")
    assert.deepEqual(legacy?.lines, ["verdict inconclusive"])
  })
})

describe("durable event, approval and checkpoint stores", () => {
  it("sequences events and redacts secrets before persistence", () => {
    const directory = root()
    const events = new HuntEventStore(directory)
    events.append("run-events", {
      type: "run.created",
      at: "2026-11-11T00:00:00.000Z",
      payload: { message: "authorization: Bearer secret-token-value" },
    })
    events.append("run-events", {
      type: "phase.changed",
      at: "2026-11-11T00:00:01.000Z",
      payload: { state: "planning" },
    })
    const read = events.list("run-events")
    assert.deepEqual(read.map((event) => event.sequence), [1, 2])
    assert.doesNotMatch(JSON.stringify(read), /secret-token-value/)
    assert.match(readFileSync(join(directory, "runs", "run-events", "events.ndjson"), "utf8"), /redacted/)
  })

  it("records one immutable approval decision and makes retries idempotent", () => {
    const directory = root()
    const approvals = new HuntApprovalStore(directory)
    const request: HuntApprovalRequest = {
      version: 1,
      approvalId: "approval-1",
      runId: "run-approval",
      runRevision: 3,
      stepId: "step-evidence-1",
      kind: "evidence-search",
      status: "pending",
      reason: "raw evidence is required",
      toolName: "run_evidence_search",
      operation: "evidence",
      indexes: ["botsv1"],
      sourcetypes: ["XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"],
      lookbackSeconds: 3600,
      guardedSpl: "search index=botsv1 | head 5",
      risk: {
        usesAllIndexes: false,
        usesTransaction: false,
        usesJoin: false,
        usesMap: false,
        hasExplicitTimeBound: true,
        forbiddenCommands: [],
        evidence: [],
      },
      budgets: { maxRawEvents: 5, remainingSearches: 2 },
      requestDigest: "abc123",
      createdAt: "2026-11-11T00:00:00.000Z",
    }
    approvals.create(request)
    const decision = {
      kind: "allow-once" as const,
      operatorId: "soc-a",
      comment: "Scope and query reviewed.",
      decidedAt: "2026-11-11T00:01:00.000Z",
      idempotencyKey: "decision-1",
    }
    const first = approvals.decide("run-approval", "approval-1", 3, decision)
    const retry = approvals.decide("run-approval", "approval-1", 3, decision)
    assert.equal(first.status, "approved")
    assert.deepEqual(retry, first)
    assert.throws(
      () =>
        approvals.decide("run-approval", "approval-1", 3, {
          ...decision,
          idempotencyKey: "decision-2",
        }),
      /immutable decision/,
    )
    assert.equal(approvals.list("pending").length, 0)
    assert.equal(approvals.list("approved").length, 1)
  })

  it("requires monotonic checkpoint revisions", () => {
    const checkpoints = new HuntCheckpointStore(root())
    const first = checkpoints.save({
      version: 1,
      runId: "run-checkpoint",
      revision: 1,
      runRevision: 4,
      state: "awaiting-evidence-approval",
      nextStep: "execute-evidence",
      pendingApprovalId: "approval-1",
      plannerState: {},
      controllerState: {},
      executionReceipts: [],
      updatedAt: "2026-11-11T00:00:00.000Z",
    })
    assert.equal(first.revision, 1)
    assert.throws(() => checkpoints.save({ ...first, revision: 3 }), /advance by one/)
    assert.equal(checkpoints.get("run-checkpoint")?.nextStep, "execute-evidence")
  })
})

describe("the run store's parse cache", () => {
  it("reads a changed file again, whoever wrote it, and forgets a removed run", () => {
    const directory = root()
    const store = new HuntRunStore(directory)
    const created = store.create({ runId: "cached-1", threat: THREAT, startedBy: "soc", planner: "deepseek", startedAt: "2026-07-11T00:00:00.000Z" })
    assert.equal(store.get("cached-1"), store.get("cached-1"), "an unchanged file is not parsed again")
    const updated = store.update("cached-1", created.revision, (current) => ({ ...current, state: "planning", status: "planning" }))
    assert.equal(store.get("cached-1")?.state, "planning")
    // Another process rewrites the file: the cache follows the file, not its own last write.
    const path = join(directory, "runs", "cached-1", "run.json")
    const onDisk = JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>
    writeFileSync(path, JSON.stringify({ ...onDisk, status: "rewritten elsewhere", revision: updated.revision + 1 }))
    assert.equal(store.get("cached-1")?.status, "rewritten elsewhere")
    store.remove("cached-1")
    assert.equal(store.get("cached-1"), undefined)
    assert.deepEqual(store.list(), [])
  })
})

describe("the program bundle beside a run", () => {
  const BUNDLE = { huntId: "bundle-1", marker: "x".repeat(1000) } as unknown as HuntExecution

  it("is kept out of the run record, which only says the run has one", () => {
    const directory = root()
    const store = new HuntRunStore(directory)
    store.create({ runId: "bundle-1", threat: THREAT, startedBy: "soc", planner: "deepseek", startedAt: "2026-07-11T00:00:00.000Z" })
    assert.equal(store.programExecution("bundle-1"), undefined)
    store.writeProgramExecution("bundle-1", BUNDLE)
    assert.deepEqual(store.programExecution("bundle-1"), BUNDLE)
    assert.doesNotMatch(readFileSync(join(directory, "runs", "bundle-1", "run.json"), "utf8"), /marker/)
  })

  it("reads a bundle an older version embedded in run.json, and lists that run without it", () => {
    const directory = root()
    const store = new HuntRunStore(directory)
    store.create({ runId: "bundle-1", threat: THREAT, startedBy: "soc", planner: "deepseek", startedAt: "2026-07-11T00:00:00.000Z" })
    const path = join(directory, "runs", "bundle-1", "run.json")
    const onDisk = JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>
    writeFileSync(path, JSON.stringify({ ...onDisk, programExecution: BUNDLE }))
    const listed = store.get("bundle-1") as unknown as Record<string, unknown>
    assert.equal(listed["programEligible"], true)
    assert.equal(listed["programExecution"], undefined)
    assert.deepEqual(store.programExecution("bundle-1"), BUNDLE)
    // A later change to that run (a finding decision, say) keeps the bundle.
    store.update("bundle-1", 1, (current) => ({ ...current, status: "decided" }))
    assert.doesNotMatch(readFileSync(path, "utf8"), /marker/)
    assert.equal(store.get("bundle-1")?.programEligible, true)
    assert.deepEqual(store.programExecution("bundle-1"), BUNDLE)
  })
})

describe("the event store's reading", () => {
  const event = (type: "run.created" | "phase.changed", second: number) => ({ type, at: `2026-11-11T00:00:0${second}.000Z`, payload: { second } })

  it("reads only what another writer appended, waits for a line still being written, and starts over when the file is replaced", () => {
    const directory = root()
    const reader = new HuntEventStore(directory)
    const writer = new HuntEventStore(directory)
    writer.append("run-tail", event("run.created", 0))
    assert.deepEqual(reader.list("run-tail").map((entry) => entry.sequence), [1])
    writer.append("run-tail", event("phase.changed", 1))
    assert.deepEqual(reader.list("run-tail", 1).map((entry) => entry.sequence), [2])
    // Sequences continue from what the reader last saw on disk, not from its own appends.
    assert.equal(reader.append("run-tail", event("phase.changed", 2)).sequence, 3)
    const path = join(directory, "runs", "run-tail", "events.ndjson")
    const whole = readFileSync(path, "utf8")
    const lines = whole.trimEnd().split("\n")
    const fourth = JSON.stringify({ ...JSON.parse(lines[2] ?? "{}"), sequence: 4, eventId: "e4" })
    appendFileSync(path, fourth.slice(0, 20))
    assert.deepEqual(reader.list("run-tail").map((entry) => entry.sequence), [1, 2, 3])
    appendFileSync(path, `${fourth.slice(20)}\n`)
    assert.deepEqual(reader.list("run-tail").map((entry) => entry.sequence), [1, 2, 3, 4])
    writeFileSync(path, `${lines[0]}\n`)
    assert.deepEqual(reader.list("run-tail").map((entry) => entry.sequence), [1])
  })
})
