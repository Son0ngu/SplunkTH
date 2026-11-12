/**
 * Approval modes: how much of a hunt a person pre-approves.
 *
 * `manual` stops at every checkpoint, `plan` stops at the plan only, `auto`
 * stops at neither. A scope expansion and an unusual query stop in every mode.
 */

import assert from "node:assert/strict"
import { mkdtempSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { describe, it } from "node:test"

import { autoAccept, capMode, parseApprovalMode, parseMaxApprovalMode } from "../../src/threat-hunting/runtime/approval-mode.ts"
import { HuntJobService, type HuntJobRunner } from "../../src/threat-hunting/runtime/job-service.ts"
import type { HuntApprovalMode, HuntApprovalRisk } from "../../src/threat-hunting/runtime/types.ts"
import type { ThreatInput } from "../../src/threat-hunting/types/threat.ts"

const THREAT: ThreatInput = {
  id: "approval-mode-test",
  kind: "threat-intelligence",
  title: "Unusual request volume",
  text: "One source sends far more requests than its peers.",
}

const NOW = (): Date => new Date("2026-11-12T00:00:00.000Z")
const EVIDENCE_SPL = "search index=web sourcetype=web:access src_ip=\"203.0.113.7\" | head 5"

const CLEAN_RISK: HuntApprovalRisk = {
  usesAllIndexes: false,
  usesTransaction: false,
  usesJoin: false,
  usesMap: false,
  hasExplicitTimeBound: false,
  forbiddenCommands: [],
  evidence: [],
}

async function eventually<T>(read: () => T | undefined, timeoutMs = 2_000): Promise<T> {
  const deadline = Date.now() + timeoutMs
  for (;;) {
    const value = read()
    if (value !== undefined) return value
    if (Date.now() >= deadline) throw new Error("timed out waiting for durable job state")
    await new Promise((resolve) => setTimeout(resolve, 10))
  }
}

/** A runner that asks for one raw-evidence search and reports what the gate answered. */
function evidenceRunner(options: { spl?: string; indexes?: readonly string[] } = {}): {
  runner: HuntJobRunner
  authorizations: string[]
} {
  const authorizations: string[] = []
  const spl = options.spl ?? EVIDENCE_SPL
  const runner: HuntJobRunner = async ({ actionExecutor, write }) => {
    write(`mcp-spl       query-1 — ${spl}`)
    const authorization = await actionExecutor.authorize({
      runId: "hunt-job",
      stepId: "query-1",
      operation: "evidence",
      indexes: options.indexes ?? ["web"],
      lookbackSeconds: 3600,
      guardedSpl: spl,
      maxRawEvents: 5,
      remainingSearches: 2,
      reason: "Read five events of the outlier source.",
    })
    authorizations.push(authorization.kind)
    if (authorization.kind === "allowed") write("mcp-result    query-1 — status=ok events=5 rows=5")
    return { exitCode: 0, status: authorization.kind === "allowed" ? "supported (concluded)" : "inconclusive (concluded)" }
  }
  return { runner, authorizations }
}

function service(
  runner: HuntJobRunner,
  options: { root?: string; maxApprovalMode?: HuntApprovalMode } = {},
): HuntJobService {
  const root = options.root ?? mkdtempSync(join(tmpdir(), "splunkth-approval-mode-"))
  return new HuntJobService({
    rootDirectory: root,
    workingDirectory: root,
    planIndexes: ["web"],
    now: NOW,
    runner,
    ...(options.maxApprovalMode === undefined ? {} : { maxApprovalMode: options.maxApprovalMode }),
  })
}

function completed(jobs: HuntJobService, runId: string) {
  return eventually(() => {
    const run = jobs.runs.get(runId)
    return run?.state === "completed" ? run : undefined
  })
}

describe("approval mode — the closed set", () => {
  it("parses the three modes and nothing else", () => {
    assert.equal(parseApprovalMode("manual"), "manual")
    assert.equal(parseApprovalMode("plan"), "plan")
    assert.equal(parseApprovalMode("auto"), "auto")
    assert.equal(parseApprovalMode("Auto"), undefined)
    assert.equal(parseApprovalMode("yolo"), undefined)
    assert.equal(parseApprovalMode(undefined), undefined)
  })

  it("manual accepts nothing by itself", () => {
    assert.equal(autoAccept("manual", { kind: "hunt-plan", risk: CLEAN_RISK }).kind, "ask")
    assert.equal(autoAccept("manual", { kind: "evidence-search", risk: CLEAN_RISK }).kind, "ask")
  })

  it("plan accepts evidence searches and leaves the plan to a person", () => {
    assert.equal(autoAccept("plan", { kind: "hunt-plan", risk: CLEAN_RISK }).kind, "ask")
    assert.equal(autoAccept("plan", { kind: "evidence-search", risk: CLEAN_RISK }).kind, "accept")
  })

  it("auto accepts the plan and evidence searches", () => {
    assert.equal(autoAccept("auto", { kind: "hunt-plan", risk: CLEAN_RISK }).kind, "accept")
    assert.equal(autoAccept("auto", { kind: "evidence-search", risk: CLEAN_RISK }).kind, "accept")
  })

  it("no mode accepts a scope expansion or a request for SOC context", () => {
    for (const mode of ["manual", "plan", "auto"] as const) {
      assert.equal(autoAccept(mode, { kind: "scope-expansion", risk: CLEAN_RISK }).kind, "ask")
      assert.equal(autoAccept(mode, { kind: "soc-context", risk: CLEAN_RISK }).kind, "ask")
    }
  })

  it("no mode accepts an unusual query, and the reason names what is unusual", () => {
    const risky: HuntApprovalRisk = { ...CLEAN_RISK, usesJoin: true, usesAllIndexes: true }
    const verdict = autoAccept("auto", { kind: "evidence-search", risk: risky })
    assert.equal(verdict.kind, "ask")
    assert.match(verdict.reason, /join/)
    assert.match(verdict.reason, /wildcard index/)
    const forbidden: HuntApprovalRisk = { ...CLEAN_RISK, forbiddenCommands: ["delete"] }
    assert.match(autoAccept("plan", { kind: "evidence-search", risk: forbidden }).reason, /delete/)
  })
})

describe("approval mode — the deployment's ceiling", () => {
  it("allows every mode when unset and refuses a value that is not a mode", () => {
    assert.equal(parseMaxApprovalMode(undefined), "auto")
    assert.equal(parseMaxApprovalMode("  "), "auto")
    assert.equal(parseMaxApprovalMode("plan"), "plan")
    assert.throws(() => parseMaxApprovalMode("always"), /SPLUNKTH_MAX_APPROVAL_MODE must be manual, plan or auto/)
  })

  it("caps a mode at the ceiling and leaves a lower one alone", () => {
    assert.equal(capMode("auto", "plan"), "plan")
    assert.equal(capMode("plan", "manual"), "manual")
    assert.equal(capMode("manual", "plan"), "manual")
    assert.equal(capMode("auto", "auto"), "auto")
  })

  it("refuses to start or switch a hunt above the ceiling", async () => {
    const jobs = service(evidenceRunner().runner, { maxApprovalMode: "plan" })
    assert.throws(
      () => jobs.submit({ threat: THREAT, startedBy: "soc-a", planner: "deepseek", approvalMode: "auto" }),
      /approval mode auto is not allowed: this deployment allows at most plan/,
    )
    assert.equal(jobs.runs.list().length, 0, "a refused hunt leaves no run behind")
    const run = jobs.submit({ threat: THREAT, startedBy: "soc-a", planner: "deepseek", approvalMode: "plan" })
    assert.throws(() => jobs.setApprovalMode({ runId: run.runId, mode: "auto", operatorId: "soc-a" }), /not allowed/)
    assert.equal(jobs.runs.get(run.runId)?.approvalMode, "plan")
    await jobs.close()
  })

  it("a hunt recorded in a higher mode acts in the allowed one after the ceiling drops", async () => {
    const root = mkdtempSync(join(tmpdir(), "splunkth-approval-mode-"))
    const before = service(evidenceRunner().runner, { root })
    const run = before.submit({ threat: THREAT, startedBy: "soc-a", planner: "deepseek", approvalMode: "plan" })
    await before.close()

    const { runner, authorizations } = evidenceRunner()
    const jobs = service(runner, { root, maxApprovalMode: "manual" })
    const plan = jobs.approvals.list("pending")[0]!
    await jobs.decideApproval({
      approvalId: plan.approvalId,
      expectedRevision: jobs.runs.get(run.runId)!.revision,
      decision: { kind: "allow-once", operatorId: "soc-a", comment: "Plan reviewed.", decidedAt: NOW().toISOString(), idempotencyKey: "plan-1" },
    })
    // Under the old ceiling the evidence search would have run by itself.
    const waiting = await eventually(() => jobs.approvals.list("pending").find((approval) => approval.kind === "evidence-search"))
    assert.equal(waiting.decision, undefined)
    assert.deepEqual(authorizations, [])
    await jobs.close()
  })
})

describe("approval mode — the job service", () => {
  it("manual is the default and waits at the plan", async () => {
    const { runner } = evidenceRunner()
    const jobs = service(runner)
    const run = jobs.submit({ threat: THREAT, startedBy: "soc-a", planner: "deepseek" })
    assert.equal(run.state, "awaiting-plan-approval")
    assert.equal(run.approvalMode, undefined)
    await jobs.close()
  })

  it("auto runs a hunt to its end without a human decision", async () => {
    const { runner, authorizations } = evidenceRunner()
    const jobs = service(runner)
    const run = jobs.submit({ threat: THREAT, startedBy: "soc-a", planner: "deepseek", approvalMode: "auto" })
    assert.notEqual(run.state, "awaiting-plan-approval")
    const done = await completed(jobs, run.runId)
    assert.equal(done.status, "supported (concluded)")
    assert.deepEqual(authorizations, ["allowed"])
    assert.equal(jobs.approvals.list("pending").length, 0)
    await jobs.close()
  })

  it("auto leaves a durable record of every decision it made", async () => {
    const { runner } = evidenceRunner()
    const jobs = service(runner)
    const run = jobs.submit({ threat: THREAT, startedBy: "soc-a", planner: "deepseek", approvalMode: "auto" })
    await completed(jobs, run.runId)
    const approvals = jobs.approvals.forRun(run.runId)
    assert.deepEqual(approvals.map((approval) => approval.kind).sort(), ["evidence-search", "hunt-plan"])
    for (const approval of approvals) {
      assert.equal(approval.status, "approved")
      assert.equal(approval.decision?.operatorId, "auto:soc-a")
      assert.equal(approval.decision?.automatic, true)
      assert.match(approval.decision?.comment ?? "", /auto mode set by soc-a/)
    }
    const evidence = approvals.find((approval) => approval.kind === "evidence-search")
    assert.equal(evidence?.guardedSpl, EVIDENCE_SPL)
    const decided = jobs.events.list(run.runId).filter((event) => event.type === "approval.decided")
    assert.equal(decided.length, 2)
    for (const event of decided) assert.equal((event.payload as { automatic?: boolean }).automatic, true)
    const requested = jobs.events.list(run.runId).filter((event) => event.type === "approval.requested")
    assert.equal(requested.length, 2, "an automatic decision still records the request it answered")
    await jobs.close()
  })

  it("plan waits for the plan, then accepts evidence searches inside it", async () => {
    const { runner, authorizations } = evidenceRunner()
    const jobs = service(runner)
    const run = jobs.submit({ threat: THREAT, startedBy: "soc-a", planner: "deepseek", approvalMode: "plan" })
    assert.equal(run.state, "awaiting-plan-approval")
    const plan = jobs.approvals.list("pending")[0]!
    await jobs.decideApproval({
      approvalId: plan.approvalId,
      expectedRevision: run.revision,
      decision: { kind: "allow-once", operatorId: "soc-a", comment: "Plan reviewed.", decidedAt: NOW().toISOString(), idempotencyKey: "plan-1" },
    })
    const done = await completed(jobs, run.runId)
    assert.equal(done.status, "supported (concluded)")
    assert.deepEqual(authorizations, ["allowed"])
    const evidence = jobs.approvals.forRun(run.runId).find((approval) => approval.kind === "evidence-search")
    assert.equal(evidence?.decision?.automatic, true)
    const planned = jobs.approvals.forRun(run.runId).find((approval) => approval.kind === "hunt-plan")
    assert.equal(planned?.decision?.operatorId, "soc-a")
    assert.equal(planned?.decision?.automatic, undefined)
    await jobs.close()
  })

  it("auto still stops for an index outside the plan", async () => {
    const { runner } = evidenceRunner({ indexes: ["secrets"], spl: "search index=secrets | head 5" })
    const jobs = service(runner)
    const run = jobs.submit({ threat: THREAT, startedBy: "soc-a", planner: "deepseek", approvalMode: "auto" })
    const waiting = await eventually(() => {
      const value = jobs.runs.get(run.runId)
      return value?.state === "awaiting-scope-approval" ? value : undefined
    })
    const pending = jobs.approvals.list("pending")
    assert.equal(pending.length, 1)
    assert.equal(pending[0]?.kind, "scope-expansion")
    assert.equal(waiting.pendingApprovalId, pending[0]?.approvalId)
    await jobs.close()
  })

  it("auto still stops for an unusual query", async () => {
    const { runner } = evidenceRunner({ spl: "search index=web | join src_ip [search index=web] | head 5" })
    const jobs = service(runner)
    const run = jobs.submit({ threat: THREAT, startedBy: "soc-a", planner: "deepseek", approvalMode: "auto" })
    const waiting = await eventually(() => {
      const value = jobs.runs.get(run.runId)
      return value?.state === "awaiting-evidence-approval" ? value : undefined
    })
    assert.equal(jobs.approvals.get(run.runId, waiting.pendingApprovalId ?? "")?.status, "pending")
    await jobs.close()
  })

  it("switching a waiting hunt to auto accepts what is pending", async () => {
    const { runner, authorizations } = evidenceRunner()
    const jobs = service(runner)
    const run = jobs.submit({ threat: THREAT, startedBy: "soc-a", planner: "deepseek" })
    assert.equal(run.state, "awaiting-plan-approval")
    const changed = jobs.setApprovalMode({ runId: run.runId, mode: "auto", operatorId: "soc-lead" })
    assert.equal(changed.approvalMode, "auto")
    assert.equal(changed.approvalModeSetBy, "soc-lead")
    const done = await completed(jobs, run.runId)
    assert.equal(done.status, "supported (concluded)")
    assert.deepEqual(authorizations, ["allowed"])
    const decisions = jobs.approvals.forRun(run.runId).map((approval) => approval.decision?.operatorId)
    assert.deepEqual(decisions, ["auto:soc-lead", "auto:soc-lead"])
    const event = jobs.events.list(run.runId).find((entry) => entry.type === "approval-mode.changed")
    assert.deepEqual(event?.payload, { from: "manual", to: "auto", operatorId: "soc-lead" })
    await jobs.close()
  })

  it("switching to plan releases a hunt that waits on an evidence search", async () => {
    const { runner } = evidenceRunner()
    const jobs = service(runner)
    const run = jobs.submit({ threat: THREAT, startedBy: "soc-a", planner: "deepseek" })
    const plan = jobs.approvals.list("pending")[0]!
    await jobs.decideApproval({
      approvalId: plan.approvalId,
      expectedRevision: run.revision,
      decision: { kind: "allow-once", operatorId: "soc-a", comment: "Plan reviewed.", decidedAt: NOW().toISOString(), idempotencyKey: "plan-2" },
    })
    await eventually(() => (jobs.runs.get(run.runId)?.state === "awaiting-evidence-approval" ? true : undefined))
    jobs.setApprovalMode({ runId: run.runId, mode: "plan", operatorId: "soc-a" })
    const done = await completed(jobs, run.runId)
    assert.equal(done.status, "supported (concluded)")
    await jobs.close()
  })

  it("switching back to manual stops the next evidence search", async () => {
    const { runner } = evidenceRunner()
    const jobs = service(runner)
    const run = jobs.submit({ threat: THREAT, startedBy: "soc-a", planner: "deepseek", approvalMode: "plan" })
    jobs.setApprovalMode({ runId: run.runId, mode: "manual", operatorId: "soc-a" })
    const plan = jobs.approvals.list("pending")[0]!
    await jobs.decideApproval({
      approvalId: plan.approvalId,
      expectedRevision: jobs.runs.get(run.runId)!.revision,
      decision: { kind: "allow-once", operatorId: "soc-a", comment: "Plan reviewed.", decidedAt: NOW().toISOString(), idempotencyKey: "plan-3" },
    })
    const waiting = await eventually(() => {
      const value = jobs.runs.get(run.runId)
      return value?.state === "awaiting-evidence-approval" ? value : undefined
    })
    assert.equal(waiting.approvalMode, "manual")
    await jobs.close()
  })

  it("setting the same mode again changes nothing", async () => {
    const { runner } = evidenceRunner()
    const jobs = service(runner)
    const run = jobs.submit({ threat: THREAT, startedBy: "soc-a", planner: "deepseek" })
    const same = jobs.setApprovalMode({ runId: run.runId, mode: "manual", operatorId: "soc-a" })
    assert.equal(same.revision, run.revision)
    assert.equal(jobs.events.list(run.runId).some((event) => event.type === "approval-mode.changed"), false)
    await jobs.close()
  })

  it("refuses a mode change without an operator, on a finished hunt, and on an unknown hunt", async () => {
    const { runner } = evidenceRunner()
    const jobs = service(runner)
    const run = jobs.submit({ threat: THREAT, startedBy: "soc-a", planner: "deepseek", approvalMode: "auto" })
    assert.throws(() => jobs.setApprovalMode({ runId: run.runId, mode: "manual", operatorId: "  " }), /operatorId/)
    await completed(jobs, run.runId)
    assert.throws(() => jobs.setApprovalMode({ runId: run.runId, mode: "manual", operatorId: "soc-a" }), /finished/)
    assert.throws(() => jobs.setApprovalMode({ runId: "nope", mode: "auto", operatorId: "soc-a" }), /no such hunt run/)
    await jobs.close()
  })

  it("keeps structured trace data on the event its line produces", async () => {
    const jobs = service(async ({ write }) => {
      write("mcp-query     query-1 — aggregation guard=ALLOW status=pending", {
        query: { id: "query-1", stage: "aggregate", indexes: ["web"], sourcetypes: ["web:access"], groupBy: ["src_ip"], entities: [] },
      })
      write("mcp-result    query-1 — status=ok events=10 rows=2", {
        result: { id: "query-1", status: "ok", totalEvents: 10, returnedRows: 2, entities: [{ field: "src_ip", value: "203.0.113.7", count: 8 }] },
      })
      return { exitCode: 0, status: "inconclusive (concluded)" }
    })
    const run = jobs.submit({ threat: THREAT, startedBy: "soc-a", planner: "deepseek", approvalMode: "auto" })
    await completed(jobs, run.runId)
    const events = jobs.events.list(run.runId)
    const started = events.find((event) => event.type === "query.started")
    const payload = started?.payload as { line: string; query: { groupBy: string[] } }
    assert.match(payload.line, /^mcp-query/)
    assert.deepEqual(payload.query.groupBy, ["src_ip"])
    const finished = events.find((event) => event.type === "query.completed")
    assert.equal((finished?.payload as { result: { totalEvents: number } }).result.totalEvents, 10)
    await jobs.close()
  })
})
