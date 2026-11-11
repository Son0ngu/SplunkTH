/**
 * The local frontend API — REST over loopback, asserted offline.
 *
 * The server is the only new edge: it wraps the SAME functions the CLI calls.
 * These tests drive that edge with the synthetic providers, check the token
 * boundary, the refusal paths, the static assets and the human-decision route.
 * Nothing here contacts a network beyond 127.0.0.1.
 */

import { test, describe } from "node:test"
import assert from "node:assert/strict"
import { mkdtempSync, readFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"

import { startFrontendServer, type RunningFrontendServer } from "../src/cli/frontend-server.ts"
import { FakeHuntPlanner, canonicalHuntScript } from "./support/scripted-planner.ts"
import { HypothesisBuilder } from "../src/threat-hunting/planning/hypothesis-builder.ts"
import { ThreatInterpreter } from "../src/threat-hunting/planning/threat-interpreter.ts"
import { FakeKnowledgeProvider } from "./support/fake-knowledge-provider.ts"
import type { KnowledgeProvider } from "../src/threat-hunting/knowledge/knowledge-provider.ts"
import { FakeSplunkProvider } from "./support/fake-splunk-provider.ts"
import type { ThreatInput } from "../src/threat-hunting/types/threat.ts"

const TOKEN = "test-token-0123456789abcdef"
const NOW = (): Date => new Date("2026-09-01T00:00:00.000Z")

const THREAT: ThreatInput = {
  id: "ui-threat",
  kind: "threat-intelligence",
  title: "Suspicious host process execution",
  text: "powershell.exe executes with a suspicious command line on a host.",
}

const HUMAN_REASON =
  "The rule names one process and the estate has no benign producer that matches it, " +
  "so an exclusion list would suppress nothing this environment runs."

function planner(): FakeHuntPlanner {
  const behavior = new ThreatInterpreter().interpret(THREAT)
  const seeded = new HypothesisBuilder().build(THREAT, behavior)
  return new FakeHuntPlanner(
    canonicalHuntScript(seeded.id).map((action) =>
      action.type === "FORM_HYPOTHESIS" ? { ...action, statement: seeded.statement } : action,
    ),
  )
}

function knowledgeWithoutDetections(): KnowledgeProvider {
  const base = new FakeKnowledgeProvider()
  return {
    sourceId: base.sourceId,
    lookupTelemetry: (concepts) => base.lookupTelemetry(concepts),
    lookupFields: (subject) => base.lookupFields(subject),
    lookupSearchGuidelines: (topic) => base.lookupSearchGuidelines(topic),
    lookupExistingDetections: async () => [],
    lookupDataModels: (subject) => base.lookupDataModels(subject),
  }
}

async function withServer<T>(run: (server: RunningFrontendServer) => Promise<T>): Promise<T> {
  const directory = mkdtempSync(join(tmpdir(), "splunkth-ui-test-"))
  const server = await startFrontendServer({
    projectRoot: resolve("."),
    port: 0,
    token: TOKEN,
    env: {},
    proposalsDir: join(directory, "proposals"),
    programStore: join(directory, "program.json"),
    clock: NOW,
    dependencies: {
      splunk: new FakeSplunkProvider(),
      knowledge: knowledgeWithoutDetections(),
      planner: planner(),
      now: NOW,
    },
  })
  try {
    return await run(server)
  } finally {
    await server.close()
  }
}

async function call(
  base: string,
  path: string,
  options: { token?: string | null; method?: string; body?: unknown } = {},
): Promise<{ status: number; json: Record<string, unknown>; text: string }> {
  const token = options.token === undefined ? TOKEN : options.token
  const response = await fetch(`${base.replace(/\/+$/, "")}${path}`, {
    method: options.method ?? "GET",
    headers: {
      ...(token === null ? {} : { "X-SplunkTH-Token": token }),
      ...(options.body === undefined ? {} : { "Content-Type": "application/json" }),
    },
    ...(options.body === undefined ? {} : { body: JSON.stringify(options.body) }),
  })
  const text = await response.text()
  let json: Record<string, unknown> = {}
  try {
    json = JSON.parse(text) as Record<string, unknown>
  } catch {
    // static assets are not JSON
  }
  return { status: response.status, json, text }
}

async function waitForRun(base: string, runId: string): Promise<Record<string, unknown>> {
  for (let attempt = 0; attempt < 200; attempt += 1) {
    const response = await call(base, `/api/hunts/${encodeURIComponent(runId)}`)
    assert.equal(response.status, 200)
    const artifact = response.json.data as Record<string, unknown>
    if (["completed", "failed", "cancelled", "denied", "awaiting-proposal-review"].includes(String(artifact.state))) {
      return artifact
    }
    if (["awaiting-plan-approval", "awaiting-evidence-approval"].includes(String(artifact.state))) {
      const approval = artifact.pendingApproval as Record<string, unknown> | undefined
      assert.notEqual(approval, undefined, `run ${runId} is waiting without an approval artifact`)
      const decision = await call(base, `/api/approvals/${encodeURIComponent(String(approval!.approvalId))}/decision`, {
        method: "POST",
        body: {
          expectedRevision: artifact.revision,
          decision: "allow-once",
          operatorId: "test-soc",
          comment: "Exact plan or guarded query approved by the integration test SOC.",
          idempotencyKey: `test-${runId}-${attempt}`,
        },
      })
      assert.equal(decision.status, 200, decision.text)
    }
    await new Promise((resolveDelay) => setTimeout(resolveDelay, 10))
  }
  assert.fail(`hunt ${runId} did not settle`)
}

async function startHunt(
  base: string,
  body: Record<string, unknown>,
): Promise<{ accepted: Record<string, unknown>; artifact: Record<string, unknown> }> {
  const response = await call(base, "/api/hunts", { method: "POST", body })
  assert.equal(response.status, 202)
  assert.equal(response.json.ok, true)
  const accepted = response.json.data as Record<string, unknown>
  assert.equal(accepted.state, "awaiting-plan-approval")
  assert.equal(typeof accepted.runId, "string")
  return { accepted, artifact: await waitForRun(base, String(accepted.runId)) }
}

describe("frontend server — static shell and token boundary", () => {
  test("refuses a short token and a non-loopback host", async () => {
    await assert.rejects(
      () => startFrontendServer({ projectRoot: resolve("."), port: 0, token: "short" }),
      /at least 16/,
    )
    await assert.rejects(
      () => startFrontendServer({ projectRoot: resolve("."), port: 0, host: "0.0.0.0" }),
      /must be loopback/,
    )
  })

  test("serves the shell with the per-run token injected", async () => {
    await withServer(async (server) => {
      const page = await call(server.url, "/", { token: null })
      assert.equal(page.status, 200)
      assert.match(page.text, /<title>SplunkTH — AI Threat Hunting<\/title>/)
      assert.match(page.text, new RegExp(`content="${TOKEN}"`))
      const css = await call(server.url, "/styles/tokens.css", { token: null })
      assert.equal(css.status, 200)
      assert.match(css.text, /--bg-canvas/)
    })
  })

  test("refuses an API request without the token", async () => {
    await withServer(async (server) => {
      const response = await call(server.url, "/api/status", { token: null })
      assert.equal(response.status, 401)
      assert.equal(response.json.ok, false)
    })
  })

  test("reports the environment without exposing the endpoint", async () => {
    await withServer(async (server) => {
      const response = await call(server.url, "/api/status")
      assert.equal(response.status, 200)
      assert.equal(response.json.ok, true)
      const data = response.json.data as Record<string, unknown>
      assert.equal(data.environment, "live")
      assert.equal(data.evidence, "ready")
      assert.equal(data.tokenPresent, true)
      assert.equal(JSON.stringify(response.json).includes("SPLUNK_MCP_ENDPOINT"), false)
    })
  })

  test("does not report ready when evidence works but the model is not configured", async () => {
    const directory = mkdtempSync(join(tmpdir(), "splunkth-ui-status-test-"))
    const server = await startFrontendServer({
      projectRoot: resolve("."),
      port: 0,
      token: TOKEN,
      env: {},
      proposalsDir: join(directory, "proposals"),
      programStore: join(directory, "program.json"),
      dependencies: { splunk: new FakeSplunkProvider(), now: NOW },
    })
    try {
      const response = await call(server.url, "/api/status")
      const data = response.json.data as Record<string, unknown>
      assert.equal(data.evidence, "ready")
      assert.equal(data.model, "not-configured")
      assert.equal(data.ready, false)
    } finally {
      await server.close()
    }
  })
})

describe("frontend server — data plane and baseline", () => {
  test("data-all returns the synthetic estate's indexes", async () => {
    await withServer(async (server) => {
      const response = await call(server.url, "/api/data/all")
      assert.equal(response.status, 200)
      const lines = response.json.lines as string[]
      assert.ok(lines.some((line) => /^index\s+endpoint/.test(line)), lines.join("\n"))
      assert.ok(lines.some((line) => /^datamodel\s+Endpoint\.Processes/.test(line)))
    })
  })

  test("data-collect finds a field, and refuses a missing one without a fake answer", async () => {
    await withServer(async (server) => {
      const found = await call(server.url, "/api/data/collect?field=process_command_line")
      assert.equal(found.status, 200)
      assert.ok((found.json.lines as string[]).some((line) => /^match\s+index=endpoint/.test(line)))

      const missing = await call(server.url, "/api/data/collect?field=signature_status")
      assert.equal(missing.status, 200)
      assert.equal(missing.json.ok, false)
      assert.ok((missing.json.lines as string[]).some((line) => /^not-found/.test(line)))
    })
  })

  test("baseline profiles the synthetic estate", async () => {
    await withServer(async (server) => {
      const response = await call(server.url, "/api/baselines", {
        method: "POST",
        body: { index: "endpoint", concept: "process creation" },
      })
      assert.equal(response.status, 200)
      assert.equal(response.json.ok, true)
      assert.ok((response.json.lines as string[]).some((line) => /^baseline\s+profiled/.test(line)))
    })
  })
})

describe("frontend server — hunt to proposal to decision", () => {
  test("persists the plan gate, runs independently of the response, and exposes progress", async () => {
    const directory = mkdtempSync(join(tmpdir(), "splunkth-ui-disconnect-test-"))
    const splunk = new FakeSplunkProvider()
    const profileFields = splunk.profileFields.bind(splunk)
    let profileStartedResolve = (): void => {}
    const profileStarted = new Promise<void>((resolveStarted) => {
      profileStartedResolve = resolveStarted
    })
    let releaseProfile = (): void => {}
    const profileReleased = new Promise<void>((resolveProfile) => {
      releaseProfile = resolveProfile
    })
    let firstProfile = true
    splunk.profileFields = async (sourcetype, index) => {
      if (firstProfile) {
        firstProfile = false
        profileStartedResolve()
        await profileReleased
      }
      return await profileFields(sourcetype, index)
    }

    const server = await startFrontendServer({
      projectRoot: resolve("."),
      port: 0,
      token: TOKEN,
      env: {},
      proposalsDir: join(directory, "proposals"),
      programStore: join(directory, "program.json"),
      clock: NOW,
      dependencies: {
        splunk,
        knowledge: knowledgeWithoutDetections(),
        planner: planner(),
        now: NOW,
      },
    })

    const body = {
      threat: THREAT,
      providerId: "deepseek",
      noExclusionsJustification: HUMAN_REASON,
    }

    try {
      const acceptedResponse = await call(server.url, "/api/hunts", { method: "POST", body })
      assert.equal(acceptedResponse.status, 202)
      const accepted = acceptedResponse.json.data as Record<string, unknown>
      const runId = String(accepted.runId)
      assert.equal(accepted.state, "awaiting-plan-approval")
      const planDetail = await call(server.url, `/api/hunts/${encodeURIComponent(runId)}`)
      const planRun = planDetail.json.data as Record<string, unknown>
      const planApproval = planRun.pendingApproval as Record<string, unknown>
      const approved = await call(server.url, `/api/approvals/${encodeURIComponent(String(planApproval.approvalId))}/decision`, {
        method: "POST",
        body: {
          expectedRevision: planRun.revision,
          decision: "allow-once",
          operatorId: "alice",
          comment: "Approved bounded endpoint test plan.",
          idempotencyKey: "disconnect-plan-approval",
        },
      })
      assert.equal(approved.status, 200, approved.text)
      await profileStarted

      const running = await call(server.url, `/api/hunts/${encodeURIComponent(runId)}`)
      assert.equal(running.status, 200)
      assert.equal((running.json.data as Record<string, unknown>).state, "profiling")
      assert.match(String((running.json.data as Record<string, unknown>).status), /profiling/)
      assert.ok(
        ((running.json.data as Record<string, unknown>).lines as string[])
          .some((line) => /^phase\s+environment/.test(line)),
      )

      releaseProfile()
      const completed = await waitForRun(server.url, runId)
      assert.ok(["completed", "awaiting-proposal-review"].includes(String(completed.state)))
      assert.doesNotMatch(String(completed.status), /cancelled/i)
      const trace = completed.lines as string[]
      assert.ok(trace.some((line) => /^action\s+turn/.test(line)))
      assert.ok(trace.some((line) => /^mcp-query\s+/.test(line)))
      assert.ok(trace.some((line) => /^mcp-spl\s+/.test(line)))
      assert.ok(trace.some((line) => /^mcp-result\s+/.test(line)))
      assert.ok(trace.some((line) => /^analysis\s+/.test(line)))
      const eventsResponse = await call(server.url, `/api/hunts/${encodeURIComponent(runId)}/events`)
      const events = eventsResponse.json.data as Array<{ type: string; sequence: number; stepId?: string }>
      const started = events.find((event) => event.type === "query.started" && event.stepId !== undefined)
      assert.notEqual(started, undefined)
      const guarded = events.find((event) => event.type === "query.guarded" && event.stepId === started!.stepId)
      const permitted = events.find((event) => event.type === "permission.decided" && event.stepId === started!.stepId)
      assert.ok((guarded?.sequence ?? Infinity) < started!.sequence, "guard event must precede query start")
      assert.ok((permitted?.sequence ?? Infinity) < started!.sequence, "permission event must precede query start")
    } finally {
      releaseProfile()
      await server.close()
    }
  })

  test("writes a proposal, lists it, serves it, and records a human approval", async () => {
    await withServer(async (server) => {
      const { artifact: hunt } = await startHunt(server.url, {
        threat: THREAT,
        providerId: "deepseek",
        noExclusionsJustification: HUMAN_REASON,
      })
      assert.equal(hunt.exitCode, 0, (hunt.lines as string[]).join("\n"))
      const name = hunt.proposal
      assert.equal(typeof name, "string")

      const list = await call(server.url, "/api/proposals")
      assert.equal(list.status, 200)
      const entries = list.json.data as { name: string; status: string }[]
      assert.ok(entries.some((entry) => entry.name === name && entry.status === "awaiting-human"))

      const document = await call(server.url, `/api/proposal?name=${encodeURIComponent(String(name))}`)
      assert.equal(document.status, 200)
      const proposal = (document.json.data as Record<string, unknown>).document as Record<string, unknown>
      assert.equal(proposal.status, "awaiting-human")
      assert.match(String((proposal.ir as Record<string, unknown>).sourceSpl), /index=endpoint/)

      const review = await call(server.url, "/api/reviews", {
        method: "POST",
        body: { name, decision: "approve", reviewer: "alice" },
      })
      assert.equal(review.status, 200)
      const decision = review.json.data as Record<string, unknown>
      assert.equal(decision.kind, "recorded")
      assert.equal(decision.decision, "approved")
      assert.notEqual(decision.approved, undefined)

      const reviewed = await call(server.url, `/api/proposal?name=${encodeURIComponent(String(name))}`)
      const reviewRecord = (reviewed.json.data as Record<string, unknown>).review as Record<string, unknown>
      assert.equal(reviewRecord.decision, "approved")
      assert.equal(reviewRecord.reviewer, "alice")

      const repeated = await call(server.url, "/api/reviews", {
        method: "POST",
        body: { name, decision: "reject", reviewer: "mallory" },
      })
      assert.equal(repeated.status, 409)

      const reviewedList = await call(server.url, "/api/proposals")
      const reviewedEntries = reviewedList.json.data as { name: string; status: string }[]
      assert.ok(reviewedEntries.some((entry) => entry.name === name && entry.status === "approved"))
    })
  })

  test("persists run history and refuses browser-controlled store paths", async () => {
    await withServer(async (server) => {
      const { accepted, artifact: hunt } = await startHunt(server.url, {
        threat: THREAT,
        providerId: "deepseek",
        noExclusionsJustification: HUMAN_REASON,
      })
      assert.ok(["completed", "awaiting-proposal-review"].includes(String(hunt.state)))

      const history = await call(server.url, "/api/hunts")
      assert.equal(history.status, 200)
      assert.ok(
        (history.json.data as { runId?: string }[]).some((entry) => entry.runId === accepted.runId),
      )

      const queryPath = await call(server.url, "/api/program?store=linked/program.json")
      assert.equal(queryPath.status, 400)
      const bodyPath = await call(server.url, "/api/program/record", {
        method: "POST",
        body: { store: "linked/program.json", threat: THREAT },
      })
      assert.equal(bodyPath.status, 400)
    })
  })

  test("only an explicit cancellation stops a waiting hunt and clears its decision", async () => {
    await withServer(async (server) => {
      const accepted = await call(server.url, "/api/hunts", {
        method: "POST",
        body: { threat: THREAT, providerId: "deepseek" },
      })
      const run = accepted.json.data as Record<string, unknown>
      assert.equal(run.state, "awaiting-plan-approval")

      const cancelled = await call(server.url, `/api/hunts/${encodeURIComponent(String(run.runId))}/cancel`, {
        method: "POST",
        body: { expectedRevision: run.revision, operatorId: "alice", comment: "Incident owner closed the investigation." },
      })
      assert.equal(cancelled.status, 200, cancelled.text)
      assert.equal((cancelled.json.data as Record<string, unknown>).state, "cancelled")

      const queue = await call(server.url, "/api/approvals?status=pending")
      assert.equal((queue.json.data as unknown[]).length, 0)
    })
  })

  test("refuses an invalid threat and a traversal proposal name", async () => {
    await withServer(async (server) => {
      const invalid = await call(server.url, "/api/hunts", {
        method: "POST",
        body: { threat: { id: "x" } },
      })
      assert.equal(invalid.status, 400)

      const traversal = await call(server.url, "/api/proposal?name=../../etc/passwd")
      assert.equal(traversal.status, 404)
    })
  })

  test("refuses a decision without a named reviewer", async () => {
    await withServer(async (server) => {
      const { artifact: hunt } = await startHunt(server.url, {
        threat: THREAT,
        providerId: "deepseek",
        noExclusionsJustification: HUMAN_REASON,
      })
      const name = hunt.proposal
      const review = await call(server.url, "/api/reviews", {
        method: "POST",
        body: { name, decision: "approve", reviewer: "  " },
      })
      assert.equal(review.status, 400)
      assert.match(String(review.json.error), /reviewer/)
    })
  })
})

describe("frontend server — hunting program", () => {
  test("adds a completed agent run to the program without rerunning the hunt", async () => {
    await withServer(async (server) => {
      const { artifact: hunt } = await startHunt(server.url, {
        threat: THREAT,
        providerId: "deepseek",
        noExclusionsJustification: HUMAN_REASON,
      })
      assert.equal(hunt.programEligible, true)
      const handoff = await call(server.url, `/api/hunts/${encodeURIComponent(String(hunt.runId))}/program`, {
        method: "POST",
        body: {
          expectedRevision: hunt.revision,
          operatorId: "alice",
          disposition: "Retain this execution for detection coverage tracking.",
        },
      })
      assert.equal(handoff.status, 200, handoff.text)
      assert.equal(typeof (handoff.json.data as Record<string, unknown>).programRecordedAt, "string")

      const report = await call(server.url, "/api/program")
      assert.ok((report.json.lines as string[]).some((line) => /^metrics\s+hunts 1\b/.test(line)))
    })
  })

  test("records an execution and returns it through the configured program report", async () => {
    await withServer(async (server) => {
      const record = await call(server.url, "/api/program/record", {
        method: "POST",
        body: { threat: THREAT, providerId: "deepseek" },
      })
      assert.equal(record.status, 200)
      assert.equal(record.json.ok, true, (record.json.lines as string[]).join("\n"))

      const report = await call(server.url, "/api/program")
      assert.equal(report.status, 200)
      assert.equal(report.json.ok, true)
      assert.ok((report.json.lines as string[]).some((line) => /^metrics\s+hunts 1\b/.test(line)))
    })
  })
})

describe("frontend client contract", () => {
  test("keeps domain-level ok:false responses readable", () => {
    const source = readFileSync(resolve("frontend/js/api.js"), "utf8")
    assert.match(source, /if \(!response\.ok\)/)
    assert.doesNotMatch(source, /payload\.ok === false/)
  })

  test("uses the API aggregate readiness flag for the global runtime badge", () => {
    const source = readFileSync(resolve("frontend/js/app.js"), "utf8")
    assert.match(source, /const ready = data\.ready === true/)
  })

  test("polls a durable run and renders the guarded MCP trace", () => {
    const source = readFileSync(resolve("frontend/js/views.js"), "utf8")
    assert.match(source, /\/api\/hunts\/\$\{encodeURIComponent\(runId\)\}/)
    assert.match(source, /Live MCP trace/)
    assert.match(source, /mcp-spl/)
    assert.match(source, /analysis/)
    assert.match(source, /durable execution receipt/)
    assert.match(source, /Automatic replay is blocked/)
  })

  test("never stringifies absent optional panels as null", () => {
    const views = readFileSync(resolve("frontend/js/views.js"), "utf8")
    const app = readFileSync(resolve("frontend/js/app.js"), "utf8")
    const ui = readFileSync(resolve("frontend/js/ui.js"), "utf8")
    assert.match(ui, /export function replaceContent/)
    assert.match(ui, /child !== undefined && child !== null && child !== false/)
    assert.doesNotMatch(views, /\.replaceChildren\(/)
    assert.doesNotMatch(app, /\.replaceChildren\(/)
    assert.match(views, /replaceContent\(\s*result,/)
  })

  test("restores the newest durable run and stops polling a detached hunt tab", () => {
    const source = readFileSync(resolve("frontend/js/views.js"), "utf8")
    assert.match(source, /requestedRunId \?\? history\[0\]\?\.runId/)
    assert.match(source, /window\.history\.replaceState/)
    assert.match(source, /while \(result\.isConnected\)/)
    assert.match(source, /if \(!result\.isConnected\) return undefined/)
  })
})
