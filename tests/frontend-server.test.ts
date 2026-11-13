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
import { existsSync, mkdtempSync, readFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"

import { startFrontendServer, type RunningFrontendServer } from "../src/cli/frontend-server.ts"
import { FakeHuntPlanner, canonicalHuntScript } from "./support/scripted-planner.ts"
import type { HuntPlanner } from "../src/threat-hunting/autonomy/planner.ts"
import { HypothesisBuilder } from "../src/threat-hunting/planning/hypothesis-builder.ts"
import { ThreatInterpreter } from "../src/threat-hunting/planning/threat-interpreter.ts"
import { FakeKnowledgeProvider } from "./support/fake-knowledge-provider.ts"
import type { KnowledgeProvider } from "../src/threat-hunting/knowledge/knowledge-provider.ts"
import { FakeSplunkProvider } from "./support/fake-splunk-provider.ts"
import { NEEDS_DATABASE, withTestSchema } from "./support/test-database.ts"
import { unzip } from "./support/unzip.ts"
import { appendSummary, summaryWithFinding } from "./support/hunt-summary-fixture.ts"
import { HuntRunStore } from "../src/threat-hunting/runtime/run-store.ts"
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

/** A fresh script for each hunt, so two hunts on one server both investigate. */
function plannerPerHunt(): HuntPlanner {
  let current = planner()
  return {
    plannerId: current.plannerId,
    nextAction(state, signal) {
      if (state.recentActions.length === 0) current = planner()
      return current.nextAction(state, signal)
    },
  }
}

async function withServer<T>(
  run: (server: RunningFrontendServer, stateRoot: string) => Promise<T>,
  huntPlanner: HuntPlanner = planner(),
  env: Readonly<Record<string, string>> = {},
): Promise<T> {
  const directory = mkdtempSync(join(tmpdir(), "splunkth-ui-test-"))
  const server = await startFrontendServer({
    projectRoot: resolve("."),
    port: 0,
    token: TOKEN,
    env,
    proposalsDir: join(directory, "proposals"),
    programStore: join(directory, "program.json"),
    clock: NOW,
    dependencies: {
      splunk: new FakeSplunkProvider(),
      knowledge: knowledgeWithoutDetections(),
      planner: huntPlanner,
      now: NOW,
    },
  })
  try {
    return await run(server, directory)
  } finally {
    await server.close()
  }
}

/** A server whose cross-hunt index lives in a fresh schema of the test database. */
function withDatabaseServer<T>(run: (server: RunningFrontendServer) => Promise<T>): Promise<T> {
  return withTestSchema((url) => withServer(run, plannerPerHunt(), { SPLUNKTH_DATABASE_URL: url }))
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
      assert.match(page.text, /id="login-screen"/)
      assert.match(page.text, /id="account-menu"/)
      assert.match(page.text, /id="app-favicon"[^>]+href="\/icons\/favicon-dark\.svg"/)
      assert.match(page.text, />Agent Hunts</)
      assert.match(page.text, />Decision Queue</)
      assert.match(page.text, />Data Plane</)
      assert.match(page.text, />System Status</)
      assert.doesNotMatch(page.text, /private loopback/)
      const css = await call(server.url, "/styles/tokens.css", { token: null })
      assert.equal(css.status, 200)
      assert.match(css.text, /--bg-canvas/)
    })
  })

  test("serves a favicon for every console theme", async () => {
    await withServer(async (server) => {
      for (const theme of ["dark", "light", "graphite"]) {
        const favicon = await call(server.url, `/icons/favicon-${theme}.svg`, { token: null })
        assert.equal(favicon.status, 200)
        assert.match(favicon.text, /<svg/)
        assert.match(favicon.text, /aria-label="SplunkTH"/)
      }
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

  test("reads the planner's settings as a hunt does: an OpenAI-compatible server counts, with a key or as a local server", async () => {
    const status = async (env: Record<string, string>) => {
      const directory = mkdtempSync(join(tmpdir(), "splunkth-ui-status-test-"))
      const server = await startFrontendServer({ projectRoot: resolve("."), port: 0, token: TOKEN, env, proposalsDir: join(directory, "proposals"), programStore: join(directory, "program.json"), dependencies: { splunk: new FakeSplunkProvider(), now: NOW } })
      try {
        return (await call(server.url, "/api/status")).json.data as Record<string, unknown>
      } finally {
        await server.close()
      }
    }
    assert.deepEqual([(await status({ MODEL_API_KEY: "a-key-of-the-gateway", MODEL_BASE_URL: "https://models.example.test/v1" })).model, (await status({ MODEL_BASE_URL: "http://127.0.0.1:8000/v1" })).model], ["configured", "configured"])
    assert.equal((await status({ DEEPSEEK_API_KEY: "a-key" })).ready, true)
    // Extra headers that cannot be read leave no planner a hunt could call.
    assert.equal((await status({ MODEL_API_KEY: "a-key", MODEL_HEADERS: "not json" })).model, "not-configured")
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

/** Waits for a hunt to settle WITHOUT deciding anything on its behalf. */
async function waitWithoutDeciding(base: string, runId: string): Promise<Record<string, unknown>> {
  for (let attempt = 0; attempt < 300; attempt += 1) {
    const response = await call(base, `/api/hunts/${encodeURIComponent(runId)}`)
    assert.equal(response.status, 200)
    const artifact = response.json.data as Record<string, unknown>
    if (["completed", "failed", "cancelled", "denied", "awaiting-proposal-review"].includes(String(artifact.state))) {
      return artifact
    }
    assert.equal(artifact.pendingApproval, undefined, `run ${runId} stopped for a decision in state ${String(artifact.state)}`)
    await new Promise((resolveDelay) => setTimeout(resolveDelay, 10))
  }
  assert.fail(`hunt ${runId} did not settle`)
}

describe("frontend server — approval modes", () => {
  const body = { threat: THREAT, providerId: "deepseek", noExclusionsJustification: HUMAN_REASON }

  test("a deployment's ceiling refuses a higher mode and is told to the console", async () => {
    await withServer(
      async (server) => {
        const refused = await call(server.url, "/api/hunts", { method: "POST", body: { ...body, approvalMode: "auto" } })
        assert.equal(refused.status, 403, refused.text)
        assert.match(String(refused.json.error), /allows at most plan \(SPLUNKTH_MAX_APPROVAL_MODE\)/)

        const accepted = await call(server.url, "/api/hunts", { method: "POST", body: { ...body, approvalMode: "plan" } })
        assert.equal(accepted.status, 202, accepted.text)
        const runId = String((accepted.json.data as Record<string, unknown>).runId)
        const switched = await call(server.url, `/api/hunts/${encodeURIComponent(runId)}/mode`, {
          method: "POST",
          body: { mode: "auto", operatorId: "alice" },
        })
        assert.equal(switched.status, 403, switched.text)
        assert.equal((await call(server.url, "/api/hunts")).json.maxApprovalMode, "plan")
      },
      planner(),
      { SPLUNKTH_MAX_APPROVAL_MODE: "plan" },
    )
  })

  test("a ceiling that is not a mode stops the server from starting", async () => {
    await assert.rejects(
      withServer(async () => undefined, planner(), { SPLUNKTH_MAX_APPROVAL_MODE: "yes" }),
      /SPLUNKTH_MAX_APPROVAL_MODE must be manual, plan or auto/,
    )
  })

  test("a hunt started without a mode is manual", async () => {
    await withServer(async (server) => {
      const accepted = await call(server.url, "/api/hunts", { method: "POST", body })
      assert.equal(accepted.status, 202)
      const run = accepted.json.data as Record<string, unknown>
      assert.equal(run.approvalMode, "manual")
      assert.equal(run.state, "awaiting-plan-approval")
    })
  })

  test("a hunt started in auto mode finishes without a human decision, and every decision is on record", async () => {
    await withServer(async (server) => {
      const accepted = await call(server.url, "/api/hunts", { method: "POST", body: { ...body, approvalMode: "auto", operatorId: "alice" } })
      assert.equal(accepted.status, 202, accepted.text)
      const run = accepted.json.data as Record<string, unknown>
      assert.equal(run.approvalMode, "auto")
      assert.notEqual(run.state, "awaiting-plan-approval")
      const settled = await waitWithoutDeciding(server.url, String(run.runId))
      assert.ok(["completed", "awaiting-proposal-review"].includes(String(settled.state)), String(settled.status))
      const approvals = await call(server.url, "/api/approvals")
      const own = (approvals.json.data as Array<Record<string, unknown>>).filter((approval) => approval.runId === run.runId)
      assert.ok(own.some((approval) => approval.kind === "hunt-plan"))
      assert.ok(own.some((approval) => approval.kind === "evidence-search"), "the evidence search still left an approval record")
      for (const approval of own) {
        const decision = approval.decision as Record<string, unknown>
        assert.equal(approval.status, "approved")
        assert.equal(decision.automatic, true)
        assert.equal(decision.operatorId, "auto:alice")
      }
    })
  })

  test("plan mode stops once, at the plan", async () => {
    await withServer(async (server) => {
      const accepted = await call(server.url, "/api/hunts", { method: "POST", body: { ...body, approvalMode: "plan" } })
      const run = accepted.json.data as Record<string, unknown>
      assert.equal(run.state, "awaiting-plan-approval")
      const detail = await call(server.url, `/api/hunts/${encodeURIComponent(String(run.runId))}`)
      const waiting = detail.json.data as Record<string, unknown>
      const plan = waiting.pendingApproval as Record<string, unknown>
      const decided = await call(server.url, `/api/approvals/${encodeURIComponent(String(plan.approvalId))}/decision`, {
        method: "POST",
        body: { expectedRevision: waiting.revision, decision: "allow-once", operatorId: "alice", comment: "Plan reviewed.", idempotencyKey: "plan-mode-plan" },
      })
      assert.equal(decided.status, 200, decided.text)
      const settled = await waitWithoutDeciding(server.url, String(run.runId))
      assert.ok(["completed", "awaiting-proposal-review"].includes(String(settled.state)))
    })
  })

  test("refuses an unknown approval mode", async () => {
    await withServer(async (server) => {
      const refused = await call(server.url, "/api/hunts", { method: "POST", body: { ...body, approvalMode: "yolo" } })
      assert.equal(refused.status, 400)
      assert.match(String(refused.json.error), /approvalMode/)
    })
  })

  test("switching a waiting hunt to auto releases it", async () => {
    await withServer(async (server) => {
      const accepted = await call(server.url, "/api/hunts", { method: "POST", body })
      const run = accepted.json.data as Record<string, unknown>
      assert.equal(run.state, "awaiting-plan-approval")
      const changed = await call(server.url, `/api/hunts/${encodeURIComponent(String(run.runId))}/mode`, {
        method: "POST",
        body: { mode: "auto", operatorId: "soc-lead" },
      })
      assert.equal(changed.status, 200, changed.text)
      assert.equal((changed.json.data as Record<string, unknown>).approvalMode, "auto")
      const settled = await waitWithoutDeciding(server.url, String(run.runId))
      assert.ok(["completed", "awaiting-proposal-review"].includes(String(settled.state)))
      const events = await call(server.url, `/api/hunts/${encodeURIComponent(String(run.runId))}/events`)
      const change = (events.json.data as Array<{ type: string; payload: Record<string, unknown> }>).find((event) => event.type === "approval-mode.changed")
      assert.deepEqual(change?.payload, { from: "manual", to: "auto", operatorId: "soc-lead" })
    })
  })

  test("refuses a mode change that is malformed, anonymous, for an unknown hunt, or for a finished one", async () => {
    await withServer(async (server) => {
      const { artifact } = await startHunt(server.url, body)
      const path = `/api/hunts/${encodeURIComponent(String(artifact.runId))}/mode`
      const unknownMode = await call(server.url, path, { method: "POST", body: { mode: "fast", operatorId: "alice" } })
      assert.equal(unknownMode.status, 400)
      assert.match(String(unknownMode.json.error), /mode/)
      const anonymous = await call(server.url, path, { method: "POST", body: { mode: "auto" } })
      assert.equal(anonymous.status, 400)
      assert.match(String(anonymous.json.error), /operatorId/)
      const missing = await call(server.url, "/api/hunts/no-such-run/mode", { method: "POST", body: { mode: "auto", operatorId: "alice" } })
      assert.equal(missing.status, 404)
      if (["completed", "failed", "cancelled", "denied"].includes(String(artifact.state))) {
        const finished = await call(server.url, path, { method: "POST", body: { mode: "auto", operatorId: "alice" } })
        assert.equal(finished.status, 409)
      }
    })
  })
})

describe("frontend server — hunt graph", () => {
  const body = { threat: THREAT, providerId: "deepseek", noExclusionsJustification: HUMAN_REASON }

  test("serves the graph of a hunt: queries, the telemetry they searched, entities and findings", async () => {
    await withServer(async (server) => {
      const { artifact } = await startHunt(server.url, body)
      const response = await call(server.url, `/api/hunts/${encodeURIComponent(String(artifact.runId))}/graph`)
      assert.equal(response.status, 200, response.text)
      const graph = response.json.data as {
        runId: string
        version: string
        live: boolean
        nodes: Array<{ id: string; kind: string; label: string; state: string; code?: string; facts: Array<{ name: string; value: string }> }>
        edges: Array<{ from: string; to: string; kind: string }>
      }
      assert.equal(graph.runId, artifact.runId)
      assert.equal(graph.live, false)
      const kinds = new Set(graph.nodes.map((node) => node.kind))
      for (const kind of ["run", "hypothesis", "query", "telemetry", "entity", "analysis"]) {
        assert.ok(kinds.has(kind), `the graph has no ${kind} node; kinds: ${[...kinds].join(", ")}`)
      }
      const queries = graph.nodes.filter((node) => node.kind === "query")
      for (const query of queries) {
        assert.equal(typeof query.code, "string", `${query.label} carries its guarded SPL`)
        assert.ok(graph.edges.some((edge) => edge.from === query.id && edge.kind === "searches"), `${query.label} is linked to telemetry`)
      }
      const aggregate = queries.find((query) => query.facts.some((fact) => fact.name === "Entities surfaced"))
      assert.notEqual(aggregate, undefined, "an aggregate reports how many entities it surfaced")
      assert.ok(graph.edges.some((edge) => edge.from === aggregate!.id && edge.kind === "surfaced"))
      assert.ok(graph.edges.some((edge) => edge.kind === "drills"), "an evidence search is linked from the entity it drilled into")
      const findings = graph.nodes.filter((node) => node.kind === "analysis")
      assert.ok(findings.every((finding) => finding.facts.some((fact) => fact.name === "Finding" && finding.label.startsWith(fact.value.slice(0, 20)))))
      for (const assessed of graph.edges.filter((edge) => edge.kind === "assessed")) {
        assert.equal(graph.nodes.find((node) => node.id === assessed.to)?.kind, "analysis")
        assert.notEqual(graph.nodes.find((node) => node.id === assessed.from)?.kind, "entity")
      }
      for (const edge of graph.edges) {
        assert.ok(graph.nodes.some((node) => node.id === edge.from) && graph.nodes.some((node) => node.id === edge.to))
      }
    })
  })

  test("answers unchanged when the caller already has this version", async () => {
    await withServer(async (server) => {
      const { artifact } = await startHunt(server.url, body)
      const path = `/api/hunts/${encodeURIComponent(String(artifact.runId))}/graph`
      const first = await call(server.url, path)
      const version = String((first.json.data as Record<string, unknown>).version)
      const again = await call(server.url, `${path}?version=${encodeURIComponent(version)}`)
      assert.equal(again.status, 200)
      assert.deepEqual(again.json.data, { runId: artifact.runId, version, unchanged: true })
      const stale = await call(server.url, `${path}?version=0:0`)
      assert.ok(Array.isArray((stale.json.data as Record<string, unknown>).nodes))
    })
  })

  test("the graph of a hunt that has not started is its run node", async () => {
    await withServer(async (server) => {
      const accepted = await call(server.url, "/api/hunts", { method: "POST", body })
      const run = accepted.json.data as Record<string, unknown>
      const response = await call(server.url, `/api/hunts/${encodeURIComponent(String(run.runId))}/graph`)
      const graph = response.json.data as { live: boolean; nodes: Array<{ id: string }> }
      assert.equal(graph.live, true)
      assert.deepEqual(graph.nodes.map((node) => node.id), ["run"])
    })
  })

  test("is behind the token and answers 404 for an unknown hunt", async () => {
    await withServer(async (server) => {
      assert.equal((await call(server.url, "/api/hunts/no-such-run/graph")).status, 404)
      assert.equal((await call(server.url, "/api/hunts/no-such-run/graph", { token: null })).status, 401)
    })
  })

  test("relates two hunts through the telemetry and entities both met", { skip: NEEDS_DATABASE }, async () => {
    await withDatabaseServer(async (server) => {
      const first = String((await startHunt(server.url, body)).artifact.runId)
      const second = String((await startHunt(server.url, body)).artifact.runId)
      const response = await call(server.url, `/api/hunts/${encodeURIComponent(second)}/graph/related`)
      assert.equal(response.status, 200, response.text)
      const related = response.json.data as {
        runId: string
        nodes: Record<string, Array<{ runId: string; how: string }>>
        runs: Array<{ runId: string; distance: number; shared: number }>
      }
      assert.equal(related.runId, second)
      assert.deepEqual(related.runs.map((run) => [run.runId, run.distance]), [[first, 1]])
      assert.ok((related.runs[0]?.shared ?? 0) >= 2, "the hunts share telemetry and at least one entity")
      const kinds = new Set(Object.keys(related.nodes).map((id) => id.split(":")[0]))
      assert.ok(kinds.has("tel") && kinds.has("ent"), [...kinds].join(", "))
      for (const meetings of Object.values(related.nodes)) {
        assert.deepEqual(meetings.map((meeting) => meeting.runId), [first])
      }
    })
  })

  test("serves all hunts as one graph, with the same unchanged answer", { skip: NEEDS_DATABASE }, async () => {
    await withDatabaseServer(async (server) => {
      assert.equal(server.crossHunt, "ready")
      const first = String((await startHunt(server.url, body)).artifact.runId)
      const second = String((await startHunt(server.url, body)).artifact.runId)
      const response = await call(server.url, "/api/graph")
      assert.equal(response.status, 200, response.text)
      const graph = response.json.data as {
        runId: string
        version: string
        nodes: Array<{ id: string; kind: string }>
        edges: Array<{ from: string; to: string }>
      }
      assert.equal(graph.runId, "*")
      assert.deepEqual(
        graph.nodes.filter((node) => node.kind === "run").map((node) => node.id).sort(),
        [`run:${first}`, `run:${second}`].sort(),
      )
      const shared = graph.nodes.filter((node) => node.kind !== "run")
      assert.ok(shared.length > 0)
      for (const node of shared) {
        assert.equal(graph.edges.filter((edge) => edge.to === node.id).length, 2, `${node.id} is linked from both hunts`)
      }
      const again = await call(server.url, `/api/graph?version=${encodeURIComponent(graph.version)}`)
      assert.deepEqual(again.json.data, { runId: "*", version: graph.version, unchanged: true })
    })
  })

  test("answers 503 for the cross-hunt graph without a database, and hunts still run", async () => {
    await withServer(async (server) => {
      assert.equal(server.crossHunt, "off")
      const runId = String((await startHunt(server.url, body)).artifact.runId)
      assert.equal((await call(server.url, `/api/hunts/${encodeURIComponent(runId)}/graph`)).status, 200)
      for (const path of ["/api/graph", `/api/hunts/${encodeURIComponent(runId)}/graph/related`]) {
        const response = await call(server.url, path)
        assert.equal(response.status, 503, response.text)
        assert.match(String(response.json.error), /cross-hunt graph is unavailable: no database is configured: set SPLUNKTH_DATABASE_URL/)
      }
    })
  })

  test("starts when the database cannot be reached, and says why without the password", async () => {
    await withServer(
      async (server) => {
        assert.match(server.crossHunt, /database connection was lost/)
        const response = await call(server.url, "/api/graph")
        assert.equal(response.status, 503, response.text)
        assert.ok(!response.text.includes("s3cret-pw") && !server.crossHunt.includes("s3cret-pw"))
      },
      planner(),
      { SPLUNKTH_DATABASE_URL: "postgres://nobody:s3cret-pw@127.0.0.1:1/none" },
    )
  })

  test("a database URL that cannot be read stops the server", async () => {
    await assert.rejects(
      withServer(async () => undefined, planner(), { SPLUNKTH_DATABASE_URL: "postgres://soc:pw@db.internal/x?sslmode=require" }),
      /sslmode must be disable or verify-full/,
    )
  })

  test("the cross-hunt routes are behind the token and answer 404 for an unknown hunt", async () => {
    await withServer(async (server) => {
      assert.equal((await call(server.url, "/api/hunts/no-such-run/graph/related")).status, 404)
      assert.equal((await call(server.url, "/api/hunts/no-such-run/graph/related", { token: null })).status, 401)
      assert.equal((await call(server.url, "/api/graph", { token: null })).status, 401)
    })
  })
})

describe("frontend server — hunt export", () => {
  const body = { threat: THREAT, providerId: "deepseek", noExclusionsJustification: HUMAN_REASON }
  const fetchExport = (base: string, runId: string, format: string, token: string | null = TOKEN): Promise<Response> =>
    fetch(`${base.replace(/\/+$/, "")}/api/hunts/${encodeURIComponent(runId)}/export?format=${format}`, {
      headers: token === null ? {} : { "X-SplunkTH-Token": token },
    })

  test("exports a hunt as a readable report, a structured record and a workbook", async () => {
    await withServer(async (server) => {
      const { artifact } = await startHunt(server.url, body)
      const runId = String(artifact.runId)

      const txt = await fetchExport(server.url, runId, "txt")
      assert.equal(txt.status, 200)
      assert.equal(txt.headers.get("content-type"), "text/plain; charset=utf-8")
      assert.equal(txt.headers.get("content-disposition"), `attachment; filename="splunkth-hunt-${runId}.txt"`)
      assert.equal(txt.headers.get("cache-control"), "no-store")
      const report = await txt.text()
      assert.match(report, /^SplunkTH hunt export\n\nSummary\n=======\nRun ID: /)
      assert.ok(report.includes(`Threat ID: ${THREAT.id}`) && report.includes(`Brief: ${THREAT.text}`))
      assert.match(report, /\nExported: 2026-09-01T00:00:00\.000Z\n/)
      for (const section of ["Findings", "Queries", "Entities", "Investigation ledger", "Trace"]) assert.ok(report.includes(`\n${section}\n${"=".repeat(section.length)}\n`))
      assert.match(report, /\n {4}SPL: (search|\|) /, "every query carries its guarded SPL")

      const json = await fetchExport(server.url, runId, "json")
      assert.equal(json.status, 200)
      assert.equal(json.headers.get("content-type"), "application/json; charset=utf-8")
      assert.equal(json.headers.get("content-disposition"), `attachment; filename="splunkth-hunt-${runId}.json"`)
      const record = (await json.json()) as {
        format: string; version: number; exportedAt: string; entitiesLeftOut: number
        run: Record<string, unknown>
        trace: Array<{ sequence: number; at: string; type: string; line: string }>
        queries: Array<Record<string, string>>; findings: Array<Record<string, string>>; entities: Array<Record<string, string>>
        ledger: { entries: Array<Record<string, unknown>>; omitted: number }
      }
      assert.equal(record.format, "splunkth-hunt-export")
      assert.equal(record.version, 1)
      assert.equal(record.run.runId, runId)
      assert.deepEqual(record.run.threat, THREAT)
      assert.equal(record.run.state, artifact.state)
      assert.equal(record.run.status, artifact.status)
      assert.equal(record.entitiesLeftOut, 0)
      const events = await call(server.url, `/api/hunts/${encodeURIComponent(runId)}/events`)
      assert.equal(record.trace.length, (events.json.data as unknown[]).length)
      assert.deepEqual(record.trace.map((line) => line.sequence), record.trace.map((_, index) => index + 1))
      assert.ok(record.queries.length > 0 && record.findings.length > 0 && record.entities.length > 0)
      for (const query of record.queries) {
        assert.equal(typeof query.spl, "string")
        assert.ok(query.Guard !== undefined && query.Status !== undefined && query.Window !== undefined, JSON.stringify(query))
      }

      const xlsx = await fetchExport(server.url, runId, "xlsx")
      assert.equal(xlsx.status, 200)
      assert.equal(xlsx.headers.get("content-type"), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
      assert.equal(xlsx.headers.get("content-disposition"), `attachment; filename="splunkth-hunt-${runId}.xlsx"`)
      const files = unzip(Buffer.from(await xlsx.arrayBuffer()))
      const workbook = files.get("xl/workbook.xml") ?? ""
      assert.deepEqual([...workbook.matchAll(/<sheet name="([^"]+)"/g)].map((match) => match[1]), ["Summary", "Trace", "Queries", "Findings", "Entities", "Ledger"])
      const rowsOf = (sheet: number): number => (files.get(`xl/worksheets/sheet${sheet}.xml`)?.match(/<row /g) ?? []).length
      assert.equal(rowsOf(2), record.trace.length + 1)
      assert.equal(rowsOf(3), record.queries.length + 1)
      assert.equal(rowsOf(4), record.findings.length + 1)
      assert.equal(rowsOf(5), record.entities.length + 1)
      // The ledger is exported whole: the page the console reads is a view of the same file.
      const ledgerTotal = ((await call(server.url, `/api/hunts/${encodeURIComponent(runId)}/ledger`)).json.data as { total: number }).total
      assert.ok(ledgerTotal > 0)
      assert.equal(record.ledger.entries.length, ledgerTotal)
      assert.equal(rowsOf(6), ledgerTotal + 1)
      assert.ok((files.get("xl/worksheets/sheet1.xml") ?? "").includes(runId))
      assert.ok((files.get("xl/worksheets/sheet3.xml") ?? "").includes(">SPL<"))
    })
  })

  test("the export is behind the token, refuses an unknown format and answers 404 for an unknown hunt", async () => {
    await withServer(async (server) => {
      const { artifact } = await startHunt(server.url, body)
      const runId = String(artifact.runId)
      assert.equal((await fetchExport(server.url, runId, "json", null)).status, 401)
      assert.equal((await fetchExport(server.url, runId, "json", "wrong-token-0123456789abcdef")).status, 401)
      const unknownFormat = await fetchExport(server.url, runId, "csv")
      assert.equal(unknownFormat.status, 400)
      assert.match(String(((await unknownFormat.json()) as { error: string }).error), /`format` must be one of: txt, json, xlsx/)
      assert.equal((await fetchExport(server.url, runId, "")).status, 400)
      assert.equal((await fetchExport(server.url, "no-such-run", "txt")).status, 404)
    })
  })
})

describe("frontend server — hunt list paging, stop and delete", () => {
  const seed = (stateRoot: string, count: number) => {
    const runs = new HuntRunStore(stateRoot)
    for (let index = 0; index < count; index += 1) {
      runs.create({
        runId: `seed-${String(index).padStart(2, "0")}`,
        threat: { ...THREAT, id: `seed-${index}` },
        startedBy: "test",
        planner: "deepseek",
        startedAt: new Date(Date.UTC(2026, 10, 1, 0, index)).toISOString(),
        state: "completed",
        status: "inconclusive",
      })
    }
  }

  test("pages the hunt list twenty at a time, newest first, and leaves the unpaged list as it was", async () => {
    await withServer(async (server, stateRoot) => {
      seed(stateRoot, 25)
      const first = await call(server.url, "/api/hunts?page=1&pageSize=20")
      assert.equal((first.json.data as unknown[]).length, 20)
      assert.deepEqual(first.json.page, { number: 1, size: 20, total: 25, pages: 2 })
      assert.equal((first.json.data as Record<string, string>[])[0]?.runId, "seed-24")
      const second = await call(server.url, "/api/hunts?page=2&pageSize=20")
      assert.deepEqual((second.json.data as Record<string, string>[]).map((run) => run.runId), ["seed-04", "seed-03", "seed-02", "seed-01", "seed-00"])
      // A page past the end is the last page.
      assert.equal(((await call(server.url, "/api/hunts?page=9&pageSize=20")).json.page as { number: number }).number, 2)
      const unpaged = await call(server.url, "/api/hunts")
      assert.equal(unpaged.json.page, undefined)
      assert.equal((unpaged.json.data as unknown[]).length, 25)
    })
  })

  test("deletes ended hunts and their records, answers each run for itself, and refuses one still running", async () => {
    await withServer(async (server, stateRoot) => {
      seed(stateRoot, 2)
      const waiting = await call(server.url, "/api/hunts", { method: "POST", body: { threat: THREAT, noExclusionsJustification: HUMAN_REASON, approvalMode: "manual" } })
      const waitingId = String((waiting.json.data as Record<string, unknown>).runId)
      const deleted = await call(server.url, "/api/hunts/delete", { method: "POST", body: { runIds: ["seed-00", "no-such-run", waitingId] } })
      assert.equal(deleted.status, 200)
      assert.equal(deleted.json.ok, false)
      const results = deleted.json.data as { runId: string; ok: boolean; error?: string }[]
      assert.deepEqual(results.map((result) => [result.runId, result.ok]), [["seed-00", true], ["no-such-run", false], [waitingId, false]])
      assert.match(results[2]?.error ?? "", /stop it before deleting it/)
      assert.equal(existsSync(join(stateRoot, "runs", "seed-00")), false)
      assert.equal((await call(server.url, "/api/hunts/seed-00")).status, 404)

      const stopped = await call(server.url, "/api/hunts/stop", { method: "POST", body: { runIds: [waitingId, "seed-01"] } })
      const stopResults = stopped.json.data as { runId: string; ok: boolean; error?: string }[]
      assert.deepEqual(stopResults.map((result) => [result.runId, result.ok]), [[waitingId, true], ["seed-01", false]])
      assert.match(stopResults[1]?.error ?? "", /terminal state/)
      assert.equal(((await call(server.url, `/api/hunts/${encodeURIComponent(waitingId)}`)).json.data as Record<string, string>).state, "cancelled")
      assert.equal((await call(server.url, "/api/hunts/delete", { method: "POST", body: { runIds: [waitingId] } })).json.ok, true)
      assert.equal((await call(server.url, "/api/hunts/stop", { method: "POST", body: { runIds: [] } })).status, 400)
    })
  })
})

describe("frontend server — planner provider", () => {
  test("a hunt with no providerId uses the configured OpenAI-compatible server when MODEL_* is set", async () => {
    await withServer(async (server) => {
      const { artifact } = await startHunt(server.url, { threat: THREAT, noExclusionsJustification: HUMAN_REASON })
      assert.equal(artifact.planner, "openai-compatible")
    }, planner(), { MODEL_BASE_URL: "http://127.0.0.1:9/v1", MODEL_API_KEY: "test-key" })
  })

  test("and DeepSeek when only DEEPSEEK_* is set", async () => {
    await withServer(async (server) => {
      const { artifact } = await startHunt(server.url, { threat: THREAT, noExclusionsJustification: HUMAN_REASON })
      assert.equal(artifact.planner, "deepseek")
    }, planner(), { DEEPSEEK_API_KEY: "test-key" })
  })
})

describe("frontend server — hunt summary and the proposed finding", () => {
  const body = { threat: THREAT, providerId: "deepseek", noExclusionsJustification: HUMAN_REASON }
  const AT = NOW().toISOString()
  const decide = (base: string, runId: string, payload: Record<string, unknown>, token?: string | null) =>
    call(base, `/api/hunts/${encodeURIComponent(runId)}/finding`, { method: "POST", body: payload, ...(token === undefined ? {} : { token }) })
  const runOf = async (base: string, runId: string): Promise<Record<string, any>> =>
    (await call(base, `/api/hunts/${encodeURIComponent(runId)}`)).json.data as Record<string, any>

  test("a finished hunt exposes the summary it wrote: statistics, what was traced, what is open", async () => {
    await withServer(async (server) => {
      const { artifact } = await startHunt(server.url, body)
      const run = await runOf(server.url, String(artifact.runId))
      const summary = run.summary as Record<string, any>
      assert.notEqual(summary, undefined, "the hunt wrote no summary")
      assert.equal(typeof summary.verdict.status, "string")
      assert.ok(String(run.status).startsWith(summary.verdict.status), `${run.status} / ${summary.verdict.status}`)
      assert.ok(summary.statistics.plannerTurns > 0)
      assert.equal(summary.statistics.searches.aggregate + summary.statistics.searches.evidence, summary.traced.searches.length)
      assert.ok(Array.isArray(summary.traced.entities) && Array.isArray(summary.traced.evidence) && Array.isArray(summary.open))
      // The list of runs stays light: the summary is on the run itself.
      const listed = (await call(server.url, "/api/hunts")).json.data as Record<string, unknown>[]
      assert.equal(listed[0]?.["summary"], undefined)
    })
  })

  test("checks one entity for a routine on the analyst's order and puts the result on the run's summary", async () => {
    await withServer(async (server, stateRoot) => {
      const { artifact } = await startHunt(server.url, body)
      const runId = String(artifact.runId)
      const order = (entityId: string) =>
        call(server.url, `/api/hunts/${encodeURIComponent(runId)}/routine`, { method: "POST", body: { entityId, operatorId: "analyst-1" } })

      // A run that predates routine checks does not say where its entities were seen.
      appendSummary(stateRoot, runId, summaryWithFinding(), AT)
      assert.equal((await order("src_ip:203.0.113.7")).status, 409)

      const summary = summaryWithFinding()
      appendSummary(stateRoot, runId, { ...summary, traced: { ...summary.traced, entities: [{ entityId: "src_ip:203.0.113.7", count: 412, source: "web/web:access", window: { earliest: "2026-08-10T00:00:00.000Z", latest: "2026-08-11T00:00:00.000Z" } }] } }, AT)
      assert.equal((await order("src_ip:10.9.9.9")).status, 404)
      const checked = await order("src_ip:203.0.113.7")
      assert.equal(checked.status, 200, checked.text)
      assert.equal((checked.json.data as Record<string, any>).check.verdict, "external")
      const run = await runOf(server.url, runId)
      assert.deepEqual(run.summary.traced.routine.map((check: Record<string, unknown>) => [check.entityId, check.verdict]), [["src_ip:203.0.113.7", "external"]])
      const events = (await call(server.url, `/api/hunts/${encodeURIComponent(runId)}/events`)).json.data as Record<string, any>[]
      assert.equal(events.filter((entry) => entry.type === "routine.checked")[0]?.payload.operatorId, "analyst-1")
    })
  })

  test("serves no API route the policy table does not name", async () => {
    await withServer(async (server) => {
      // A path that exists for another method, and one that exists nowhere: neither reaches a handler.
      for (const [method, path] of [["GET", "/api/hunts/run-1/cancel"], ["POST", "/api/hunts/run-1/ledger"], ["GET", "/api/whitelist/3/approve"], ["POST", "/api/nothing-here"]] as const) {
        const answer = await call(server.url, path, { method, ...(method === "POST" ? { body: {} } : {}) })
        assert.equal(answer.status, 404, `${method} ${path}`)
        assert.equal(answer.json.error, "unknown API route")
      }
    })
  })

  test("a finished hunt keeps a ledger of what it measured, and investigates one entity on the analyst's order", async () => {
    await withServer(async (server) => {
      const { artifact } = await startHunt(server.url, body)
      const runId = encodeURIComponent(String(artifact.runId))
      const ledger = await call(server.url, `/api/hunts/${runId}/ledger`)
      assert.equal(ledger.status, 200, ledger.text)
      const page = ledger.json.data as Record<string, any>
      assert.ok(page.total > 0, "the hunt measured no entity")
      assert.equal(page.rows.length, Math.min(page.total, 50))
      assert.equal(Object.values(page.counts as Record<string, number>).reduce((sum, count) => sum + count, 0), page.total)
      assert.equal((await call(server.url, `/api/hunts/${runId}/ledger?group=unknown`)).status, 400)
      assert.equal((await call(server.url, "/api/hunts/no-such-run/ledger")).status, 404)

      const order = (entityId: string) => call(server.url, `/api/hunts/${runId}/investigate`, { method: "POST", body: { entityId, operatorId: "analyst-1" } })
      assert.equal((await order("src_ip:10.9.9.9")).status, 404)
      const target = (page.rows as Record<string, any>[]).find((row) => row.source !== undefined)
      assert.notEqual(target, undefined, "no ranked entity to investigate")
      const investigated = await order(String(target!.entityId))
      assert.equal(investigated.status, 200, investigated.text)
      const result = investigated.json.data as Record<string, any>
      assert.equal(result.entityId, target!.entityId)
      assert.deepEqual((result.searches as Record<string, any>[]).slice(0, 2).map((search) => search.step), ["describe", "activity"])
      // The ledger now reads the entity as investigated, by whom.
      const after = (await call(server.url, `/api/hunts/${runId}/ledger?group=investigated&pageSize=200`)).json.data as Record<string, any>
      const row = (after.rows as Record<string, any>[]).find((entry) => entry.entityId === target!.entityId)
      assert.equal(row?.investigations.at(-1)?.by, "analyst-1")
      const events = (await call(server.url, `/api/hunts/${runId}/events`)).json.data as Record<string, any>[]
      assert.equal(events.filter((entry) => entry.type === "entity.investigated").length, 1)
    })
  })

  test("an entity whose value held a secret is listed and cannot be searched for again", async () => {
    await withServer(async (server, stateRoot) => {
      const { artifact } = await startHunt(server.url, body)
      const runId = String(artifact.runId)
      const runs = new HuntRunStore(stateRoot)
      const ledger = runs.ledger(runId)!
      const measured = ledger.entries.find((entry) => entry.source !== undefined)!
      // As a hunt would have ranked it: the store keeps the row without the secret.
      runs.writeLedger(runId, { ...ledger, entries: [{ ...measured, entityId: "uri_path:/reset?password=Hunter2!x", field: "uri_path", value: "/reset?password=Hunter2!x" }, ...ledger.entries] })
      const page = (await call(server.url, `/api/hunts/${encodeURIComponent(runId)}/ledger?pageSize=200`)).json.data as Record<string, any>
      const row = (page.rows as Record<string, any>[]).find((entry) => entry.field === "uri_path" && String(entry.value).startsWith("/reset"))
      assert.equal(row?.value, "/reset?password=[redacted]")
      const refused = await call(server.url, `/api/hunts/${encodeURIComponent(runId)}/investigate`, { method: "POST", body: { entityId: row?.entityId, operatorId: "analyst-1" } })
      assert.equal(refused.status, 409, refused.text)
      assert.match(String(refused.json.error), /held a secret, which the ledger does not keep/)
    })
  })

  test("records an answer per finding when the hunt proposed several", async () => {
    await withServer(async (server, stateRoot) => {
      const { artifact } = await startHunt(server.url, body)
      const runId = String(artifact.runId)
      const one = summaryWithFinding()
      const two = { ...one.finding!, entityId: "src_ip:198.51.100.4", value: "198.51.100.4" }
      appendSummary(stateRoot, runId, { ...one, finding: undefined, findings: [one.finding!, two] } as unknown as typeof one, AT)
      const before = await runOf(server.url, runId)
      const unnamed = await decide(server.url, runId, { expectedRevision: before.revision, reviewerId: "analyst-1", decision: "confirmed" })
      assert.equal(unnamed.status, 409)
      assert.match(String(unnamed.json.error), /several findings: name the one decided with `entityId`/)
      const decided = await decide(server.url, runId, { expectedRevision: before.revision, reviewerId: "analyst-1", decision: "rejected", entityId: "src_ip:198.51.100.4" })
      assert.equal(decided.status, 200, decided.text)
      const after = await runOf(server.url, runId)
      assert.deepEqual(Object.keys(after.findingDecisions), ["src_ip:198.51.100.4"])
      const first = await decide(server.url, runId, { expectedRevision: after.revision, reviewerId: "analyst-2", decision: "confirmed", entityId: "src_ip:203.0.113.7" })
      assert.equal(first.status, 200, first.text)
      assert.deepEqual(Object.keys((await runOf(server.url, runId)).findingDecisions).sort(), ["src_ip:198.51.100.4", "src_ip:203.0.113.7"])
      // A reviewer on the page loaded before both answers learns whose answer it is.
      const late = await decide(server.url, runId, { expectedRevision: before.revision, reviewerId: "analyst-3", decision: "confirmed", entityId: "src_ip:198.51.100.4" })
      assert.equal(late.status, 409)
      assert.equal((late.json.decision as { decidedBy: string }).decidedBy, "analyst-1")
    })
  })

  test("records the analyst's answer beside the proposal, once, without changing the verdict", async () => {
    await withServer(async (server, stateRoot) => {
      const { artifact } = await startHunt(server.url, body)
      const runId = String(artifact.runId)

      const none = await decide(server.url, runId, { expectedRevision: artifact.revision, reviewerId: "analyst-1", decision: "confirmed" })
      assert.equal(none.status, 409)
      assert.match(String(none.json.error), /proposed no finding/)

      appendSummary(stateRoot, runId, summaryWithFinding(), AT)
      const before = await runOf(server.url, runId)
      assert.equal(before.summary.finding.entityId, "src_ip:203.0.113.7")
      assert.equal(before.summary.finding.carriedByEvidence, false)
      assert.equal(before.findingDecisions, undefined)

      const decided = await decide(server.url, runId, { expectedRevision: before.revision, reviewerId: " analyst-1 ", decision: "confirmed", note: "matches the login logs" })
      assert.equal(decided.status, 200, decided.text)
      const after = await runOf(server.url, runId)
      assert.deepEqual(after.findingDecisions, { "src_ip:203.0.113.7": { decision: "confirmed", decidedBy: "analyst-1", decidedAt: AT, note: "matches the login logs" } })
      assert.equal(after.status, before.status)
      assert.equal(after.state, before.state)
      assert.equal(after.revision, before.revision + 1)

      const events = (await call(server.url, `/api/hunts/${encodeURIComponent(runId)}/events`)).json.data as Record<string, any>[]
      const event = events.filter((entry) => entry.type === "finding.decided")
      assert.equal(event.length, 1)
      assert.deepEqual(event[0]?.payload, { reviewerId: "analyst-1", decision: "confirmed", entityId: "src_ip:203.0.113.7", note: "matches the login logs" })

      const again = await decide(server.url, runId, { expectedRevision: after.revision, reviewerId: "analyst-2", decision: "rejected" })
      assert.equal(again.status, 409)
      assert.match(String(again.json.error), /already been decided/)
      assert.deepEqual(again.json.decision, { decision: "confirmed", decidedBy: "analyst-1", decidedAt: AT, note: "matches the login logs" })
      assert.equal((await runOf(server.url, runId)).findingDecisions["src_ip:203.0.113.7"].decidedBy, "analyst-1")
    })
  })

  test("a rejection is recorded the same way, and a note is optional", async () => {
    await withServer(async (server, stateRoot) => {
      const { artifact } = await startHunt(server.url, body)
      const runId = String(artifact.runId)
      appendSummary(stateRoot, runId, summaryWithFinding(), AT)
      const decided = await decide(server.url, runId, { expectedRevision: artifact.revision, reviewerId: "analyst-1", decision: "rejected" })
      assert.equal(decided.status, 200, decided.text)
      const data = decided.json.data as Record<string, any>
      assert.equal(data["findingDecisions"]["src_ip:203.0.113.7"]["decision"], "rejected")
      assert.equal("note" in data["findingDecisions"]["src_ip:203.0.113.7"], false)
    })
  })

  test("refuses a decision that is anonymous, malformed, stale, early, unauthenticated or for an unknown hunt", async () => {
    await withServer(async (server, stateRoot) => {
      const { artifact } = await startHunt(server.url, body)
      const runId = String(artifact.runId)
      appendSummary(stateRoot, runId, summaryWithFinding(), AT)
      const valid = { expectedRevision: artifact.revision, reviewerId: "analyst-1", decision: "confirmed" }

      assert.equal((await decide(server.url, runId, valid, null)).status, 401)
      assert.equal((await decide(server.url, "no-such-run", valid)).status, 404)
      const anonymous = await decide(server.url, runId, { ...valid, reviewerId: "  " })
      assert.equal(anonymous.status, 400)
      assert.match(String(anonymous.json.error), /`reviewerId` is required/)
      const unknown = await decide(server.url, runId, { ...valid, decision: "maybe" })
      assert.equal(unknown.status, 400)
      assert.match(String(unknown.json.error), /`decision` must be one of: confirmed, rejected/)
      assert.equal((await decide(server.url, runId, { ...valid, note: 7 })).status, 400)
      assert.equal((await decide(server.url, runId, { reviewerId: "analyst-1", decision: "confirmed" })).status, 400)
      const stale = await decide(server.url, runId, { ...valid, expectedRevision: Number(artifact.revision) + 5 })
      assert.equal(stale.status, 409)
      assert.equal(stale.json.currentRevision, artifact.revision)
      assert.equal((await runOf(server.url, runId)).findingDecisions, undefined, "a refused decision records nothing")

      // A hunt still waiting at its plan has not finished, whatever is on its trace.
      const waiting = (await call(server.url, "/api/hunts", { method: "POST", body })).json.data as Record<string, unknown>
      appendSummary(stateRoot, String(waiting.runId), summaryWithFinding(), AT)
      const early = await decide(server.url, String(waiting.runId), { ...valid, expectedRevision: waiting.revision })
      assert.equal(early.status, 409)
      assert.match(String(early.json.error), /has not finished/)
    })
  })

  test("the export carries the summary, the finding with its measurements, and the decision", async () => {
    await withServer(async (server, stateRoot) => {
      const { artifact } = await startHunt(server.url, body)
      const runId = String(artifact.runId)
      appendSummary(stateRoot, runId, summaryWithFinding(), AT)
      assert.equal((await decide(server.url, runId, { expectedRevision: artifact.revision, reviewerId: "analyst-1", decision: "confirmed", note: "seen" })).status, 200)
      const fetchExport = (format: string): Promise<Response> =>
        fetch(`${server.url.replace(/\/+$/, "")}/api/hunts/${encodeURIComponent(runId)}/export?format=${format}`, { headers: { "X-SplunkTH-Token": TOKEN } })

      const report = await (await fetchExport("txt")).text()
      assert.ok(report.includes("\nEvents counted: 24498\n") && report.includes("\nRaw events read: 10\n") && report.includes("\nPlanner turns: 7\n"))
      assert.ok(report.includes("\nNot established 1: the brief claims volume"))
      assert.ok(report.includes("\nFinding\n=======\nEntity: src_ip:203.0.113.7\n"))
      assert.ok(report.includes("\nKind: the planner's judgement of the measurements; a person decides\n"))
      assert.ok(report.includes("\nAnalyst decision: confirmed\nDecided by: analyst-1\n"))
      assert.ok(report.includes('\nMeasurements\n============\n- s2: 412 in count by src_ip within uri_path="/login" on web/web:access'))

      const record = (await (await fetchExport("json")).json()) as Record<string, any>
      assert.deepEqual(record.summary, summaryWithFinding())
      assert.deepEqual(record.findingDecisions, { "src_ip:203.0.113.7": { decision: "confirmed", decidedBy: "analyst-1", decidedAt: AT, note: "seen" } })

      const files = unzip(Buffer.from(await (await fetchExport("xlsx")).arrayBuffer()))
      const sheets = [...(files.get("xl/workbook.xml") ?? "").matchAll(/<sheet name="([^"]+)"/g)].map((match) => match[1])
      assert.deepEqual(sheets, ["Summary", "Finding", "Measurements", "Trace", "Queries", "Findings", "Entities", "Ledger"])
      const finding = files.get("xl/worksheets/sheet2.xml") ?? ""
      assert.ok(finding.includes("src_ip:203.0.113.7") && finding.includes("analyst-1") && finding.includes("One source sent every login request"))
      const measurements = files.get("xl/worksheets/sheet3.xml") ?? ""
      assert.equal((measurements.match(/<row /g) ?? []).length, 3)
      assert.ok(measurements.includes(">s2<") && measurements.includes(">Ratio to median<"))
      assert.ok(!/<f>/.test(finding + measurements), "no cell is a formula")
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

  test("keeps the browser favicon in sync with all three themes", () => {
    const source = readFileSync(resolve("frontend/js/app.js"), "utf8")
    assert.match(source, /const THEMES = \["dark", "light", "graphite"\]/)
    assert.match(source, /favicon\.href = `\/icons\/favicon-\$\{theme\}\.svg`/)
  })

  test("starts workspace panel captions with an uppercase letter", () => {
    const source = readFileSync(resolve("frontend/js/views.js"), "utf8")
    assert.match(source, /"Live health check of the Splunk plane"/)
    assert.match(source, /"Load the estate to count them"/)
    assert.match(source, /"Plan and evidence checkpoints"/)
    assert.match(source, /"Run a profile to measure it"/)
    assert.match(source, /sentenceCase\(gapBreakdown/)
    assert.match(source, /pill\(sentenceCase\(gap\.status\)\)/)
    assert.doesNotMatch(source, /"(?:live health check|load the estate|plan and evidence checkpoints|run a profile to measure it)/)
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

  test("shows the hunt's own summary before the trace and sends the analyst's answer to the finding route", () => {
    const source = readFileSync(resolve("frontend/js/views.js"), "utf8")
    assert.match(source, /shown\.summary,\s*shown\.hunt,\s*h\("div", \{ class: "tile-label trace-title" \}/)
    assert.match(source, /run\.summary === undefined \? null : huntSummary\(run/)
    assert.match(source, /\/api\/hunts\/\$\{encodeURIComponent\(run\.runId\)\}\/finding/)
    assert.match(source, /\/api\/hunts\/\$\{encodeURIComponent\(run\.runId\)\}\/routine/)
    // The server picks the planner from the deployment's configuration; the page never forces one.
    assert.doesNotMatch(source, /providerId:/)
    assert.match(source, /\/api\/hunts\/\$\{action\}/)
    assert.match(source, /\/api\/hunts\?page=\$\{historyPage\}&pageSize=\$\{HISTORY_PAGE_SIZE\}/)
    assert.match(source, /It does not change the hunt's verdict/)
    assert.match(source, /The planner's words/)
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

  test("keeps findings distinct and provides compare, fullscreen and collapsible graph controls", () => {
    const graph = readFileSync(resolve("frontend/js/hunt-graph.js"), "utf8")
    const renderer = readFileSync(resolve("frontend/js/graph3d.js"), "utf8")
    const views = readFileSync(resolve("frontend/js/views.js"), "utf8")
    const css = readFileSync(resolve("frontend/styles/app.css"), "utf8")
    assert.match(graph, /mergeHuntGraphs/)
    assert.match(graph, /searchGraphNodes/)
    // The entity limit is the person's choice, "All" by default, sent to the all-hunts graph.
    assert.match(graph, /"All"\)/)
    assert.match(graph, /\/api\/graph\?entities=/)
    assert.match(graph, /requestFullscreen/)
    assert.match(graph, /Selected hunts/)
    assert.match(renderer, /if \(node\.kind === "analysis"\) return palette\.analysis/)
    assert.match(views, /makeCollapsible/)
    assert.match(css, /\.graph-tile:fullscreen/)
    assert.match(css, /orientation: portrait/)
    assert.match(css, /min-width: 1800px/)
  })
})
