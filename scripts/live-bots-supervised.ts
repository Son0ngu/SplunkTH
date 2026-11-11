/**
 * Live release gate for the real SOC-supervised path.
 *
 * Uses the same loopback API as the browser, the configured DeepSeek planner
 * and the configured Splunk MCP endpoint. The named acceptance operator makes
 * each plan/evidence/scope decision explicitly; nothing is auto-deployed.
 */

import { mkdirSync, writeFileSync } from "node:fs"
import { join, resolve } from "node:path"

import { startFrontendServer } from "../src/cli/frontend-server.ts"
import { redactSecrets } from "../src/util/redact.ts"

const required = ["SPLUNK_MCP_ENDPOINT", "SPLUNK_MCP_INDEXES", "DEEPSEEK_API_KEY"] as const
const missing = required.filter((name) => (process.env[name]?.trim().length ?? 0) === 0)
if (missing.length > 0) {
  process.stderr.write(`SKIPPED: missing ${missing.join(", ")}\n`)
  process.exit(2)
}

const payloadDownloadThreat = {
  id: "botsv1-supervised-payload-download",
  kind: "threat-intelligence",
  title: "PowerShell downloads and executes a payload",
  text:
    "PowerShell downloads a payload from a web server and then executes it on a Windows host. " +
    "Identify involved hosts, users, process command lines and network destinations in BOTSv1. " +
    "Use bounded aggregate searches first, then request SOC approval before retrieving raw evidence.",
} as const

const webReconThreat = {
  id: "botsv1-supervised-web-recon",
  kind: "threat-intelligence",
  title: "High-volume vulnerability scanning against public web applications",
  text:
    "Hypothesis: An external actor may be performing automated vulnerability reconnaissance " +
    "against an internet-facing web application. Hunt across BOTSv1 HTTP telemetry for external " +
    "source addresses generating abnormally high request volume, broad URI coverage, scanner-like " +
    "user agents, error-heavy responses or repeated requests to administrative and CMS paths. " +
    "Start with aggregate statistics and outlier ranking. Narrow only after identifying a suspicious " +
    "source. Determine the targeted application, scanning source, scanner family and supporting HTTP " +
    "evidence. Do not assume any source is malicious from volume alone.",
} as const

const liveScenario = process.env["LIVE_BOTS_SCENARIO"]?.trim().toLowerCase()
const threat = liveScenario === "web-recon" ? webReconThreat : payloadDownloadThreat

const stamp = new Date().toISOString().replace(/[:.]/g, "-")
const outputRoot = resolve(process.argv[2] ?? join(".splunkth", "live-acceptance", stamp))
const proposalsDir = join(outputRoot, "proposals")
mkdirSync(proposalsDir, { recursive: true })

const server = await startFrontendServer({
  projectRoot: resolve("."),
  port: 0,
  env: process.env,
  proposalsDir,
  programStore: join(outputRoot, "program.json"),
})

type Json = Record<string, unknown>

async function api(path: string, options: { method?: string; body?: Json } = {}): Promise<Json> {
  const response = await fetch(new URL(path.replace(/^\//, ""), server.url), {
    method: options.method ?? "GET",
    headers: {
      "X-SplunkTH-Token": server.token,
      ...(options.body === undefined ? {} : { "Content-Type": "application/json" }),
    },
    ...(options.body === undefined ? {} : { body: JSON.stringify(options.body) }),
  })
  const payload = (await response.json()) as Json
  if (!response.ok) {
    throw new Error(`${response.status} ${String(payload["error"] ?? "API request failed")}`)
  }
  return payload
}

function log(line: string): void {
  process.stdout.write(`${redactSecrets(line)}\n`)
}

let runId = ""
let finalRun: Json | undefined
let allEvents: Json[] = []
let after = 0
const decided = new Set<string>()

try {
  const readiness = await api("/api/status")
  const status = readiness["data"] as Json | undefined
  if (status?.["ready"] !== true) {
    throw new Error(`runtime is not ready: ${JSON.stringify(status)}`)
  }

  const accepted = await api("/api/hunts", {
    method: "POST",
    body: {
      threat,
      providerId: "deepseek",
      operatorId: "live-acceptance-soc",
      noExclusionsJustification:
        "BOTSv1 is a bounded lab corpus and this acceptance run has no reviewed benign-producer " +
        "inventory; every firing remains subject to proposal review.",
    },
  })
  const initial = accepted["data"] as Json
  runId = String(initial["runId"])
  log(`accepted      ${runId}`)

  const deadline = Date.now() + 10 * 60_000
  while (Date.now() < deadline) {
    const [detailResponse, eventsResponse] = await Promise.all([
      api(`/api/hunts/${encodeURIComponent(runId)}`),
      api(`/api/hunts/${encodeURIComponent(runId)}/events?after=${after}`),
    ])
    const run = detailResponse["data"] as Json
    const events = (eventsResponse["data"] as Json[] | undefined) ?? []
    for (const event of events) {
      allEvents.push(event)
      after = Math.max(after, Number(event["sequence"] ?? 0))
      const payload = event["payload"] as Json | undefined
      const line = typeof payload?.["line"] === "string" ? payload["line"] : undefined
      log(line ?? `${String(event["type"])} sequence=${String(event["sequence"])}`)
    }

    const state = String(run["state"] ?? "unknown")
    if (["completed", "failed", "cancelled", "denied", "awaiting-proposal-review"].includes(state)) {
      finalRun = run
      break
    }

    const approval = run["pendingApproval"] as Json | undefined
    const approvalId = typeof approval?.["approvalId"] === "string" ? approval["approvalId"] : ""
    if (approvalId !== "" && !decided.has(approvalId)) {
      const kind = String(approval?.["kind"] ?? "")
      const decision = kind === "scope-expansion" ? "allow-scope" : "allow-once"
      log(`soc-decision  ${kind} ${approvalId} → ${decision}`)
      await api(`/api/approvals/${encodeURIComponent(approvalId)}/decision`, {
        method: "POST",
        body: {
          expectedRevision: run["revision"],
          decision,
          operatorId: "live-acceptance-soc",
          comment:
            "Live release-gate operator reviewed the bounded scope, guarded SPL and displayed budgets.",
          idempotencyKey: `live-acceptance-${approvalId}`,
        },
      })
      decided.add(approvalId)
      continue
    }

    if (state === "awaiting-soc-context") {
      await api(`/api/hunts/${encodeURIComponent(runId)}/context`, {
        method: "POST",
        body: {
          expectedRevision: run["revision"],
          operatorId: "live-acceptance-soc",
          text:
            liveScenario === "web-recon"
              ? "This is BOTSv1 (August 2016). Use stream:http request telemetry, aggregate by the mapped " +
                "external client-source field before evidence, and require request-level evidence such as a " +
                "scanner user agent or reconnaissance paths; request volume alone is not a malicious verdict."
              : "This is BOTSv1 (August 2016). Keep index scope to the configured allowlist, aggregate " +
                "before evidence, and treat a PowerShell payload download as the hypothesis rather than a verdict.",
        },
      })
      continue
    }

    await new Promise((resolveDelay) => setTimeout(resolveDelay, 750))
  }

  if (finalRun === undefined) throw new Error("live supervised hunt did not settle within 10 minutes")
  const terminalEvents = await api(`/api/hunts/${encodeURIComponent(runId)}/events?after=${after}`)
  allEvents = allEvents.concat((terminalEvents["data"] as Json[] | undefined) ?? [])

  // Exercise the same durable read models consumed by Overview, Decision
  // Queue, Detection Proposals and Program Hunts. Trace-only acceptance would
  // miss a regression where the run exists but the dashboard renders stale or
  // empty state.
  const [historyResponse, approvalsResponse, proposalsResponse, programResponse] = await Promise.all([
    api("/api/hunts"),
    api("/api/approvals?status=pending"),
    api("/api/proposals"),
    api("/api/program"),
  ])
  const history = (historyResponse["data"] as Json[] | undefined) ?? []
  const pendingApprovals = (approvalsResponse["data"] as Json[] | undefined) ?? []
  const proposals = (proposalsResponse["data"] as Json[] | undefined) ?? []
  const proposalName = typeof finalRun["proposal"] === "string" ? finalRun["proposal"] : undefined
  const dashboardChecks = {
    historyContainsRun: history.some((entry) => entry["runId"] === runId),
    pendingApprovalCount: pendingApprovals.filter((entry) => entry["runId"] === runId).length,
    programAvailable: programResponse["ok"] === true,
    proposalExpected: proposalName !== undefined,
    proposalVisible:
      proposalName === undefined || proposals.some((entry) => entry["name"] === proposalName),
  }

  const artifact = {
    version: 1,
    recordedAt: new Date().toISOString(),
    run: finalRun,
    events: allEvents,
    dashboardChecks,
  }
  const artifactPath = join(outputRoot, "acceptance.json")
  writeFileSync(artifactPath, `${JSON.stringify(artifact, null, 2)}\n`, { mode: 0o600 })

  const eventTypes = new Set(allEvents.map((event) => String(event["type"])))
  const finalState = String(finalRun["state"])
  const acceptedState = finalState === "completed" || finalState === "awaiting-proposal-review"
  const passed =
    acceptedState &&
    eventTypes.has("permission.decided") &&
    eventTypes.has("query.guarded") &&
    eventTypes.has("query.started") &&
    eventTypes.has("query.completed") &&
    dashboardChecks.historyContainsRun &&
    dashboardChecks.pendingApprovalCount === 0 &&
    dashboardChecks.programAvailable &&
    dashboardChecks.proposalVisible
  log(`result        state=${finalState} status=${String(finalRun["status"] ?? "")}`)
  log(
    `dashboard     history=${dashboardChecks.historyContainsRun ? "visible" : "missing"} ` +
      `decisions=${dashboardChecks.pendingApprovalCount} ` +
      `program=${dashboardChecks.programAvailable ? "available" : "unavailable"} ` +
      `proposal=${dashboardChecks.proposalExpected ? (dashboardChecks.proposalVisible ? "visible" : "missing") : "not-produced"}`,
  )
  log(`artifact      ${artifactPath}`)
  if (!passed) {
    throw new Error("acceptance invariants failed: expected permission + guarded + started + completed query events")
  }
} finally {
  await server.close()
}
