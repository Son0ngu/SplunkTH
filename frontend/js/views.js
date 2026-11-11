import { get, post } from "./api.js"
import {
  codeBlock,
  emptyState,
  errorState,
  h,
  linesOf,
  loadingState,
  logBlock,
  parseBaseline,
  parseCollect,
  parseDataAll,
  parseProgram,
  pageIntro,
  pill,
  replaceContent,
  statusKind,
  table,
  tile,
  toast,
  traceBlock,
} from "./ui.js"

function formData(form) {
  return Object.fromEntries(new FormData(form).entries())
}

function text(value) {
  return typeof value === "string" ? value.trim() : ""
}

/** A verdict as a short pill plus its explanation, so a sentence never sits inside a pill. */
function verdictCell(status) {
  const value = String(status ?? "unknown")
  const [, word = value, detail = ""] = /^([\w-]+)\s*(.*)$/.exec(value) ?? []
  return h("div", {}, pill(word), detail === "" ? null : h("div", { class: "cell-sub" }, detail))
}

const TERMINAL_RUN_STATES = new Set(["completed", "denied", "cancelled", "failed"])
const WAITING_RUN_STATES = new Set([
  "awaiting-plan-approval",
  "awaiting-evidence-approval",
  "awaiting-scope-approval",
  "awaiting-soc-context",
  "awaiting-proposal-review",
])

function eventLine(event) {
  const at = new Date(event.at)
  const clock = Number.isFinite(at.getTime()) ? at.toLocaleTimeString() : "--:--:--"
  const payload = event.payload ?? {}
  if (typeof payload.line === "string") return `${clock}  ${payload.line}`
  if (event.type === "phase.changed") return `${clock}  phase ${payload.from} → ${payload.to} — ${payload.status}`
  if (event.type === "plan.proposed") return `${clock}  plan scope=${(payload.scope?.indexes ?? []).join(",")} steps=${(payload.steps ?? []).join(" → ")}`
  if (event.type === "approval.requested") return `${clock}  approval requested kind=${payload.kind} reason=${payload.reason}`
  if (event.type === "approval.decided") return `${clock}  approval ${payload.kind} by=${payload.operatorId} — ${payload.comment}`
  if (event.type === "permission.decided") return `${clock}  permission ${payload.operation}=${payload.decision} — ${payload.reason}`
  return `${clock}  ${event.type}`
}

function eventLog(events) {
  return (events ?? []).map(eventLine)
}

function inconclusiveSummary(events, status) {
  const searched = events
    .filter((event) => event.type === "query.guarded" || event.type === "query.started")
    .map((event) => event.payload?.line ?? eventLine(event))
  const readings = events
    .filter((event) => event.type === "query.completed" || event.type === "query.failed" || event.type === "analysis.updated")
    .map((event) => event.payload?.line ?? eventLine(event))
  return h(
    "div",
    { class: "inconclusive-grid" },
    h("section", {}, h("div", { class: "tile-label" }, "Checked"), h("p", { class: "small" }, searched.length === 0 ? "No executable query was recorded." : `${searched.length} guarded query step(s).`), searched.length === 0 ? null : logBlock(searched.slice(-8))),
    h("section", {}, h("div", { class: "tile-label" }, "Evidence and limits"), readings.length === 0 ? h("p", { class: "small" }, "No usable evidence summary was returned.") : logBlock(readings.slice(-8))),
    h("section", {}, h("div", { class: "tile-label" }, "Why not proven"), h("p", { class: "small" }, status)),
    h("section", {}, h("div", { class: "tile-label" }, "Next SOC action"), h("p", { class: "small" }, "Review the guarded searches above, then submit a narrower host, user, IOC or time range as a revised hunt brief."), h("a", { href: "#/hunts" }, "Start a revised hunt →")),
  )
}

function metricCard(label, value, meta, icon, tone = "mint") {
  return h(
    "section",
    { class: `tile metric-card metric-card--${tone}` },
    h("div", { class: "metric-card-head" }, h("div", { class: "tile-label" }, label), h("span", { class: "metric-icon", "aria-hidden": "true" }, icon)),
    h("div", { class: "metric-value" }, value),
    h("div", { class: "metric-meta" }, meta),
  )
}

function runActivity(runs) {
  const today = new Date()
  today.setHours(0, 0, 0, 0)
  const days = Array.from({ length: 7 }, (_, index) => {
    const date = new Date(today)
    date.setDate(today.getDate() - (6 - index))
    return { date, key: date.toISOString().slice(0, 10), count: 0 }
  })
  const byDay = new Map(days.map((day) => [day.key, day]))
  for (const run of runs) {
    const date = new Date(run.completedAt)
    if (!Number.isFinite(date.getTime())) continue
    const day = byDay.get(date.toISOString().slice(0, 10))
    if (day !== undefined) day.count += 1
  }
  const max = Math.max(1, ...days.map((day) => day.count))
  return h(
    "div",
    { class: "activity-chart", "aria-label": "Agent runs over the last seven days" },
    days.map((day) => {
      const height = day.count === 0 ? 4 : Math.max(12, Math.round((day.count / max) * 100))
      return h(
        "div",
        { class: "activity-column" },
        h(
          "div",
          { class: "activity-track" },
          h("div", { class: "activity-bar", style: `height:${height}%`, "data-zero": String(day.count === 0) }, h("span", { class: "activity-count" }, String(day.count))),
        ),
        h("div", { class: "activity-day" }, day.date.toLocaleDateString(undefined, { weekday: "short" })),
      )
    }),
  )
}

function runtimePlanes(status) {
  const planes = [
    ["Evidence", status.evidence ?? "unknown", status.evidence === "ready"],
    ["Model", status.model ?? "unknown", ["ready", "configured"].includes(status.model)],
    ["Knowledge", status.knowledge ?? "unknown", status.knowledge !== "unavailable"],
    ["Human gate", "required", true],
  ]
  return h(
    "div",
    { class: "plane-list" },
    planes.map(([name, value, ready]) =>
      h(
        "div",
        { class: "plane-row" },
        h("span", { class: `plane-dot plane-dot--${ready ? "ready" : "attention"}`, "aria-hidden": "true" }),
        h("span", { class: "plane-name" }, name),
        h("span", { class: "plane-value" }, value),
      ),
    ),
  )
}

// ── overview ────────────────────────────────────────────────────────────────

export async function overview() {
  const [status, program, runs, proposals, approvals] = await Promise.all([
    get("/api/status"),
    get("/api/program").catch(() => ({ ok: false, lines: [] })),
    get("/api/hunts").catch(() => ({ ok: false, data: [] })),
    get("/api/proposals").catch(() => ({ ok: false, data: [] })),
    get("/api/approvals?status=pending").catch(() => ({ ok: false, data: [] })),
  ])
  const s = status.data ?? {}
  const p = parseProgram(linesOf(program))
  const m = p.metrics ?? {}
  const ready = s.ready === true
  const recent = runs.data ?? []
  const proposalEntries = proposals.data ?? []
  const pendingProposals = proposalEntries.filter((entry) => entry.status === "awaiting-human")
  const pendingApprovals = Array.isArray(approvals.data) ? approvals.data : []
  const pending = pendingProposals.length + pendingApprovals.length
  return [
    pageIntro(
      "Mission control",
      "Your threat hunting posture, at a glance.",
      "A live view of agent runs, runtime planes and decisions. Every number below comes from the local API and durable artifacts—not sample dashboard data.",
      h("a", { class: "btn btn-primary", href: "#/hunts" }, "Start an agent hunt"),
    ),
    metricCard("MVP readiness", ready ? "READY" : "SETUP", `Evidence ${s.evidence ?? "unknown"} · Model ${s.model ?? "unknown"}`, "R", ready ? "mint" : "amber"),
    metricCard("Agent runs", String(recent.length), "durable local run artifacts", "A", "blue"),
    metricCard(
      "Review queue",
      String(pending),
      `${pendingApprovals.length} run decision(s) · ${pendingProposals.length} proposal review(s)`,
      "H",
      pending > 0 ? "amber" : "mint",
    ),
    metricCard(
      "Program hunts",
      program.ok === false ? "—" : String(m.hunts ?? 0),
      program.ok === false ? "program state unavailable" : "program store only · agent runs are counted separately",
      "P",
      program.ok === false ? "slate" : "blue",
    ),
    tile({
      span: "8",
      label: "Run activity · last 7 days",
      body: recent.length === 0 ? emptyState("No activity yet", "Run activity appears only after a durable hunt artifact exists.", h("a", { href: "#/hunts" }, "Open hunt composer")) : runActivity(recent),
    }),
    tile({
      span: "4",
      label: "Runtime planes",
      body: runtimePlanes(s),
      actions: h("a", { href: "#/status" }, ready ? "Inspect runtime" : "Resolve setup →"),
    }),
    tile({
      span: "12",
      label: "Recent agent runs",
      body:
        recent.length === 0
          ? h("p", { class: "small muted" }, "No durable run has been recorded.")
          : table(
              ["Completed", "Threat", "Verdict", "Artifact"],
              recent.slice(0, 6).map((run) => [
                new Date(run.completedAt ?? run.startedAt).toLocaleString(),
                run.threat?.title ?? run.threat?.id ?? "—",
                verdictCell(run.status ?? run.state),
                h("a", { href: `#/hunts?run=${encodeURIComponent(run.runId)}` }, "Inspect trace"),
              ]),
            ),
    }),
  ]
}

// ── hunts ───────────────────────────────────────────────────────────────────

export async function hunts(_segments, params = new URLSearchParams()) {
  const historyPayload = await get("/api/hunts")
  const history = Array.isArray(historyPayload.data) ? historyPayload.data : []
  // The durable store is the source of truth when the user returns from another
  // tab. Default to the newest run instead of resetting the detail panel to an
  // in-memory "Agent idle" placeholder.
  const requestedRunId = params.get("run")
  const selectedRunId = requestedRunId ?? history[0]?.runId ?? null
  if (requestedRunId === null && typeof selectedRunId === "string") {
    window.history.replaceState(null, "", `#/hunts?run=${encodeURIComponent(selectedRunId)}`)
  }
  const selected = selectedRunId === null
    ? undefined
    : await Promise.all([
        get(`/api/hunts/${encodeURIComponent(selectedRunId)}`),
        get(`/api/hunts/${encodeURIComponent(selectedRunId)}/events`),
      ])
  const container = h("div", { class: "stack span-all" })
  container.append(
    pageIntro(
      "Autonomous investigation",
      "Give the agent a threat, not a query.",
      "DeepSeek selects from a constrained action protocol. SplunkTH validates, budgets, executes and records the evidence path before the agent may conclude.",
    ),
  )
  const form = h(
    "form",
    { class: "tile tile--wide hunt-composer", onSubmit: (event) => void submit(event) },
    h("div", { class: "tile-head" }, h("div", {}, h("div", { class: "tile-label" }, "Hunt brief"), h("h3", {}, "What should the agent investigate?")), pill("DeepSeek planner", "info")),
    h(
      "div", { class: "form-row" },
      h("div", { class: "field" }, h("label", { for: "hunt-id" }, "Threat ID"), h("input", { id: "hunt-id", name: "id", type: "text", required: true, placeholder: "e.g. intel-2026-014" })),
      h("div", { class: "field" }, h("label", { for: "hunt-kind" }, "Source type"), h("select", { id: "hunt-kind", name: "kind" }, h("option", { value: "threat-intelligence" }, "Threat intelligence"), h("option", { value: "cve" }, "CVE"), h("option", { value: "poc" }, "PoC report"), h("option", { value: "idea" }, "Hunt idea"), h("option", { value: "existing-rule" }, "Existing rule"))),
    ),
    h(
      "div",
      { class: "field" },
      h("label", { for: "hunt-title" }, "Investigation title"),
      h("input", { id: "hunt-title", name: "title", type: "text", required: true, placeholder: "Concise behavior or campaign name" }),
    ),
    h(
      "div",
      { class: "field" },
      h("label", { for: "hunt-text" }, "Threat context"),
      h("textarea", { id: "hunt-text", name: "text", required: true, placeholder: "Paste observed behavior, indicators, references and the question you want answered." }),
    ),
    h("div", { class: "field" },
      h("label", { for: "hunt-justification" }, "No-exclusions rationale", h("span", { class: "optional" }, "Optional · human-authored")),
      h("input", { id: "hunt-justification", name: "noExclusionsJustification", type: "text", placeholder: "Required only if a generated rule intentionally carries no exclusions" }),
    ),
    h("div", { class: "form-actions form-actions--split" }, h("p", { class: "hint" }, "Live evidence only · bounded queries · no auto-deploy"), h("button", { class: "btn-primary", type: "submit" }, "Start agent hunt")),
  )
  const result = h("div", { class: "tile", id: "hunt-result" }, emptyState("Agent idle", "The live execution trace and verdict will appear here."))
  const historyCount = pill("0 runs", "neutral")
  const historyBody = h("div")
  const historyTile = h(
    "div",
    { class: "tile tile--full" },
    h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, "Durable run history"), historyCount),
    historyBody,
  )
  container.append(form, result, historyTile)
  renderHistory(history)
  if (selected !== undefined) {
    const selectedView = renderRun(selected[0].data ?? {}, selected[1].data ?? [])
    if (!selectedView.terminal && !selectedView.waiting && selectedRunId !== null) {
      // Wait until app.js attaches this view. The poller exits as soon as the
      // result node is detached by navigation, while the server-side job keeps
      // running independently.
      window.setTimeout(() => {
        if (result.isConnected) void watchRun(selectedRunId)
      }, 0)
    }
  }
  return container

  function renderHistory(entries) {
    historyCount.textContent = `${entries.length} ${entries.length === 1 ? "run" : "runs"}`
    replaceContent(
      historyBody,
      table(
        ["When", "Threat", "Verdict", "Artifact / Proposal"],
        entries.map((entry) => [
          new Date(entry.completedAt ?? entry.startedAt).toLocaleString(),
          entry.threat?.title ?? entry.threat?.id ?? "—",
          verdictCell(entry.status ?? entry.state ?? entry.exitCode),
          h(
            "div",
            { class: "inline-actions" },
            h("a", { href: `#/hunts?run=${encodeURIComponent(entry.runId)}` }, "Inspect trace"),
            entry.proposal === undefined ? null : h("a", { href: `#/proposal?name=${encodeURIComponent(entry.proposal)}` }, "Open proposal"),
          ),
        ]),
        { empty: "No durable run has been recorded." },
      ),
    )
  }

  async function refreshHistory() {
    const payload = await get("/api/hunts")
    renderHistory(Array.isArray(payload.data) ? payload.data : [])
  }

  function renderRun(run, events = []) {
    const runId = run.runId ?? "unknown"
    const trace = eventLog(events)
    const legacyTrace = linesOf(run).filter((line) => /^(phase|progress|action|analysis|mcp-query|mcp-spl|mcp-result|verdict)\s+/.test(line))
    const visibleTrace = trace.length > 0 ? trace : legacyTrace
    const waiting = WAITING_RUN_STATES.has(run.state)
    const terminal = TERMINAL_RUN_STATES.has(run.state)
    const proposal = run.proposal
    const status = run.status ?? run.state ?? "unknown"
    const pendingApproval = run.pendingApproval
    const receipts = Array.isArray(run.executionReceipts) ? run.executionReceipts : []
    const uncertainReceipts = receipts.filter((receipt) => receipt.outcome !== "completed")
    const canAddToProgram = run.programEligible === true && run.programRecordedAt === undefined
    const actions = h(
      "div",
      { class: "inline-actions" },
      pendingApproval === undefined
        ? null
        : h("a", { class: "btn btn-primary", href: `#/decisions?approval=${encodeURIComponent(pendingApproval.approvalId)}` }, "Review SOC decision"),
      run.state === "awaiting-soc-context"
        ? h("a", { class: "btn btn-primary", href: `#/decisions?run=${encodeURIComponent(runId)}` }, "Add SOC context")
        : null,
      proposal === undefined ? null : h("a", { class: "btn", href: `#/proposal?name=${encodeURIComponent(proposal)}` }, "Review proposal"),
      run.programRecordedAt === undefined
        ? null
        : h("a", { class: "btn", href: "#/program" }, "Open program record"),
    )
    const programForm = canAddToProgram
      ? h(
          "form",
          { class: "program-handoff", onSubmit: (event) => void recordProgram(event, run) },
          h("div", { class: "tile-label" }, "Explicit program handoff"),
          h("p", { class: "small muted" }, "This ad-hoc run is not counted in Program hunts until a SOC analyst records it."),
          h("div", { class: "form-row" },
            h("div", { class: "field" }, h("label", {}, "Operator ID"), h("input", { name: "operatorId", type: "text", required: true, placeholder: "SOC analyst name" })),
            h("div", { class: "field" }, h("label", {}, "Disposition"), h("input", { name: "disposition", type: "text", required: true, placeholder: "Why this belongs in the hunting program" })),
          ),
          h("button", { class: "btn-primary", type: "submit" }, "Add to program"),
        )
      : null
    const cancelForm = terminal || run.state === "awaiting-proposal-review"
      ? null
      : h(
          "details",
          { class: "cancel-hunt" },
          h("summary", {}, "Cancel this run"),
          h(
            "form",
            { class: "decision-form", onSubmit: (event) => void cancelRun(event, run) },
            h("div", { class: "form-row" },
              h("div", { class: "field" }, h("label", {}, "Operator ID"), h("input", { name: "operatorId", type: "text", required: true, placeholder: "SOC analyst name" })),
              h("div", { class: "field" }, h("label", {}, "Cancellation reason"), h("input", { name: "comment", type: "text", required: true, placeholder: "Why the run must stop" })),
            ),
            h("button", { class: "btn-danger", type: "submit" }, "Confirm cancellation"),
          ),
        )
    replaceContent(
      result,
      h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, terminal ? "Run result" : waiting ? "SOC checkpoint" : "Active run"), pill(run.state ?? status)),
      h("p", { class: "run-status" }, status),
      h("p", { class: "small code" }, `Run ID: ${runId}`),
      terminal
        ? null
        : h("p", { class: "small muted hunt-background-note" }, waiting ? "The checkpoint is durable. The agent will not continue until SOC decides." : "Safe to leave this page · the server continues independently of this tab."),
      terminal && String(status).toLowerCase().includes("inconclusive")
        ? inconclusiveSummary(events, status)
        : null,
      receipts.length === 0
        ? null
        : h(
            "details",
            { class: "execution-receipts", ...(uncertainReceipts.length > 0 ? { open: true } : {}) },
            h("summary", {}, `${receipts.length} durable execution receipt(s)${uncertainReceipts.length > 0 ? ` · ${uncertainReceipts.length} need SOC review` : ""}`),
            table(
              ["Step", "Transport state", "Started", "Completed"],
              receipts.map((receipt) => [
                receipt.stepId ?? "—",
                pill(receipt.outcome ?? "unknown", receipt.outcome === "completed" ? "supported" : "open"),
                receipt.startedAt ?? "—",
                receipt.completedAt ?? "—",
              ]),
            ),
            uncertainReceipts.length === 0
              ? h("p", { class: "small muted" }, "All recorded calls reached a durable completion checkpoint.")
              : h("p", { class: "small warning" }, "Automatic replay is blocked for uncertain or failed receipts so a restart cannot duplicate a Splunk query. Review the trace before starting a revised hunt."),
          ),
      actions.childNodes.length === 0 ? null : actions,
      programForm,
      cancelForm,
      h("div", { class: "tile-label trace-title" }, "Live MCP trace · durable guarded SPL + result summary"),
      visibleTrace.length === 0
        ? h("p", { class: "small muted" }, waiting ? "The requested checkpoint is shown in Decision queue." : "Waiting for the worker to report progress…")
        : traceBlock(visibleTrace.slice(-200)),
    )
    return { proposal, status, waiting, terminal }
  }

  async function recordProgram(event, run) {
    event.preventDefault()
    const form = event.currentTarget
    const button = form.querySelector("button[type=submit]")
    const values = formData(form)
    button.disabled = true
    try {
      await post(`/api/hunts/${encodeURIComponent(run.runId)}/program`, {
        expectedRevision: run.revision,
        operatorId: text(values.operatorId),
        disposition: text(values.disposition),
      })
      const [fresh, events] = await Promise.all([
        get(`/api/hunts/${encodeURIComponent(run.runId)}`),
        get(`/api/hunts/${encodeURIComponent(run.runId)}/events`),
      ])
      renderRun(fresh.data ?? {}, events.data ?? [])
      await refreshHistory()
      toast("Hunt recorded in the program. Program metrics now include it.")
    } catch (error) {
      button.disabled = false
      toast(error.message, "error")
    }
  }

  async function cancelRun(event, run) {
    event.preventDefault()
    const button = event.currentTarget.querySelector("button[type=submit]")
    const values = formData(event.currentTarget)
    button.disabled = true
    try {
      const response = await post(`/api/hunts/${encodeURIComponent(run.runId)}/cancel`, {
        expectedRevision: run.revision,
        operatorId: text(values.operatorId),
        comment: text(values.comment),
      })
      const events = await get(`/api/hunts/${encodeURIComponent(run.runId)}/events`)
      renderRun(response.data ?? {}, events.data ?? [])
      await refreshHistory()
      toast("Hunt cancelled. Any pending approval was superseded.")
    } catch (error) {
      button.disabled = false
      toast(error.message, "error")
    }
  }

  async function watchRun(runId) {
    while (result.isConnected) {
      const [payload, eventPayload] = await Promise.all([
        get(`/api/hunts/${encodeURIComponent(runId)}`),
        get(`/api/hunts/${encodeURIComponent(runId)}/events`),
      ])
      if (!result.isConnected) return undefined
      const run = payload.data ?? {}
      await refreshHistory().catch(() => {})
      if (!result.isConnected) return undefined
      const view = renderRun(run, eventPayload.data ?? [])
      if (view.terminal || view.waiting) return run
      await new Promise((resolveDelay) => setTimeout(resolveDelay, 1_000))
    }
    return undefined
  }

  async function submit(event) {
    event.preventDefault()
    const data = formData(form)
    const button = form.querySelector("button[type=submit]")
    button.disabled = true
    replaceContent(result, loadingState("Starting the hunt…"))
    try {
      const accepted = await post("/api/hunts", {
        threat: { id: text(data.id), kind: text(data.kind), title: text(data.title), text: text(data.text) },
        providerId: "deepseek",
        ...(text(data.noExclusionsJustification) === ""
          ? {}
          : { noExclusionsJustification: text(data.noExclusionsJustification) }),
      })
      const runId = accepted.data?.runId
      if (typeof runId !== "string" || runId === "") throw new Error("the server accepted the hunt without a run id")
      window.history.replaceState(null, "", `#/hunts?run=${encodeURIComponent(runId)}`)
      await refreshHistory()
      const run = await watchRun(runId)
      if (run === undefined) return
      if (run.state === "awaiting-plan-approval") toast("Hunt created. Review and approve its plan in Decision queue.")
      else if (run.state === "awaiting-evidence-approval") toast("The agent paused before reading raw evidence. SOC approval is required.")
      else if (run.state === "awaiting-scope-approval") toast("The agent needs an index outside the approved plan. SOC scope approval is required.")
      else if (run.proposal !== undefined) toast("Proposal written. A named human must review it.")
      else if (TERMINAL_RUN_STATES.has(run.state)) toast(`Hunt finished: ${run.status}.`, run.state === "failed" ? "error" : "info")
    } catch (error) {
      replaceContent(result, errorState(error.message))
      toast(error.message, "error")
    } finally {
      button.disabled = false
    }
  }
}

export async function huntDetail(index) {
  const payload = await get("/api/hunts")
  const entry = (payload.data ?? [])[Number(index)]
  if (entry === undefined) return [emptyState("No such hunt", "Open a run from the Hunts page.")]
  return [
    tile({ span: "12", label: `Hunt ${entry.threat.id}`, value: pill(entry.verdict ?? "unknown"), meta: new Date(entry.at).toLocaleString(), actions: entry.proposal === undefined ? null : h("a", { href: `#/proposal?name=${encodeURIComponent(entry.proposal)}` }, "Review proposal →") }),
    tile({ span: "12", label: "Recorded output", body: entry.lines === undefined ? h("p", { class: "muted" }, "The line log was not retained in this browser.") : logBlock(entry.lines) }),
  ]
}

// ── durable SOC decisions ─────────────────────────────────────────────────

export async function decisions(_segments, params = new URLSearchParams()) {
  const [approvalPayload, runPayload] = await Promise.all([
    get("/api/approvals?status=pending"),
    get("/api/hunts"),
  ])
  const selectedApprovalId = params.get("approval")
  const selectedRunId = params.get("run")
  const runs = Array.isArray(runPayload.data) ? runPayload.data : []
  const runById = new Map(runs.map((run) => [run.runId, run]))
  let approvals = Array.isArray(approvalPayload.data) ? approvalPayload.data : []
  if (selectedApprovalId !== null) {
    approvals = [...approvals].sort((left, right) => Number(right.approvalId === selectedApprovalId) - Number(left.approvalId === selectedApprovalId))
  }
  if (selectedRunId !== null) approvals = approvals.filter((approval) => approval.runId === selectedRunId)
  const waitingForContext = runs.filter((run) => run.state === "awaiting-soc-context" && (selectedRunId === null || run.runId === selectedRunId))

  return [
    pageIntro(
      "Human authority",
      "SOC decision queue",
      "Approve the exact plan or guarded SPL—not a vague agent intention. Decisions are immutable, revision-checked and remain available after refresh or server restart.",
      h("a", { class: "btn", href: "#/hunts" }, "Open agent hunts"),
    ),
    metricCard("Pending decisions", String(approvals.length), "plan and evidence checkpoints", "D", approvals.length > 0 ? "amber" : "mint"),
    metricCard("Needs context", String(waitingForContext.length), "runs waiting for SOC guidance", "C", waitingForContext.length > 0 ? "amber" : "slate"),
    tile({
      span: "6",
      label: "Authority model",
      body: h("p", { class: "small" }, "Metadata and bounded aggregates may run inside the approved plan. Reading raw evidence requires a separate decision bound to the exact guarded SPL and budget."),
    }),
    ...approvals.map((approval) => approvalCard(approval, runById.get(approval.runId))),
    ...waitingForContext.map(contextCard),
    approvals.length === 0 && waitingForContext.length === 0
      ? tile({ span: "12", label: "Queue", body: emptyState("No SOC decision is waiting", "New hunts appear here first for plan review; evidence requests appear later with exact guarded SPL.") })
      : null,
  ].filter(Boolean)

  function approvalCard(approval, run) {
    const isEvidence = approval.kind === "evidence-search"
    const primaryLabel = approval.kind === "hunt-plan"
      ? "Approve plan"
      : approval.kind === "scope-expansion"
        ? "Approve scope expansion once"
        : "Allow exact query once"
    const form = h(
      "form",
      { class: "decision-form", onSubmit: (event) => void decide(event, approval, run) },
      h("div", { class: "form-row" },
        h("div", { class: "field" }, h("label", {}, "Operator ID"), h("input", { name: "operatorId", type: "text", required: true, placeholder: "SOC analyst name" })),
        h("div", { class: "field" }, h("label", {}, "Decision comment"), h("input", { name: "comment", type: "text", required: true, placeholder: "Why this scope/query is acceptable or denied" })),
      ),
      h("div", { class: "form-actions" },
        h("button", { class: "btn-primary", type: "submit", name: "decision", value: "allow-once" }, primaryLabel),
        isEvidence || approval.kind === "scope-expansion" ? h("button", { type: "submit", name: "decision", value: "allow-scope" }, "Allow matching scope") : null,
        approval.kind === "hunt-plan" ? h("button", { type: "submit", name: "decision", value: "request-revision" }, "Request revision") : null,
        h("button", { class: "btn-danger", type: "submit", name: "decision", value: "deny" }, "Deny"),
      ),
    )
    const riskFlags = Object.entries(approval.risk ?? {})
      .filter(([key, value]) => key !== "evidence" && (value === true || (Array.isArray(value) && value.length > 0)))
      .map(([key]) => key)
    const selected = approval.approvalId === selectedApprovalId
    const card = tile({
      span: "12",
      label: `${approval.kind} · ${approval.stepId}`,
      value: pill("awaiting SOC", "open"),
      meta: `${run?.threat?.title ?? approval.runId} · run revision ${run?.revision ?? approval.runRevision}`,
      body: h(
        "div",
        { class: "stack approval-detail" },
        h("p", {}, approval.reason),
        h("div", { class: "approval-facts" },
          h("div", {}, h("span", { class: "tile-label" }, "Indexes"), h("strong", {}, (approval.indexes ?? []).join(", ") || "none")),
          h("div", {}, h("span", { class: "tile-label" }, "Lookback"), h("strong", {}, approval.lookbackSeconds === undefined ? "plan-defined" : `${approval.lookbackSeconds}s`)),
          h("div", {}, h("span", { class: "tile-label" }, "Budget"), h("strong", {}, `${approval.budgets?.remainingSearches ?? 0} searches · ${approval.budgets?.maxRawEvents ?? 0} raw events`)),
          h("div", {}, h("span", { class: "tile-label" }, "Risk flags"), h("strong", {}, riskFlags.join(", ") || "none detected")),
        ),
        approval.guardedSpl === undefined ? null : codeBlock(approval.guardedSpl, "Exact guarded SPL submitted for approval"),
        h("p", { class: "small mono digest" }, `digest ${approval.requestDigest}`),
        form,
      ),
    })
    if (selected) {
      card.classList.add("tile--selected")
      card.setAttribute("aria-current", "true")
      window.setTimeout(() => card.scrollIntoView({ block: "center", behavior: "smooth" }), 0)
    }
    return card
  }

  function contextCard(run) {
    const form = h(
      "form",
      { class: "decision-form", onSubmit: (event) => void addContext(event, run) },
      h("div", { class: "form-row" },
        h("div", { class: "field" }, h("label", {}, "Operator ID"), h("input", { name: "operatorId", type: "text", required: true, placeholder: "SOC analyst name" })),
        h("div", { class: "field" }, h("label", {}, "Operational context"), h("input", { name: "text", type: "text", required: true, placeholder: "Known assets, expected behavior, scope correction or investigation priority" })),
      ),
      h("button", { class: "btn-primary", type: "submit" }, "Submit context and replan"),
    )
    return tile({ span: "12", label: "SOC context requested", value: pill(run.state), meta: run.threat?.title ?? run.runId, body: h("div", { class: "stack" }, h("p", {}, run.status), form) })
  }

  async function decide(event, approval, run) {
    event.preventDefault()
    const button = event.submitter
    const values = formData(event.currentTarget)
    const decision = button?.value ?? ""
    if (decision === "") return
    for (const control of event.currentTarget.querySelectorAll("button")) control.disabled = true
    try {
      await post(`/api/approvals/${encodeURIComponent(approval.approvalId)}/decision`, {
        expectedRevision: run?.revision ?? approval.runRevision,
        decision,
        operatorId: text(values.operatorId),
        comment: text(values.comment),
        idempotencyKey: globalThis.crypto?.randomUUID?.() ?? `${Date.now()}-${approval.approvalId}`,
      })
      toast(decision === "request-revision" ? "Revision requested. Add SOC context to produce a new plan." : "Decision recorded. The durable worker will resume from its checkpoint.")
      window.location.hash = decision === "request-revision"
        ? `#/decisions?run=${encodeURIComponent(approval.runId)}`
        : `#/hunts?run=${encodeURIComponent(approval.runId)}`
    } catch (error) {
      toast(error.message, "error")
      // 409: the run moved on. The card's revision is stale, so re-render the
      // queue from the server instead of letting the analyst resubmit it.
      if (error.status === 409) {
        window.dispatchEvent(new HashChangeEvent("hashchange"))
        return
      }
      for (const control of event.target.querySelectorAll("button")) control.disabled = false
    }
  }

  async function addContext(event, run) {
    event.preventDefault()
    const button = event.currentTarget.querySelector("button[type=submit]")
    const values = formData(event.currentTarget)
    button.disabled = true
    try {
      const payload = await post(`/api/hunts/${encodeURIComponent(run.runId)}/context`, {
        expectedRevision: run.revision,
        operatorId: text(values.operatorId),
        text: text(values.text),
      })
      toast("Context recorded. A revised plan is ready for review.")
      window.location.hash = `#/decisions?approval=${encodeURIComponent(payload.data.pendingApprovalId)}`
    } catch (error) {
      button.disabled = false
      toast(error.message, "error")
    }
  }
}

// ── proposals ───────────────────────────────────────────────────────────────

export async function proposals() {
  const payload = await get("/api/proposals")
  const rows = (payload.data ?? []).map((entry) => [
    h("a", { href: `#/proposal?name=${encodeURIComponent(entry.name)}` }, entry.name),
    pill(entry.status ?? "unknown"),
    entry.candidateId ?? "—",
    entry.createdAt ?? "—",
  ])
  return [
    pageIntro("Human gate", "Detection proposals", "Every proposal is evidence-backed, backtested and immutable at review time. A model can prepare it; only a named human can decide."),
    tile({
      span: "12",
      label: "Proposals awaiting a human",
      body: table(["File", "Status", "Candidate", "Created"], rows, { empty: "No proposal has been written yet. Run a hunt." }),
    }),
  ]
}

export async function proposal(name) {
  if (name === undefined || name === "") return proposals()
  const payload = await get(`/api/proposal?name=${encodeURIComponent(name)}`)
  const document = payload.data.document
  const review = payload.data.review
  const validation = document.validation ?? {}
  const backtest = document.backtest ?? {}
  const existing = document.existingDetection ?? {}
  return [
    pageIntro("Review workspace", document.ir?.name ?? document.candidateId ?? "Detection candidate", "Inspect the exact SPL, validation, backtest and overlap reading before recording an immutable decision."),
    tile({
      span: "8",
      label: `Proposal ${name}`,
      value: pill(document.status ?? "unknown"),
      meta: `${document.candidateId ?? ""} · ${document.createdAt ?? ""}`,
    }),
    tile({
      span: "4",
      label: "Human decision",
      value: review === undefined ? pill("awaiting human", "open") : pill(review.decision ?? "recorded"),
      body: h("p", { class: "small muted" }, review === undefined ? "There is no publish, deploy or schedule route." : `Decided by ${review.reviewer ?? "unknown"} at ${review.decidedAt ?? "unknown time"}.`),
    }),
    tile({ span: "12", label: "Rule", body: codeBlock(document.ir?.sourceSpl ?? "—") }),
    tile({
      span: "6",
      label: "Validation",
      value: pill(validation.admissible === true ? "admissible" : "refused", validation.admissible === true ? "supported" : "refuted"),
      body: h(
        "ul",
        { class: "list-clean small" },
        (validation.failures ?? []).map((failure) => h("li", {}, `${failure.code}: ${failure.detail ?? ""}`)),
        validation.unavailableReason === undefined ? null : h("li", {}, validation.unavailableReason),
      ),
    }),
    tile({
      span: "6",
      label: "Backtest",
      value: pill(backtest.evaluable === true ? "evaluable" : "not evaluable", backtest.evaluable === true ? "supported" : "env"),
      meta: `${backtest.firings ?? 0} firing(s) · disjoint ${backtest.window?.disjointnessProven === true ? "proven" : "not proven"}`,
      body: h("div", { class: "small mono" }, backtest.window === undefined ? "no window" : `${backtest.window.earliest} → ${backtest.window.latest}`),
    }),
    tile({
      span: "6",
      label: "Existing detection",
      value: pill(existing.relationship ?? "unknown"),
      body: h("p", { class: "small" }, existing.recommendation ?? "No recommendation recorded."),
    }),
    decisionTile(name, review),
  ]
}

function decisionTile(name, existingReview) {
  if (existingReview !== undefined) {
    return tile({
      span: "6",
      label: "Immutable review record",
      value: pill(existingReview.decision ?? "recorded"),
      meta: `${existingReview.reviewer ?? "unknown reviewer"} · ${existingReview.decidedAt ?? "unknown time"}`,
      body: h("p", { class: "small mono" }, `proposal digest ${existingReview.proposalDigest ?? "unavailable"}`),
    })
  }
  const form = h(
    "form",
    { class: "stack", onSubmit: (event) => void decide(event) },
    h(
      "div",
      { class: "field" },
      h("label", { for: "reviewer" }, "Reviewer id (required; never inferred)"),
      h("input", { id: "reviewer", name: "reviewer", type: "text", required: true, placeholder: "your name" }),
    ),
    h(
      "div",
      { class: "form-actions" },
      h("button", { class: "btn-primary", type: "submit", name: "decision", value: "approve" }, "Approve"),
      h("button", { type: "submit", name: "decision", value: "reject" }, "Reject"),
      h("button", { type: "submit", name: "decision", value: "needs-work" }, "Needs work"),
    ),
  )
  const result = h("div", { class: "small muted" }, "The decision is the answer; the backtest does not choose it.")
  return tile({ span: "6", label: "Record a decision", body: h("div", { class: "stack" }, form, result) })

  async function decide(event) {
    event.preventDefault()
    const submitter = event.submitter
    const decision = submitter?.value ?? ""
    const data = formData(form)
    for (const button of form.querySelectorAll("button")) button.disabled = true
    replaceContent(result, loadingState("Recording the human decision…"))
    try {
      const payload = await post("/api/reviews", { name, reviewer: text(data.reviewer), decision })
      const kind = payload.data?.kind
      replaceContent(
        result,
        h("div", { class: "stack" }, h("div", {}, pill(kind === "recorded" ? `recorded: ${payload.data.decision}` : "declined", kind === "recorded" ? "supported" : "open")), logBlock(linesOf(payload))),
      )
      toast(kind === "recorded" ? `Decision recorded: ${payload.data.decision}` : "Nothing was recorded.")
    } catch (error) {
      replaceContent(result, errorState(error.message))
      toast(error.message, "error")
      for (const button of form.querySelectorAll("button")) button.disabled = false
    }
  }
}

// ── program ─────────────────────────────────────────────────────────────────

export async function program() {
  const payload = await get("/api/program")
  const p = parseProgram(linesOf(payload))
  const m = p.metrics ?? {}
  const recordForm = h(
    "form",
    { class: "stack", onSubmit: (event) => void record(event) },
    h("div", { class: "field" }, h("label", { for: "rec-id" }, "Threat ID"), h("input", { id: "rec-id", name: "id", type: "text", required: true, placeholder: "unique program hunt id" })),
    h("div", { class: "field" }, h("label", { for: "rec-title" }, "Title"), h("input", { id: "rec-title", name: "title", type: "text", required: true, placeholder: "investigation title" })),
    h("div", { class: "field" }, h("label", { for: "rec-text" }, "Threat brief"), h("textarea", { id: "rec-text", name: "text", required: true, placeholder: "behavior and question to investigate" })),
    h("div", { class: "form-actions" }, h("button", { class: "btn-primary", type: "submit" }, "Record hunt")),
  )
  const recordResult = h("div", { class: "small muted" }, "Records one execution into the store; it does not decide anything.")
  // "path — 0 execution(s), …" and "0 (open 0, closed 0, recurring 0)": a headline number plus a caption.
  const [storePath = "", storeCounts = ""] = (p.store ?? "").split(" — ")
  const [, gapTotal = "0", gapBreakdown = ""] = /^(\d+)\s*\(?([^)]*)\)?$/.exec(p.gapsSummary ?? "") ?? []
  return [
    pageIntro("Continuous improvement", "Threat hunting program", "Turn individual investigations into an auditable backlog of findings, environment gaps and detection candidates."),
    metricCard("Executions", String(m.hunts ?? 0), storeCounts || "no execution recorded yet", "E", "blue"),
    metricCard("Candidates", String(m.candidates ?? 0), `${m.supported ?? 0} supported · ${m.refuted ?? 0} refuted`, "C"),
    metricCard("Gaps", gapTotal, gapBreakdown || "derived register", "G", Number(gapTotal) > 0 ? "amber" : "mint"),
    metricCard("Environment-limited", `${m.environmentLimited ?? 0}%`, "hunts stopped by an insufficient environment", "L", (m.environmentLimited ?? 0) > 0 ? "amber" : "slate"),
    tile({
      span: "8",
      label: "Gap register",
      body: p.gaps.length === 0
        ? emptyState("No gaps recorded", "Telemetry and coverage gaps appear here once a recorded hunt is limited by the environment.")
        : table(
            ["Gap", "Kind", "Status", "Seen", "Detail"],
            p.gaps.map((gap) => [gap.id, gap.kind, pill(gap.status), `${gap.occurrences}×`, gap.detail]),
          ),
    }),
    tile({ span: "4", label: "Record a hunt", body: h("div", { class: "stack" }, recordForm, recordResult) }),
    p.report === "" && p.caveats.length === 0 && storePath === ""
      ? null
      : tile({
          span: "12",
          label: "Report",
          body: h(
            "div",
            { class: "stack" },
            p.report === "" ? null : h("p", { class: "small" }, p.report),
            p.caveats.length === 0 ? null : h("ul", { class: "list-clean small" }, p.caveats.map((caveat) => h("li", {}, caveat))),
            storePath === "" ? null : h("p", { class: "small mono digest" }, `store ${storePath}`),
          ),
        }),
  ].filter(Boolean)

  async function record(event) {
    event.preventDefault()
    const data = formData(recordForm)
    const button = recordForm.querySelector("button[type=submit]")
    button.disabled = true
    replaceContent(recordResult, loadingState("Recording…"))
    try {
      const payload = await post("/api/program/record", {
        threat: { id: text(data.id), kind: "threat-intelligence", title: text(data.title), text: text(data.text) },
        providerId: "deepseek",
      })
      replaceContent(recordResult, logBlock(linesOf(payload)), h("a", { href: "#/program" }, "Refresh program"))
      toast(payload.ok ? "Execution recorded." : "The hunt stopped; inspect the trace.", payload.ok ? "info" : "error")
    } catch (error) {
      replaceContent(recordResult, errorState(error.message))
      toast(error.message, "error")
    } finally {
      button.disabled = false
    }
  }
}

// ── data ────────────────────────────────────────────────────────────────────

export async function data() {
  const estate = h("div", { class: "tile tile--full", id: "estate" }, emptyState("Estate not loaded", "data-all reads the live estate; it never falls back to synthetic data.", h("button", { class: "btn-primary", onClick: () => void loadAll() }, "Load estate")))
  const collectResult = h("div", { class: "tile tile--full", id: "collect-result" }, emptyState("No field looked up", "data-collect asks every index and sourcetype where the field appears."))
  const form = h(
    "form",
    { class: "tile tile--full", onSubmit: (event) => void collect(event) },
    h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, "Find a field")),
    h(
      "div",
      { class: "form-row" },
      h("div", { class: "field" }, h("label", { for: "collect-field" }, "Field"), h("input", { id: "collect-field", name: "field", type: "text", required: true, placeholder: "field name" })),
      h("div", { class: "field" }, h("label", { for: "collect-index" }, "Index", h("span", { class: "optional" }, "Optional")), h("input", { id: "collect-index", name: "index", type: "text", placeholder: "limit discovery to one allowed index" })),
    ),
    h("div", { class: "form-actions" }, h("button", { class: "btn-primary", type: "submit" }, "Collect")),
  )
  return [pageIntro("Live telemetry", "Evidence plane", "Discover what the connected Splunk estate actually exposes. Missing and unavailable remain different states."), estate, form, collectResult]

  async function loadAll() {
    replaceContent(estate, loadingState("Reading the estate… this can take a moment on a busy index."))
    try {
      const payload = await get("/api/data/all")
      const parsed = parseDataAll(linesOf(payload))
      const partial = !payload.ok && parsed.indexes.length > 0
      replaceContent(
        estate,
        h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, "Estate"), pill(partial ? "partial" : payload.ok ? "live" : "refused", partial ? "open" : payload.ok ? "info" : "refuted")),
        h("div", { class: "grid-2" },
          table(["Index", "Events", "Extent"], parsed.indexes.map((index) => [index.name, index.events ?? "—", index.extent ?? "—"]), { empty: "No index reported." }),
          table(["Sourcetype", "Index", "Events", "Last seen"], parsed.sourcetypes.map((st) => [st.name, st.index ?? "—", st.events ?? "—", st.lastSeen ?? "—"]), { empty: "No sourcetype reported." }),
        ),
        h("div", { class: "stack" }, parsed.models.map((model) => h("div", { class: "small" }, `datamodel ${model.name} · accelerated=${model.accelerated ?? "?"}`))),
        parsed.source === "" ? null : h("p", { class: "small muted" }, parsed.source),
        parsed.warnings.length === 0 ? null : h("ul", { class: "list-clean small" }, parsed.warnings.map((warning) => h("li", {}, warning))),
        h("p", { class: "small muted" }, parsed.summary),
        logBlock(linesOf(payload)),
      )
      if (!payload.ok && !partial) toast("The estate refused the reading; see the output.", "error")
    } catch (error) {
      replaceContent(estate, errorState(error.message))
      toast(error.message, "error")
    }
  }

  async function collect(event) {
    event.preventDefault()
    const formValues = formData(form)
    replaceContent(collectResult, loadingState("Asking every sourcetype…"))
    try {
      const query = new URLSearchParams({ field: text(formValues.field) })
      if (text(formValues.index) !== "") query.set("index", text(formValues.index))
      const payload = await get(`/api/data/collect?${query.toString()}`)
      const parsed = parseCollect(linesOf(payload))
      replaceContent(
        collectResult,
        h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, "Match"), pill(payload.ok ? "found" : "not found", payload.ok ? "supported" : "env")),
        table(
          ["Index", "Sourcetype", "Field", "Type", "Coverage", "Samples"],
          parsed.matches.map((match) => [match.index, match.sourcetype, match.field, match.type, match.coverage, match.samples ?? "—"]),
          { empty: parsed.notFound || "No match." },
        ),
        h("p", { class: "small muted" }, parsed.summary),
        parsed.errors.length === 0 ? null : logBlock(parsed.errors),
        logBlock(linesOf(payload)),
      )
      if (!payload.ok) toast("No index reports that field.", "error")
    } catch (error) {
      replaceContent(collectResult, errorState(error.message))
      toast(error.message, "error")
    }
  }
}

// ── baseline ────────────────────────────────────────────────────────────────

export async function baseline() {
  const result = h("div", { class: "tile tile--full", id: "baseline-result" }, emptyState("No profile run", "A baseline ranks entities by the values exclusive to them. Abnormal is not malicious."))
  const form = h(
    "form",
    { class: "tile tile--full", onSubmit: (event) => void run(event) },
    h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, "Estate baseline")),
    h(
      "div",
      { class: "form-row" },
      h("div", { class: "field" }, h("label", { for: "base-index" }, "Index"), h("input", { id: "base-index", name: "index", required: true, placeholder: "allowed index" })),
      h("div", { class: "field" }, h("label", { for: "base-concept" }, "Behavior concept"), h("input", { id: "base-concept", name: "concept", required: true, placeholder: "what behavior is being profiled?" })),
      h("div", { class: "field" }, h("label", { for: "base-sourcetype" }, "Sourcetype (optional)"), h("input", { id: "base-sourcetype", name: "sourcetype", type: "text" })),
      h("div", { class: "field" }, h("label", { for: "base-lookback" }, "Lookback days (1–7)"), h("input", { id: "base-lookback", name: "lookbackDays", type: "number", min: "1", max: "7", value: "7" })),
    ),
    h("div", { class: "form-actions" }, h("button", { class: "btn-primary", type: "submit" }, "Profile")),
  )
  return [pageIntro("Behavioral context", "Estate baseline", "Rank unusual entity behavior inside one bounded slice. Outlier means investigate—not malicious."), form, result]

  async function run(event) {
    event.preventDefault()
    const values = formData(form)
    replaceContent(result, loadingState("Profiling one bounded slice…"))
    try {
      const payload = await post("/api/baselines", {
        index: text(values.index),
        concept: text(values.concept),
        ...(text(values.sourcetype) === "" ? {} : { sourcetype: text(values.sourcetype) }),
        ...(values.lookbackDays === "" ? {} : { lookbackDays: Number(values.lookbackDays) }),
      })
      const parsed = parseBaseline(linesOf(payload))
      replaceContent(
        result,
        h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, "Profile"), pill(parsed.baseline.split(" — ")[0] || (payload.ok ? "profiled" : "refused"), payload.ok ? "supported" : "env")),
        h("p", { class: "small mono" }, parsed.profile),
        table(
          ["Field", "Coverage", "Use", "Reason"],
          [...parsed.offers.filter((offer) => offer.usable), ...parsed.offers.filter((offer) => !offer.usable).slice(0, 20)].map((offer) => [offer.name, `${offer.coverage}%`, offer.usable ? "usable" : "excluded", offer.reason]),
        ),
        h("p", { class: "small muted" }, `${parsed.offers.filter((offer) => offer.usable).length} usable · ${parsed.offers.filter((offer) => !offer.usable).length} below the floor (first 20 shown)`),
        h("div", { class: "divider" }),
        h("p", { class: "small" }, parsed.baseline),
        parsed.guard === "" ? null : h("p", { class: "small" }, `guard: ${parsed.guard}`),
        parsed.spl === "" ? null : codeBlock(parsed.spl, "executed SPL"),
        table(["Outlier", "Exclusive", "Events", "Reason"], parsed.outliers.map((outlier) => [outlier.entity, `${outlier.exclusive}/${outlier.distinct} (${outlier.share}%)`, String(outlier.events), outlier.reason]), { empty: "No entity carries an exclusive value." }),
        parsed.ambiguous === "" ? null : h("p", { class: "small muted" }, parsed.ambiguous),
        parsed.warnings.length === 0 ? null : logBlock(parsed.warnings),
        logBlock(linesOf(payload)),
      )
    } catch (error) {
      replaceContent(result, errorState(error.message))
      toast(error.message, "error")
    }
  }
}

// ── status ──────────────────────────────────────────────────────────────────

export async function status() {
  const payload = await get("/api/status")
  const s = payload.data ?? {}
  const ready = s.ready === true
  const rows = [
    ["Splunk evidence", pill(s.evidence ?? "unknown", s.evidence === "ready" ? "supported" : "open"), s.evidence === "ready" ? "metadata health check passed" : "configure endpoint and explicit index allowlist"],
    ["Model planner", pill(s.model ?? "unknown", ["ready", "configured"].includes(s.model) ? "supported" : "open"), s.model === "not-configured" ? "set DEEPSEEK_API_KEY" : "DeepSeek action protocol enabled"],
    ["Knowledge plane", pill(s.knowledge ?? "unknown", s.knowledge === "unavailable" ? "env" : "info"), s.knowledge === "unavailable" ? "hunt continues degraded and overlap remains unknown" : "reviewed estate pack selected"],
    ["Human review", pill("required", "supported"), "decisions are persisted immutably beside proposal digests"],
  ]
  return [
    pageIntro("Runtime truth", "System readiness", "These states come from current configuration and a live evidence health check. Nothing is hard-coded green."),
    tile({ label: "MVP", value: pill(ready ? "READY" : "NOT READY", ready ? "supported" : "open"), meta: ready ? "evidence and model planes available" : "finish the required configuration below" }),
    tile({ label: "Indexes", value: String((s.indexes ?? []).length), meta: (s.indexes ?? []).join(", ") || "none configured" }),
    tile({ label: "Version", value: s.version ?? "—", meta: "local · loopback · token required" }),
    tile({ label: "Features", value: String((s.features ?? []).length), meta: (s.features ?? []).join(" · ") }),
    tile({ span: "12", label: "Runtime planes", body: table(["Plane", "Status", "Detail"], rows) }),
    tile({
      span: "12",
      label: "Limits",
      body: h(
        "ul",
        { class: "list-clean small" },
        h("li", {}, "The server refuses non-loopback binding and short or blank API tokens."),
        h("li", {}, "No synthetic evidence or ACME knowledge can be selected from a production route."),
        h("li", {}, "The frontend cannot publish, deploy, enable or schedule a detection."),
        h("li", {}, "Unknown, unavailable and zero are rendered as different states."),
      ),
    }),
  ]
}

export function notFound() {
  return [emptyState("Not found", "That section does not exist.", h("a", { href: "#/overview" }, "Back to overview"))]
}
