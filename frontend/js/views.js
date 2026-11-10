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
  parseHunt,
  parseProgram,
  pill,
  statusKind,
  table,
  tile,
  toast,
} from "./ui.js"

const HUNT_STORE = "splunkth.hunts.v1"

function storedHunts() {
  try {
    const raw = localStorage.getItem(HUNT_STORE)
    const parsed = raw === null ? [] : JSON.parse(raw)
    return Array.isArray(parsed) ? parsed : []
  } catch {
    return []
  }
}

function saveHunt(entry) {
  try {
    const next = [entry, ...storedHunts()].slice(0, 20)
    localStorage.setItem(HUNT_STORE, JSON.stringify(next))
  } catch {
    // localStorage is a convenience; a private window may refuse it.
  }
}

function formData(form) {
  return Object.fromEntries(new FormData(form).entries())
}

function text(value) {
  return typeof value === "string" ? value.trim() : ""
}

// ── overview ────────────────────────────────────────────────────────────────

export async function overview() {
  const [status, program] = await Promise.all([
    get("/api/status"),
    get("/api/program").catch((error) => ({ ok: false, lines: [], error: error.message })),
  ])
  const s = status.data ?? {}
  const p = parseProgram(linesOf(program))
  const m = p.metrics ?? {}
  const live = s.environment === "live"
  return [
    tile({
      label: "Environment",
      value: pill(live ? "LIVE" : "SYNTHETIC", live ? "info" : "neutral"),
      meta: s.evidence ?? "",
      actions: h("a", { href: "#/data" }, "Open data plane"),
    }),
    tile({ label: "Hunts", value: String(m.hunts ?? 0), meta: "recorded executions" }),
    tile({ label: "Candidates", value: String(m.candidates ?? 0), meta: "deterministic builder" }),
    tile({
      label: "Open gaps",
      value: p.gapsSummary || "0",
      meta: "derived from executions",
      actions: h("a", { href: "#/program" }, "Open program"),
    }),
    tile({
      span: "8",
      label: "Recent findings",
      body:
        p.findings.length === 0
          ? emptyState("No hunts recorded", "Run a hunt or record one in the program.", h("a", { href: "#/hunts" }, "Run a hunt"))
          : h(
              "ul",
              { class: "list-clean" },
              p.findings.slice(0, 6).map((finding) => h("li", {}, finding)),
            ),
    }),
    tile({
      span: "4",
      label: "Verification",
      body: h(
        "div",
        { class: "stack small" },
        h("div", {}, pill("wire verified", "supported"), " ping · indexes · sourcetypes · aggregate · time contract"),
        h("div", {}, pill("live hunt", "open"), " reaches the analyzer; supported scenario still open"),
        h("div", {}, pill("knowledge", "env"), " NotebookLM not live-verified"),
        h("a", { href: "#/status" }, "Full status →"),
      ),
    }),
  ]
}

// ── hunts ───────────────────────────────────────────────────────────────────

export async function hunts() {
  const container = h("div", { class: "stack span-all" })
  const form = h(
    "form",
    { class: "tile tile--half", onSubmit: (event) => void submit(event, container) },
    h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, "Run a hunt")),
    h(
      "div",
      { class: "field" },
      h("label", { for: "hunt-id" }, "Threat id"),
      h("input", { id: "hunt-id", name: "id", type: "text", required: true, value: "ui-threat" }),
    ),
    h(
      "div",
      { class: "field" },
      h("label", { for: "hunt-title" }, "Title"),
      h("input", { id: "hunt-title", name: "title", type: "text", required: true, value: "Suspicious host process execution" }),
    ),
    h(
      "div",
      { class: "field" },
      h("label", { for: "hunt-text" }, "Threat text"),
      h("textarea", { id: "hunt-text", name: "text", required: true }, "powershell.exe executes with a suspicious command line on a host."),
    ),
    h(
      "div",
      { class: "form-row" },
      h(
        "div",
        { class: "field" },
        h("label", { for: "hunt-provider" }, "Planner"),
        h("select", { id: "hunt-provider", name: "providerId" }, h("option", { value: "fake" }, "fake (scripted)"), h("option", { value: "deepseek" }, "deepseek (needs key)")),
      ),
      h(
        "div",
        { class: "field" },
        h("label", { for: "hunt-justification" }, "No-exclusions reason (human input)"),
        h("input", { id: "hunt-justification", name: "noExclusionsJustification", type: "text", placeholder: "optional; required when the rule has no exclusions" }),
      ),
    ),
    h("div", { class: "form-actions" }, h("button", { class: "btn-primary", type: "submit" }, "Run hunt")),
    h("p", { class: "hint" }, "This runs the real controller and may query the configured evidence plane. It never publishes anything."),
  )
  const result = h("div", { class: "tile tile--half", id: "hunt-result" }, emptyState("No run yet", "The verdict, refusal and proposal link appear here."))
  container.append(form, result)
  const history = storedHunts()
  if (history.length > 0) {
    container.append(
      h(
        "div",
        { class: "tile tile--full" },
        h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, "Recent hunts (browser-local)")),
        table(
          ["When", "Threat", "Verdict", "Proposal"],
          history.map((entry) => [
            new Date(entry.at).toLocaleString(),
            entry.threat.id,
            pill(entry.verdict ?? entry.exitCode ?? "unknown"),
            entry.proposal === undefined ? "—" : h("a", { href: `#/proposal?name=${encodeURIComponent(entry.proposal)}` }, "Open proposal"),
          ]),
        ),
      ),
    )
  }
  return container

  async function submit(event, target) {
    event.preventDefault()
    const data = formData(form)
    const button = form.querySelector("button[type=submit]")
    button.disabled = true
    result.replaceChildren(loadingState("Running the hunt…"))
    try {
      const payload = await post("/api/hunts", {
        threat: { id: text(data.id), kind: "threat-intelligence", title: text(data.title), text: text(data.text) },
        providerId: text(data.providerId) || "fake",
        ...(text(data.noExclusionsJustification) === ""
          ? {}
          : { noExclusionsJustification: text(data.noExclusionsJustification) }),
      })
      const parsed = parseHunt(linesOf(payload))
      const proposal = payload.data?.proposal
      result.replaceChildren(
        h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, "Run result"), pill(parsed.verdict ?? (payload.exitCode === 0 ? "completed" : "refused"))),
        h("div", { class: "stack" }, Object.entries(parsed).filter(([key]) => key !== "verdict").map(([key, value]) => h("div", { class: "small" }, h("span", { class: "tile-label" }, `${key} `), value))),
        logBlock(linesOf(payload)),
        proposal === undefined ? null : h("div", { class: "tile-actions" }, h("a", { href: `#/proposal?name=${encodeURIComponent(proposal)}` }, "Review proposal →")),
      )
      saveHunt({ at: new Date().toISOString(), threat: { id: text(data.id) }, verdict: parsed.verdict, proposal, exitCode: payload.exitCode })
      if (proposal !== undefined) toast("Proposal written. A human must review it.")
      else toast("The hunt completed without a proposal.", "error")
    } catch (error) {
      result.replaceChildren(errorState(error.message))
      toast(error.message, "error")
    } finally {
      button.disabled = false
    }
  }
}

export async function huntDetail(index) {
  const entry = storedHunts()[Number(index)]
  if (entry === undefined) return [emptyState("No such hunt", "Open a run from the Hunts page.")]
  return [
    tile({ span: "12", label: `Hunt ${entry.threat.id}`, value: pill(entry.verdict ?? "unknown"), meta: new Date(entry.at).toLocaleString(), actions: entry.proposal === undefined ? null : h("a", { href: `#/proposal?name=${encodeURIComponent(entry.proposal)}` }, "Review proposal →") }),
    tile({ span: "12", label: "Recorded output", body: entry.lines === undefined ? h("p", { class: "muted" }, "The line log was not retained in this browser.") : logBlock(entry.lines) }),
  ]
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
  const validation = document.validation ?? {}
  const backtest = document.backtest ?? {}
  const existing = document.existingDetection ?? {}
  return [
    tile({
      span: "8",
      label: `Proposal ${name}`,
      value: pill(document.status ?? "unknown"),
      meta: `${document.candidateId ?? ""} · ${document.createdAt ?? ""}`,
    }),
    tile({
      span: "4",
      label: "Human decision",
      body: h("p", { class: "small muted" }, "A proposal reaches a human and stops. There is no publish, deploy or schedule route."),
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
    decisionTile(name),
  ]
}

function decisionTile(name) {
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
    result.replaceChildren(loadingState("Recording the human decision…"))
    try {
      const payload = await post("/api/reviews", { name, reviewer: text(data.reviewer), decision })
      const kind = payload.data?.kind
      result.replaceChildren(
        h("div", { class: "stack" }, h("div", {}, pill(kind === "recorded" ? `recorded: ${payload.data.decision}` : "declined", kind === "recorded" ? "supported" : "open")), logBlock(linesOf(payload))),
      )
      toast(kind === "recorded" ? `Decision recorded: ${payload.data.decision}` : "Nothing was recorded.")
    } catch (error) {
      result.replaceChildren(errorState(error.message))
      toast(error.message, "error")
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
    h("div", { class: "field" }, h("label", { for: "rec-id" }, "Threat id"), h("input", { id: "rec-id", name: "id", type: "text", required: true, value: "program-threat" })),
    h("div", { class: "field" }, h("label", { for: "rec-title" }, "Title"), h("input", { id: "rec-title", name: "title", type: "text", required: true, value: "Suspicious host process execution" })),
    h("div", { class: "field" }, h("label", { for: "rec-text" }, "Threat text"), h("textarea", { id: "rec-text", name: "text", required: true }, "powershell.exe executes with a suspicious command line on a host.")),
    h("div", { class: "form-actions" }, h("button", { class: "btn-primary", type: "submit" }, "Record hunt")),
  )
  const recordResult = h("div", { class: "small muted" }, "Records one execution into the store; it does not decide anything.")
  return [
    tile({ label: "Executions", value: String(m.hunts ?? 0), meta: p.store }),
    tile({ label: "Candidates", value: String(m.candidates ?? 0), meta: `${m.supported ?? 0} supported · ${m.refuted ?? 0} refuted` }),
    tile({ label: "Gaps", value: p.gapsSummary || "0", meta: "derived register" }),
    tile({ label: "Environment-limited", value: `${m.environmentLimited ?? 0}%`, meta: "insufficient environment" }),
    tile({
      span: "8",
      label: "Gap register",
      body: table(
        ["Gap", "Kind", "Status", "×", "Detail"],
        p.gaps.map((gap) => [gap.id, gap.kind, pill(gap.status), String(gap.occurrences), gap.detail]),
        { empty: "No gaps recorded." },
      ),
    }),
    tile({ span: "4", label: "Record a hunt", body: h("div", { class: "stack" }, recordForm, recordResult) }),
    tile({ span: "12", label: "Report", body: h("div", { class: "stack" }, h("p", { class: "small" }, p.report), h("ul", { class: "list-clean small" }, p.caveats.map((caveat) => h("li", {}, caveat)))) }),
  ]

  async function record(event) {
    event.preventDefault()
    const data = formData(recordForm)
    recordResult.replaceChildren(loadingState("Recording…"))
    try {
      const payload = await post("/api/program/record", {
        threat: { id: text(data.id), kind: "threat-intelligence", title: text(data.title), text: text(data.text) },
        providerId: "fake",
      })
      recordResult.replaceChildren(logBlock(linesOf(payload)), h("a", { href: "#/program", onClick: () => window.location.reload() }, "Refresh"))
      toast("Execution recorded.")
    } catch (error) {
      recordResult.replaceChildren(errorState(error.message))
      toast(error.message, "error")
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
      h("div", { class: "field" }, h("label", { for: "collect-field" }, "Field"), h("input", { id: "collect-field", name: "field", type: "text", required: true, value: "process_command_line" })),
      h("div", { class: "field" }, h("label", { for: "collect-index" }, "Index (optional)"), h("input", { id: "collect-index", name: "index", type: "text", placeholder: "e.g. botsv1" })),
    ),
    h("div", { class: "form-actions" }, h("button", { class: "btn-primary", type: "submit" }, "Collect")),
  )
  return [estate, form, collectResult]

  async function loadAll() {
    estate.replaceChildren(loadingState("Reading the estate… this can take a moment on a busy index."))
    try {
      const payload = await get("/api/data/all")
      const parsed = parseDataAll(linesOf(payload))
      const partial = !payload.ok && parsed.indexes.length > 0
      estate.replaceChildren(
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
      estate.replaceChildren(errorState(error.message))
      toast(error.message, "error")
    }
  }

  async function collect(event) {
    event.preventDefault()
    const formValues = formData(form)
    collectResult.replaceChildren(loadingState("Asking every sourcetype…"))
    try {
      const query = new URLSearchParams({ field: text(formValues.field) })
      if (text(formValues.index) !== "") query.set("index", text(formValues.index))
      const payload = await get(`/api/data/collect?${query.toString()}`)
      const parsed = parseCollect(linesOf(payload))
      collectResult.replaceChildren(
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
      collectResult.replaceChildren(errorState(error.message))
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
      h("div", { class: "field" }, h("label", { for: "base-index" }, "Index"), h("input", { id: "base-index", name: "index", required: true, value: "endpoint" })),
      h("div", { class: "field" }, h("label", { for: "base-concept" }, "Concept"), h("input", { id: "base-concept", name: "concept", required: true, value: "process creation" })),
      h("div", { class: "field" }, h("label", { for: "base-sourcetype" }, "Sourcetype (optional)"), h("input", { id: "base-sourcetype", name: "sourcetype", type: "text" })),
      h("div", { class: "field" }, h("label", { for: "base-lookback" }, "Lookback days (1–7)"), h("input", { id: "base-lookback", name: "lookbackDays", type: "number", min: "1", max: "7", value: "7" })),
    ),
    h("div", { class: "form-actions" }, h("button", { class: "btn-primary", type: "submit" }, "Profile")),
  )
  return [form, result]

  async function run(event) {
    event.preventDefault()
    const values = formData(form)
    result.replaceChildren(loadingState("Profiling one bounded slice…"))
    try {
      const payload = await post("/api/baselines", {
        index: text(values.index),
        concept: text(values.concept),
        ...(text(values.sourcetype) === "" ? {} : { sourcetype: text(values.sourcetype) }),
        ...(values.lookbackDays === "" ? {} : { lookbackDays: Number(values.lookbackDays) }),
      })
      const parsed = parseBaseline(linesOf(payload))
      result.replaceChildren(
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
      result.replaceChildren(errorState(error.message))
      toast(error.message, "error")
    }
  }
}

// ── status ──────────────────────────────────────────────────────────────────

export async function status() {
  const payload = await get("/api/status")
  const s = payload.data ?? {}
  const rows = [
    ["Offline suite", pill("green", "supported"), "node:test; typecheck clean"],
    ["Splunk MCP wire", pill("verified live", "supported"), "ping · indexes · sourcetypes · aggregate · time contract · guard"],
    ["Raw field discovery", pill("verified live", "supported"), "fieldsummary + measured coverage"],
    ["Live autonomous hunt", pill("inconclusive", "open"), "reaches the analyzer; no supported BOTSv1 scenario yet"],
    ["NotebookLM", pill("not live", "env"), "adapter offline-tested only"],
    ["DeepSeek planner", pill("not live", "env"), "no key exercised"],
  ]
  return [
    tile({ label: "Environment", value: pill(s.environment === "live" ? "LIVE" : "SYNTHETIC", s.environment === "live" ? "info" : "neutral"), meta: s.evidence ?? "" }),
    tile({ label: "Indexes", value: String((s.indexes ?? []).length), meta: (s.indexes ?? []).join(", ") || "none configured" }),
    tile({ label: "Version", value: s.version ?? "—", meta: "local · loopback · token required" }),
    tile({ label: "Features", value: String((s.features ?? []).length), meta: (s.features ?? []).join(" · ") }),
    tile({ span: "12", label: "Verified / unverified", body: table(["Claim", "Status", "Detail"], rows) }),
    tile({
      span: "12",
      label: "Limits",
      body: h(
        "ul",
        { class: "list-clean small" },
        h("li", {}, "The server binds loopback and requires a per-run token; it never exposes credentials."),
        h("li", {}, "The frontend cannot publish, deploy, enable or schedule anything."),
        h("li", {}, "A proposal is a human decision, not an approval in progress."),
        h("li", {}, "See docs/MVP.md and docs/FRONTEND.md in the repository for the full record."),
      ),
    }),
  ]
}

export function notFound() {
  return [emptyState("Not found", "That section does not exist.", h("a", { href: "#/overview" }, "Back to overview"))]
}
