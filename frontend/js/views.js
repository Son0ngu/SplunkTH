import { can, changePassword, download, get, identity, me, post } from "./api.js"
import { createHuntGraph } from "./hunt-graph.js"
import {
  codeBlock,
  createTrace,
  emptyState,
  errorState,
  h,
  linesOf,
  loadingState,
  logBlock,
  makeCollapsible,
  parseBaseline,
  parseCollect,
  parseDataAll,
  parseKv,
  parseProgram,
  pageIntro,
  pill,
  replaceContent,
  statusKind,
  table,
  tile,
  toast,
  wrapTile,
} from "./ui.js"
import { ledgerBlock, lessonsBlock, whitelistRules } from "./investigation.js"

function formData(form) {
  return Object.fromEntries(new FormData(form).entries())
}

function text(value) {
  return typeof value === "string" ? value.trim() : ""
}

/** Sentence-case human prose at render time without changing stored domain values. */
function sentenceCase(value) {
  return String(value ?? "").replace(/^(\s*)([a-z])/, (_, space, first) => `${space}${first.toUpperCase()}`)
}

function actorInput(attributes = {}) {
  const session = identity()
  const signedIn = session?.authMode === "local"
  return h("input", {
    ...attributes,
    type: "text",
    value: signedIn ? session.user?.id ?? "" : attributes.value ?? remembered("splunkth.operator"),
    readonly: signedIn,
    title: signedIn ? "Recorded as the signed-in user" : undefined,
  })
}

/** A verdict as a short pill plus its explanation, so a sentence never sits inside a pill. */
function verdictCell(status) {
  const value = String(status ?? "unknown")
  const [, word = value, detail = ""] = /^([\w-]+)\s*(.*)$/.exec(value) ?? []
  return h("div", {}, pill(word), detail === "" ? null : h("div", { class: "cell-sub" }, detail))
}

const TERMINAL_RUN_STATES = new Set(["completed", "denied", "cancelled", "failed"])
/** Runs per page in the hunt list. */
const HISTORY_PAGE_SIZE = 20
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
  if (event.type === "approval-mode.changed") return `${clock}  approval mode ${payload.from} → ${payload.to} by=${payload.operatorId}`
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

/** A query window in UTC, start to end. */
function windowText(window) {
  return window === undefined ? "—" : `${instantText(window.earliest)} → ${instantText(window.latest)}`
}

function ratioText(value) {
  return value === undefined || value === null ? "—" : `${Number(value).toLocaleString("en-US")}×`
}

/** How a lab run's states read: seen is good, not seen is a finding, anything else is open. */
const LAB_TONE = { verified: "supported", observed: "supported", matched: "supported", failed: "refuted", "not-observed": "refuted", "not-matched": "refuted", "not-seen": "refuted", inconclusive: "open", "seen-uncorrelated": "open", unknown: "open", attempted: "info" }
const LAB_CHECK_LABEL = { matched: "seen with the marker", "seen-uncorrelated": "seen, not tied to this run", "not-seen": "not seen", unknown: "unknown: the search did not complete" }

const LAB_STATE_TONE = { generating: "info", proposed: "info", approved: "supported", rejected: "refuted", failed: "refuted", blocked: "refuted", inconclusive: "open" }
// "Reproduced", "validated" and "safe" are never used for a kit: a scan proves nothing and only a lab run verifies.
const LAB_MODE_LABEL = { "benign-reproducer": "benign reproducer", "insufficient-evidence": "insufficient evidence" }

// Where and when a seed's state was read: a value "not seen" is not seen there and then, nowhere else.
const seedWhere = (seed) =>
  !Array.isArray(seed.periods) || seed.periods.length === 0
    ? (Array.isArray(seed.sources) ? seed.sources : []).join(", ")
    : seed.periods.map((period) => `${period.source} (${windowText(period)})`).join(", ")

const SEED_COVERAGE_LABEL = { observed: "observed", "searched-not-observed": "searched, not observed", unknown: "unknown" }

function summaryBlock(span, label, badge, ...body) {
  const node = h("section", { class: `tile tile--${span}` }, h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, label), badge), ...body)
  return makeCollapsible(node, { label }).node
}

/**
 * The finding the planner proposed about one entity, with the measurements
 * the code read from the searches it cited, and the analyst's answer.
 */
function findingBlock(run, finding, onDecide, position) {
  const answer = findingDecisionOf(run, finding.entityId, position.of)
  const decided = answer !== undefined
  const measurements = Array.isArray(finding.measurements) ? finding.measurements : []
  return summaryBlock(
    "full",
    position.of === 1 ? "Proposed finding" : `Proposed finding ${position.index} of ${position.of}`,
    decided ? pill(answer.decision, answer.decision === "confirmed" ? "supported" : "refuted") : pill("awaiting analyst", "open"),
    h("h3", { class: "finding-entity code" }, finding.value ?? finding.entityId),
    facts([
      ["Field", finding.field],
      ["Proposed conclusion", pill(finding.conclusion ?? "unknown")],
      ["Basis", finding.carriedByEvidence === true ? "Carried by the evidence rules." : "The planner's judgement of the measurements below."],
    ]),
    finding.carriedByEvidence === true
      ? null
      : h("p", { class: "small warning" }, `The evidence rules did not carry this finding. It rests on the planner's reading of measurements the hunt recorded${decided ? "." : ", and needs your decision."}`),
    h("figure", { class: "planner-words" }, h("figcaption", { class: "tile-label" }, "The planner's words"), h("blockquote", {}, finding.statement ?? "")),
    h("div", { class: "tile-label" }, `Measurements · ${measurements.length} · every number is read from the search named beside it`),
    table(
      ["Search", "Source", "Question", "Window", "Value", "Ratio to median", "Population"],
      measurements.map((entry) => [
        entry.searchId,
        h("span", { class: "code" }, entry.source),
        h("span", { class: "cell-wrap" }, entry.question),
        windowText(entry.window),
        countText(entry.value),
        ratioText(entry.ratioToMedian),
        countText(entry.population),
      ]),
      { empty: "The planner cited no search that measured this entity." },
    ),
    decided
      ? facts([
          ["Decision", answer.decision],
          ["Decided by", answer.decidedBy],
          ["Decided at", instantText(answer.decidedAt)],
          ["Note", answer.note],
        ])
      : h(
          "form",
          { class: "decision-form", onSubmit: onDecide },
          h("input", { type: "hidden", name: "entityId", value: finding.entityId }),
          h("p", { class: "small muted" }, "Your answer is recorded beside the proposal. It does not change the hunt's verdict."),
          h("div", { class: "form-row" },
            h("div", { class: "field" }, h("label", {}, "Reviewer"), actorInput({ name: "reviewerId", required: true, placeholder: "SOC analyst name" })),
            h("div", { class: "field" }, h("label", {}, "Note"), h("input", { name: "note", type: "text", placeholder: "Optional: why you confirm or reject" })),
          ),
          h("div", { class: "inline-actions" },
            h("button", { class: "btn-primary", type: "submit", name: "decision", value: "confirmed" }, "Confirm finding"),
            h("button", { class: "btn-danger", type: "submit", name: "decision", value: "rejected" }, "Reject finding"),
          ),
        ),
  )
}

/**
 * What a finished hunt did and found, from the summary it wrote itself:
 * statistics, the verdict and its reason, the proposed finding, what was
 * traced, and what was left open.
 */
function huntSummary(run, onDecide, onCheckRoutine) {
  const summary = run.summary
  const stats = summary.statistics ?? {}
  const searches = stats.searches ?? {}
  const traced = summary.traced ?? {}
  const verdict = summary.verdict ?? {}
  const open = Array.isArray(summary.open) ? summary.open : []
  const list = (value) => (Array.isArray(value) ? value : [])
  const sources = list(stats.sources)
  return h(
    "div",
    { class: "tile-grid" },
    h(
      "div",
      { class: "tile-label span-all" },
      summary.basis === "trace"
        ? "Hunt summary · read back from this run's trace (it ran before hunts wrote measurements, entities and findings)"
        : "Hunt summary · counted from the hunt's own records",
    ),
    metricCard(
      "Searches",
      countText((searches.aggregate ?? 0) + (searches.evidence ?? 0)),
      `${countText(searches.aggregate)} aggregate · ${countText(searches.evidence)} raw-event · ${countText(searches.timeProfile)} time-profile${(searches.samples ?? 0) > 0 ? ` · ${searches.samples} sample` : ""}${(searches.baselines ?? 0) > 0 ? ` · ${searches.baselines} baseline` : ""}${(searches.failed ?? 0) > 0 ? ` · ${searches.failed} failed` : ""}${(searches.notRun ?? 0) > 0 ? ` · ${searches.notRun} not run` : ""}`,
      "Q",
    ),
    metricCard("Events counted", countText(stats.eventsCounted), `${countText(stats.rawEventsRead)} raw event(s) read`, "E", "blue"),
    metricCard("Sources searched", countText(sources.length), stats.covered === undefined ? "No search completed" : windowText(stats.covered), "S", "slate"),
    metricCard("Planner turns", countText(stats.plannerTurns), `${countText(stats.refusedActions)} refused · ${countText(stats.plannerFailures)} without an answer`, "P", (stats.plannerFailures ?? 0) > 0 ? "amber" : "mint"),
    summaryBlock(
      "wide",
      "Verdict",
      pill(verdict.status ?? "unknown"),
      h("p", {}, `${verdict.termination ?? ""} — ${verdict.detail ?? ""}`),
      verdict.analyzerReason === undefined ? null : [h("div", { class: "tile-label" }, "The analyzer's reason"), h("p", { class: "small" }, verdict.analyzerReason)],
      facts([["Sources", sources.join(", ")]]),
    ),
    summaryBlock(
      "third",
      "Not established",
      pill(String(open.length), open.length === 0 ? "neutral" : "open"),
      open.length === 0
        ? h("p", { class: "small muted" }, "The hunt recorded nothing left open.")
        : h("ul", { class: "list-clean small" }, open.map((entry) => h("li", {}, entry))),
    ),
    list(traced.questions).length === 0
      ? null
      : summaryBlock(
          "full",
          "Hunt plan · what the brief asks, and the searches that answered it",
          pill(`${list(traced.questions).filter((question) => list(question.searches).length > 0).length}/${list(traced.questions).length} answered`, list(traced.questions).every((question) => list(question.searches).length > 0) ? "supported" : "open"),
          table(
            ["Question", "Asked", "Answered by"],
            list(traced.questions).map((question) => [
              question.id,
              h("span", { class: "cell-wrap" }, question.text),
              list(question.searches).length === 0 ? pill("no search", "open") : list(question.searches).join(", "),
            ]),
          ),
        ),
    findingsOf(summary).map((finding, index, all) => findingBlock(run, finding, onDecide, { index: index + 1, of: all.length })),
    list(traced.suspects).length === 0
      ? null
      : summaryBlock(
          "full",
          "Measured suspects · outliers on what the brief claims, named or not",
          pill(`${list(traced.suspects).filter((entry) => !entry.named).length} not named`, list(traced.suspects).some((entry) => !entry.named) ? "open" : "neutral"),
          table(
            ["Entity", "Stands out on", "Strongest ratio", "In a finding"],
            list(traced.suspects).map((entry) => [
              h("span", { class: "cell-wrap code" }, entry.entityId),
              list(entry.dimensions).join(", "),
              ratioText(entry.ratioToMedian),
              // A whitelisted suspect is listed with its numbers; the hunt did not investigate it by itself.
              h("div", { class: "inline-actions" }, entry.named ? pill("named", "info") : pill("not named", "open"), entry.whitelisted === true ? pill("whitelisted", "neutral") : null),
            ]),
          ),
        ),
    list(traced.routine).length === 0
      ? null
      : summaryBlock(
          "full",
          "Whitelist and routine · labelled entities stay listed and ranked and are not investigated by the hunt itself; and checks an analyst ordered",
          pill(`${list(traced.routine).filter((check) => check.verdict === "known-benign").length} labelled`, list(traced.routine).some((check) => check.verdict === "outbound") ? "open" : "neutral"),
          table(
            ["Entity", "Source", "Result", "Days present", "Usual per day", "What was found"],
            list(traced.routine).map((check) => [
              h("span", { class: "code" }, check.entityId),
              h("span", { class: "code" }, check.source),
              pill(ROUTINE_LABEL[check.verdict] ?? check.verdict, routineTone(check.verdict)),
              check.daysChecked > 0 ? `${check.daysPresent} / ${check.daysChecked}` : "—",
              countText(check.medianPerDay),
              h("span", { class: "cell-wrap" }, check.reason),
            ]),
          ),
        ),
    list(traced.profiles).map((profile) =>
      summaryBlock(
        "full",
        `Entity profile · ${profile.of || "all events"} · ${profile.source}`,
        pill(`${list(profile.fields).length} fields`, "neutral"),
        table(
          ["Field", "Different values", "Leading values (events)"],
          list(profile.fields).map((field) => [h("span", { class: "code" }, field.field), countText(field.distinct), h("span", { class: "cell-wrap" }, list(field.top).join(" · "))]),
          { scroll: true },
        ),
      ),
    ),
    summaryBlock(
      "full",
      "Searches",
      pill(String(list(traced.searches).length), "neutral"),
      table(
        ["ID", "Kind", "Source", "Question", "Window", "Status", "Events", "Rows"],
        list(traced.searches).map((entry) => [
          entry.id,
          entry.kind,
          h("span", { class: "code" }, entry.source),
          h("span", { class: "cell-wrap" }, entry.question),
          windowText(entry.window),
          pill(entry.status ?? "unknown", entry.status === "ok" || entry.status === "rewritten" ? "supported" : entry.status === "error" ? "refuted" : "neutral"),
          countText(entry.events),
          countText(entry.rows),
        ]),
        { scroll: true, empty: "The planner ran no search." },
      ),
    ),
    list(summary.seedCoverage).length === 0
      ? null
      : summaryBlock(
          "full",
          "Seed coverage · what the hunt's own searches saw of each value it started from",
          pill(
            ["observed", "searched-not-observed", "unknown"]
              .map((state) => `${list(summary.seedCoverage).filter((seed) => seed.state === state).length} ${SEED_COVERAGE_LABEL[state]}`)
              .join(" · "),
            "neutral",
          ),
          table(
            ["Seed", "State", "Searches", "Where"],
            list(summary.seedCoverage).map((seed) => [
              h("span", { class: "cell-wrap code" }, seed.value),
              pill(SEED_COVERAGE_LABEL[seed.state] ?? seed.state, seed.state === "observed" ? "supported" : seed.state === "unknown" ? "open" : "neutral"),
              list(seed.searches).join(", ") || "—",
              h(
                "span",
                { class: "cell-wrap" },
                seed.state === "observed"
                  ? `seen in ${seedWhere(seed)}`
                  : seed.state === "searched-not-observed"
                  ? `not seen in ${seedWhere(seed)}; other sources and other periods were not searched for it`
                  : list(seed.searches).length === 0
                  ? "no search followed it"
                  : "no search could tell: shared with other seeds, narrowed further, or not completed",
              ),
            ]),
            { scroll: true },
          ),
        ),
    summaryBlock(
      "full",
      "Measured",
      pill(String(list(traced.observations).length), "neutral"),
      table(
        ["Entity", "What was measured"],
        list(traced.observations).map((entry) => [
          h("span", { class: "cell-wrap code" }, entry.entityId),
          h(
            "span",
            { class: "cell-wrap" },
            entry.dimension === "rarity"
              ? `rarity: ${ratioText(entry.ratioToMedian)} rarer than the median of ${countText(entry.population)} values, absent from the window before${entry.within === undefined ? "" : ` within ${entry.within}`}`
              : entry.linkedTo === undefined
              ? `${entry.dimension}${entry.measuredField === undefined ? "" : ` (distinct ${entry.measuredField})`}: ${ratioText(entry.ratioToMedian)} the median across ${countText(entry.population)} entities${entry.within === undefined ? "" : ` within ${entry.within}`}`
              : `linkage: also present in ${entry.linkedTo} (${countText(entry.events)} event(s))`,
          ),
        ]),
        { scroll: true, empty: "No entity was measured as standing out or as linked." },
      ),
    ),
    summaryBlock(
      "full",
      "Entities that stood out",
      pill(String(list(traced.entities).length), "neutral"),
      table(
        ["Entity", "Routine", "Count", "Ratio to median", "Share"],
        list(traced.entities).map((entry) => [
          entry.history === undefined
            ? h("span", { class: "cell-wrap code" }, entry.entityId)
            : h("div", {}, h("span", { class: "cell-wrap code" }, entry.entityId), h("span", { class: "cell-wrap small muted" }, `Earlier: ${entry.history}`)),
          routineCell(entry, list(traced.routine).find((check) => check.entityId === entry.entityId), onCheckRoutine),
          countText(entry.count),
          // Measured inside a filter, the ratio compares it with that filter's values only.
          entry.within === undefined ? ratioText(entry.ratioToMedian) : h("div", {}, ratioText(entry.ratioToMedian), h("div", { class: "cell-wrap small muted" }, `inside ${entry.within}`)),
          entry.shareOfTotal === undefined ? "—" : entry.shareOfTotal > 0 && entry.shareOfTotal < 0.01 ? "<1%" : `${Math.round(entry.shareOfTotal * 100)}%`,
        ]),
        { scroll: true, empty: "No aggregate surfaced an entity." },
      ),
    ),
    summaryBlock(
      "wide",
      "Evidence read",
      pill(String(list(traced.evidence).length), "neutral"),
      table(
        ["ID", "Stance", "Confidence", "Finding"],
        list(traced.evidence).map((entry) => [
          entry.id,
          pill(entry.stance ?? "unknown"),
          `${Math.round((entry.confidence ?? 0) * 100)}%`,
          h("span", { class: "cell-wrap" }, entry.finding),
        ]),
        { scroll: true, empty: "No raw events were read." },
      ),
    ),
    summaryBlock(
      "third",
      "Activity peaks",
      pill(String(list(traced.peaks).length), "neutral"),
      list(traced.peaks).length === 0
        ? h("p", { class: "small muted" }, "No period stood out, or the time profile was not read.")
        : h(
            "ul",
            { class: "list-clean small" },
            list(traced.peaks).map((peak) =>
              h(
                "li",
                {},
                h("div", {}, `${peak.source} · ${String(peak.start ?? "").slice(0, 10)}`),
                h("div", { class: "muted" }, `${countText(peak.count)} event(s), ${ratioText(peak.ratioToMedian)} the median period`),
                peak.covered === true ? null : h("div", { class: "warning" }, "not searched"),
              ),
            ),
          ),
    ),
    lessonsBlock(traced.lessons),
    // The ledger holds the estate's own values, as the trace does, and exists once the hunt has ended.
    run.completedAt !== undefined && can("data.unmask") ? ledgerBlock(run.runId) : null,
  )
}

/**
 * A table of runs whose rows open in place: a click on a row (or Enter/Space
 * on it, for a keyboard) loads that run and drops its summary down under the
 * row. One request per row, made when it is first opened. A finding's
 * decision form works here as it does on the run's own page.
 */
function runTable(headers, entries, cellsOf, empty = "Nothing to show.") {
  if (entries.length === 0) return table(headers, [], { empty })
  const body = h("tbody")
  for (const entry of entries) {
    const name = entry.threat?.title ?? entry.threat?.id ?? entry.runId
    const panel = h("td", { colspan: headers.length, class: "row-detail" })
    const detail = h("tr", { class: "row-detail-row", hidden: true }, panel)
    // The row is the control: focusable, announced as a button that expands.
    const row = h(
      "tr",
      { class: "row-open", tabindex: "0", role: "button", "aria-expanded": "false", "aria-label": `Summary of ${name}` },
      cellsOf(entry).map((cell) => h("td", {}, cell)),
    )
    let loaded = false

    const show = async () => {
      replaceContent(panel, loadingState("Loading the run's summary…"))
      try {
        const run = (await get(`/api/hunts/${encodeURIComponent(entry.runId)}`)).data ?? {}
        loaded = true
        replaceContent(
          panel,
          run.summary === undefined
            ? h("p", { class: "small muted" }, "This run has no summary yet: it has not reached a verdict.")
            : huntSummary(run, (event) => void decide(event, run), (entityId, button) => void checkRoutine(run, entityId, button, show)),
        )
      } catch (error) {
        replaceContent(panel, errorState("The run could not be loaded", error.message))
      }
    }
    const decide = async (event, run) => {
      event.preventDefault()
      const decision = event.submitter?.value
      const values = formData(event.currentTarget)
      const buttons = [...event.currentTarget.querySelectorAll("button[type=submit]")]
      for (const button of buttons) button.disabled = true
      try {
        await post(`/api/hunts/${encodeURIComponent(run.runId)}/finding`, {
          expectedRevision: run.revision,
          reviewerId: text(values.reviewerId),
          decision,
          ...(text(values.entityId) === "" ? {} : { entityId: text(values.entityId) }),
          ...(text(values.note) === "" ? {} : { note: text(values.note) }),
        })
        remember("splunkth.operator", text(values.reviewerId))
        toast(`Finding ${decision}. The hunt's verdict is unchanged.`)
      } catch (error) {
        toast(error.message, "error")
      }
      // Either way, show what is now recorded.
      await show()
    }
    const flip = () => {
      const opening = detail.hidden
      detail.hidden = !opening
      row.classList.toggle("row-open--shown", opening)
      row.setAttribute("aria-expanded", String(opening))
      if (opening && !loaded) void show()
    }
    // A link or a control inside the row keeps its own meaning.
    row.addEventListener("click", (event) => {
      if (event.target.closest("a, input, select, textarea, button") === null) flip()
    })
    row.addEventListener("keydown", (event) => {
      if (event.target !== row || (event.key !== "Enter" && event.key !== " ")) return
      event.preventDefault()
      flip()
    })
    body.append(row, detail)
  }
  const head = h("thead", {}, h("tr", {}, headers.map((header) => h("th", { scope: "col" }, header))))
  return h("div", { class: "table-wrap" }, h("table", { class: "table-runs" }, head, body))
}

/** What is known of an entity's routine, or the button that orders the check. */
function routineCell(entry, check, onCheckRoutine) {
  if (check !== undefined) return pill(ROUTINE_LABEL[check.verdict] ?? check.verdict, routineTone(check.verdict))
  if (entry.source === undefined || onCheckRoutine === undefined || !can("hunt.start")) return "—"
  return h("button", { type: "button", class: "chip", title: `Read ${entry.entityId}'s events per day in ${entry.source}, three days to a month back`, onClick: (event) => onCheckRoutine(entry.entityId, event.currentTarget) }, "Check")
}

/** Orders a routine check of one entity; the run's summary then carries the result. */
async function checkRoutine(run, entityId, button, refresh) {
  button.disabled = true
  button.textContent = "Checking…"
  try {
    const result = (await post(`/api/hunts/${encodeURIComponent(run.runId)}/routine`, { entityId })).data
    toast(result?.check?.reason ?? "Routine checked.")
    await refresh()
  } catch (error) {
    button.disabled = false
    button.textContent = "Check"
    toast(error.message, "error")
  }
}

/** Outbound and revoked want attention; a label or a proposal is information. */
function routineTone(verdict) {
  return verdict === "outbound" || verdict === "changed" || verdict === "overruled" ? "open" : verdict === "routine" || verdict === "known-benign" ? "info" : "neutral"
}

/** The findings of a summary, whether written before or after findings were a list. */
function findingsOf(summary) {
  return Array.isArray(summary.findings) ? summary.findings : summary.finding === undefined ? [] : [summary.finding]
}

/** The answer recorded for one finding; an older run kept one answer for its only finding. */
function findingDecisionOf(run, entityId, count) {
  const recorded = run.findingDecisions?.[entityId]
  if (recorded !== undefined) return recorded
  if (run.findingDecision === undefined || count !== 1) return undefined
  return { decision: run.findingDecision, decidedBy: run.findingDecidedBy, decidedAt: run.findingDecidedAt, note: run.findingNote }
}

const ROUTINE_LABEL = {
  routine: "routine · proposed",
  "known-benign": "known benign",
  outbound: "daily, talks outside",
  changed: "daily, but not this period",
  "not-daily": "not daily",
  "too-short": "too little history",
  external: "external address",
  unknown: "not checked",
  overruled: "revoked by an analyst",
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
    return { date, key: date.toDateString(), count: 0 }
  })
  const byDay = new Map(days.map((day) => [day.key, day]))
  for (const run of runs) {
    const date = new Date(run.completedAt)
    if (!Number.isFinite(date.getTime())) continue
    // Local calendar day on both sides: a UTC key drops today's runs for a viewer east of Greenwich.
    const day = byDay.get(date.toDateString())
    if (day !== undefined) day.count += 1
  }
  const max = Math.max(1, ...days.map((day) => day.count))
  return h(
    "div",
    { class: "activity-chart", "aria-label": "Agent runs over the last seven days" },
    days.map((day) => {
      const height = day.count === 0 ? 0 : Math.max(4, Math.round((day.count / max) * 100))
      return h(
        "div",
        { class: "activity-column" },
        h(
          "div",
          { class: "activity-track" },
          h("div", { class: "activity-bar", style: { height: `${height}%` }, "data-zero": String(day.count === 0) }, h("span", { class: "activity-count" }, String(day.count))),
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
      { hero: true },
    ),
    metricCard("MVP readiness", ready ? "READY" : "SETUP", `Evidence ${s.evidence ?? "unknown"} · Model ${s.model ?? "unknown"}`, "R", ready ? "mint" : "amber"),
    metricCard("Agent runs", String(recent.length), "Durable local run artifacts", "A", "blue"),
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
      program.ok === false ? "Program state unavailable" : "Program store only · agent runs are counted separately",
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
          : runTable(["Completed", "Threat", "Verdict", "Artifact"], recent.slice(0, 6), (run) => [
              new Date(run.completedAt ?? run.startedAt).toLocaleString(),
              run.threat?.title ?? run.threat?.id ?? "—",
              verdictCell(run.status ?? run.state),
              h("a", { href: `#/hunts?run=${encodeURIComponent(run.runId)}` }, "Inspect trace"),
            ]),
    }),
  ]
}

// ── approval mode ───────────────────────────────────────────────────────────

const APPROVAL_MODES = [
  ["manual", "Manual", "You approve the plan and every raw-evidence search."],
  ["plan", "Plan", "You approve the plan once. Evidence searches inside it run without asking."],
  ["auto", "Auto accept", "The plan and the evidence searches inside the index allowlist run without asking."],
]
const MODE_ALWAYS = "In every mode a new index, an unusual query and a detection proposal still wait for a person."

/** How many polls in a row may fail before a run's live view gives up: about a minute. */
const MAX_POLL_FAILURES = 20

function modeLabel(mode) {
  return APPROVAL_MODES.find(([id]) => id === mode)?.[1] ?? "Manual"
}

/** Per-viewer convenience only: the last operator name and mode typed in this browser. */
function remembered(key) {
  try {
    return localStorage.getItem(key) ?? ""
  } catch {
    return ""
  }
}

function remember(key, value) {
  try {
    localStorage.setItem(key, value)
  } catch {
    // private windows may refuse storage
  }
}

/** Three buttons, one pressed, and one line saying what the pressed mode does. */
/** The lesser of a mode and the deployment's ceiling: a run acts in no mode above it. */
function cappedMode(mode, ceiling) {
  const rank = (id) => APPROVAL_MODES.findIndex(([candidate]) => candidate === id)
  return rank(mode) <= rank(ceiling) ? mode : ceiling
}

function modeSwitch(current, onPick, ceiling = "auto") {
  const hint = h("p", { class: "small muted mode-hint" })
  const buttons = APPROVAL_MODES.map(([mode, label]) => {
    const allowed = cappedMode(mode, ceiling) === mode
    return h(
      "button",
      {
        type: "button",
        class: "segment",
        dataset: { mode },
        disabled: !allowed,
        ...(allowed ? {} : { title: "Not allowed by this deployment (SPLUNKTH_MAX_APPROVAL_MODE)" }),
        onClick: () => onPick(mode),
      },
      label,
    )
  })
  const show = (wanted) => {
    const mode = cappedMode(wanted, ceiling)
    for (const button of buttons) button.setAttribute("aria-pressed", String(button.dataset.mode === mode))
    hint.textContent = APPROVAL_MODES.find(([id]) => id === mode)?.[2] ?? ""
  }
  show(current)
  return {
    node: h("div", { class: "mode-switch" }, h("div", { class: "segmented", role: "group", "aria-label": "Approval mode" }, buttons), hint),
    show,
  }
}

// ── hunts ───────────────────────────────────────────────────────────────────

export async function hunts(_segments, params = new URLSearchParams()) {
  let historyPage = 1
  const historyPayload = await get(`/api/hunts?page=${historyPage}&pageSize=${HISTORY_PAGE_SIZE}`)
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
  // Its children are tiles of the page's bento themselves.
  const container = h("div", { class: "contents" })
  container.append(
    pageIntro(
      "Autonomous investigation",
      "Give the agent a threat, not a query.",
      "The model planner selects from a constrained action protocol. SplunkTH validates, budgets, executes and records the evidence path before the agent may conclude.",
    ),
  )
  const modeCeiling = APPROVAL_MODES.some(([id]) => id === historyPayload.maxApprovalMode) ? historyPayload.maxApprovalMode : "auto"
  let composerMode = cappedMode(
    APPROVAL_MODES.some(([id]) => id === remembered("splunkth.approvalMode")) ? remembered("splunkth.approvalMode") : "manual",
    modeCeiling,
  )
  const composerSwitch = modeSwitch(composerMode, (mode) => {
    composerMode = mode
    composerSwitch.show(mode)
  }, modeCeiling)
  const form = h(
    "form",
    { class: "tile tile--full hunt-composer", onSubmit: (event) => void submit(event) },
    h("div", { class: "tile-head" }, h("div", {}, h("div", { class: "tile-label" }, "Hunt brief"), h("h3", {}, "What should the agent investigate?"))),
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
    h(
      "div", { class: "form-row" },
      h("div", { class: "field" },
        h("label", { for: "hunt-operator" }, "Operator ID", h("span", { class: "optional" }, "Answers for the mode")),
        actorInput({ id: "hunt-operator", name: "operatorId", placeholder: "SOC analyst name" }),
      ),
      h("div", { class: "field" },
        h("label", {}, "Approval mode"),
        composerSwitch.node,
        h("p", { class: "small muted mode-always" }, MODE_ALWAYS),
      ),
    ),
    h("div", { class: "form-actions form-actions--split" }, h("p", { class: "hint" }, "Live evidence only · bounded queries · no auto-deploy"), h("button", { class: "btn-primary", type: "submit" }, "Start agent hunt")),
  )
  makeCollapsible(form, { label: "hunt brief" })
  // A section of the page, not a tile: what it holds are tiles.
  const result = h(
    "section",
    { class: "run-workspace", id: "hunt-result" },
    h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, "Run workspace")),
    emptyState("Agent idle", "The live execution trace and verdict will appear here."),
  )
  const resultContent = makeCollapsible(result, { label: "run workspace" }).content
  const graph = createHuntGraph({ runs: history })
  const historyCount = pill("0 runs", "neutral")
  const historyBody = h("div")
  const historyTile = h(
    "div",
    { class: "tile tile--full" },
    h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, "Durable run history"), historyCount),
    historyBody,
  )
  makeCollapsible(historyTile, { label: "durable run history" })
  container.append(form, result, graph.node, historyTile)
  // Runs ticked in the history table, kept across a refresh of the same page.
  const selectedRuns = new Set()
  renderHistory(history, historyPayload.page)
  // What is on screen for the selected run. The trace and the graph live as
  // long as the run is shown; only the summary is rebuilt, and only when what
  // it displays changed. Rebuilding everything on each poll is what used to
  // reset the trace's scroll position and wipe a half-typed form every second.
  let shown = null
  let latestRun = null
  let watchGeneration = 0
  let historyState = null
  if (selected !== undefined) {
    const selectedView = renderRun(selected[0].data ?? {}, selected[1].data ?? [])
    if (!selectedView.terminal && selectedRunId !== null) {
      // Wait until app.js attaches this view. The poller exits as soon as the
      // result node is detached by navigation, while the server-side job keeps
      // running independently.
      window.setTimeout(() => {
        if (result.isConnected) void watchRun(selectedRunId)
      }, 0)
    }
  }
  return container

  function renderHistory(entries, page) {
    const total = page?.total ?? entries.length
    historyCount.textContent = `${total} ${total === 1 ? "run" : "runs"}`
    for (const runId of [...selectedRuns]) if (!entries.some((entry) => entry.runId === runId)) selectedRuns.delete(runId)
    const canDelete = can("soc.manage")
    const stopButton = h("button", { type: "button", class: "chip", onClick: () => void act("stop", [...selectedRuns]) }, "Stop selected")
    const deleteButton = canDelete ? h("button", { type: "button", class: "chip chip-danger", onClick: () => void act("delete", [...selectedRuns]) }, "Delete selected") : null
    const syncButtons = () => {
      const count = selectedRuns.size
      stopButton.disabled = count === 0
      stopButton.textContent = count === 0 ? "Stop selected" : `Stop selected (${count})`
      if (deleteButton !== null) {
        deleteButton.disabled = count === 0
        deleteButton.textContent = count === 0 ? "Delete selected" : `Delete selected (${count})`
      }
    }
    const tick = (runId, checked) => {
      if (checked) selectedRuns.add(runId)
      else selectedRuns.delete(runId)
      syncButtons()
    }
    const allBox = h("input", { type: "checkbox", "aria-label": "Select every run on this page", checked: entries.length > 0 && entries.every((entry) => selectedRuns.has(entry.runId)) })
    allBox.addEventListener("change", () => {
      for (const entry of entries) tick(entry.runId, allBox.checked)
      for (const box of historyBody.querySelectorAll("input[data-run]")) box.checked = allBox.checked
    })
    const pages = page?.pages ?? 1
    const number = page?.number ?? 1
    const pager = h(
      "div",
      { class: "inline-actions pager" },
      h("button", { type: "button", class: "chip", disabled: number <= 1, onClick: () => void goTo(number - 1) }, "‹ Previous"),
      h("span", { class: "small muted" }, `Page ${number} of ${pages}`),
      h("button", { type: "button", class: "chip", disabled: number >= pages, onClick: () => void goTo(number + 1) }, "Next ›"),
    )
    syncButtons()
    replaceContent(
      historyBody,
      h("div", { class: "inline-actions history-actions" }, h("label", { class: "small" }, allBox, " Select page"), stopButton, deleteButton),
      runTable(
        ["", "When", "Threat", "Verdict", "Artifact / Proposal"],
        entries,
        (entry) => {
          const ended = TERMINAL_RUN_STATES.has(entry.state) || entry.state === "awaiting-proposal-review"
          const box = h("input", { type: "checkbox", "data-run": entry.runId, "aria-label": `Select ${entry.threat?.title ?? entry.runId}`, checked: selectedRuns.has(entry.runId) })
          box.addEventListener("change", () => tick(entry.runId, box.checked))
          return [
            box,
            new Date(entry.completedAt ?? entry.startedAt).toLocaleString(),
            entry.threat?.title ?? entry.threat?.id ?? "—",
            verdictCell(entry.status ?? entry.state ?? entry.exitCode),
            h(
              "div",
              { class: "inline-actions" },
              h("a", { href: `#/hunts?run=${encodeURIComponent(entry.runId)}` }, "Inspect trace"),
              entry.proposal === undefined ? null : h("a", { href: `#/proposal?name=${encodeURIComponent(entry.proposal)}` }, "Open proposal"),
              ended ? null : h("button", { type: "button", class: "chip", onClick: () => void act("stop", [entry.runId]) }, "Stop"),
              ended && canDelete ? h("button", { type: "button", class: "chip chip-danger", onClick: () => void act("delete", [entry.runId]) }, "Delete") : null,
            ),
          ]
        },
        "No durable run has been recorded.",
      ),
      pages > 1 ? pager : null,
    )
  }

  /** Stops or deletes the named runs; each answers for itself, and the page shows what is now recorded. */
  async function act(action, runIds) {
    if (runIds.length === 0) return
    if (action === "delete" && !window.confirm(`Delete ${runIds.length} hunt(s) and their records? This cannot be undone.`)) return
    try {
      const payload = await post(`/api/hunts/${action}`, { runIds })
      const results = Array.isArray(payload.data) ? payload.data : []
      const failed = results.filter((result) => !result.ok)
      for (const result of results) if (result.ok) selectedRuns.delete(result.runId)
      const done = results.length - failed.length
      toast(
        failed.length === 0
          ? `${action === "stop" ? "Stopped" : "Deleted"} ${done} hunt(s).`
          : `${action === "stop" ? "Stopped" : "Deleted"} ${done}; ${failed.length} could not be: ${failed[0].error}`,
        failed.length === 0 ? undefined : "error",
      )
    } catch (error) {
      toast(error.message, "error")
    }
    await refreshHistory()
  }

  async function goTo(number) {
    historyPage = number
    await refreshHistory()
  }

  async function refreshHistory() {
    const payload = await get(`/api/hunts?page=${historyPage}&pageSize=${HISTORY_PAGE_SIZE}`)
    const entries = Array.isArray(payload.data) ? payload.data : []
    renderHistory(entries, payload.page)
    graph.setRuns(entries)
  }

  function renderRun(run, events = []) {
    const runId = run.runId ?? "unknown"
    latestRun = run
    const trace = eventLog(events)
    const legacyTrace = linesOf(run).filter((line) => /^(phase|progress|action|analysis|mcp-query|mcp-spl|mcp-result|verdict)\s+/.test(line))
    const visibleTrace = trace.length > 0 ? trace : legacyTrace
    const waiting = WAITING_RUN_STATES.has(run.state)
    const terminal = TERMINAL_RUN_STATES.has(run.state)
    const proposal = run.proposal
    const status = run.status ?? run.state ?? "unknown"
    const receipts = Array.isArray(run.executionReceipts) ? run.executionReceipts : []
    const inconclusive = terminal && String(status).toLowerCase().includes("inconclusive")

    if (shown === null || shown.runId !== runId) {
      shown = {
        runId,
        signature: "",
        head: h("div", { class: "tile-head" }),
        summary: h("div", { class: "run-summary" }),
        hunt: h("div", { class: "hunt-summary" }),
        traceNote: h("p", { class: "small muted" }),
        trace: createTrace(),
      }
      replaceContent(
        resultContent,
        shown.head,
        shown.summary,
        shown.hunt,
        h("div", { class: "tile-label trace-title" }, "Live MCP trace · durable guarded SPL + result summary"),
        shown.traceNote,
        shown.trace.node,
      )
      // The run's state and its trace are tiles of their own, around the summary's tiles.
      wrapTile(shown.head, shown.summary)
      wrapTile(shown.hunt.nextElementSibling, shown.traceNote, shown.trace.node)
      graph.show(runId)
    }

    const signature = JSON.stringify([
      run.state,
      status,
      run.approvalMode,
      run.pendingApproval?.approvalId,
      proposal,
      run.programRecordedAt,
      run.programEligible,
      receipts.map((receipt) => receipt.outcome),
      inconclusive ? events.length : 0,
      run.summary !== undefined,
      run.findingDecision,
      run.findingDecisions ?? {},
      run.summary?.traced?.routine ?? [],
    ])
    if (signature !== shown.signature) {
      shown.signature = signature
      renderSummary(run, events, { waiting, terminal, status, receipts, inconclusive })
      replaceContent(shown.hunt, run.summary === undefined ? null : huntSummary(run, (event) => void decideFinding(event), (entityId, button) => void checkRoutine(run, entityId, button, () => refreshRun(run.runId))))
      graph.refresh()
    }

    shown.traceNote.hidden = visibleTrace.length > 0
    shown.traceNote.textContent = waiting ? "The requested checkpoint is shown in Decision queue." : "Waiting for the worker to report progress…"
    shown.trace.node.hidden = visibleTrace.length === 0
    if (visibleTrace.length > 0) shown.trace.update(visibleTrace)
    return { proposal, status, waiting, terminal }
  }

  async function exportRun(runId, format, button) {
    button.disabled = true
    try {
      toast(`Saved ${await download(`/api/hunts/${encodeURIComponent(runId)}/export?format=${format}`)}`)
    } catch (error) {
      toast(error.message, "error")
    } finally {
      button.disabled = false
    }
  }

  function renderSummary(run, events, { waiting, terminal, status, receipts, inconclusive }) {
    const runId = run.runId ?? "unknown"
    const proposal = run.proposal
    const mode = run.approvalMode ?? "manual"
    const pendingApproval = run.pendingApproval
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
      h(
        "div",
        { class: "export-group", role: "group", "aria-label": "Export this hunt" },
        h("span", { class: "tile-label" }, "Export"),
        ["txt", "json", "xlsx"].map((format) =>
          h("button", { type: "button", class: "chip", title: `Download this hunt as .${format}`, onClick: (event) => void exportRun(runId, format, event.currentTarget) }, `.${format}`),
        ),
      ),
    )
    const programForm = canAddToProgram
      ? h(
          "form",
          { class: "program-handoff", onSubmit: (event) => void recordProgram(event) },
          h("div", { class: "tile-label" }, "Explicit program handoff"),
          h("p", { class: "small muted" }, "This ad-hoc run is not counted in Program hunts until a SOC analyst records it."),
          h("div", { class: "form-row" },
            h("div", { class: "field" }, h("label", {}, "Operator ID"), actorInput({ name: "operatorId", required: true, placeholder: "SOC analyst name" })),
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
            { class: "decision-form", onSubmit: (event) => void cancelRun(event) },
            h("div", { class: "form-row" },
              h("div", { class: "field" }, h("label", {}, "Operator ID"), actorInput({ name: "operatorId", required: true, placeholder: "SOC analyst name" })),
              h("div", { class: "field" }, h("label", {}, "Cancellation reason"), h("input", { name: "comment", type: "text", required: true, placeholder: "Why the run must stop" })),
            ),
            h("button", { class: "btn-danger", type: "submit" }, "Confirm cancellation"),
          ),
        )
    // The mode can change while the hunt runs: a waiting hunt switched to
    // Plan or Auto accept continues at once.
    const operator = actorInput({ "aria-label": "Operator ID for the mode change", placeholder: "Operator ID" })
    const runSwitch = modeSwitch(mode, (wanted) => void changeMode(wanted, operator, runSwitch), modeCeiling)
    const modeControl = terminal || run.state === "awaiting-proposal-review"
      ? null
      : h(
          "div",
          { class: "run-mode" },
          h("div", { class: "run-mode-head" }, h("div", { class: "tile-label" }, "Approval mode"), operator),
          runSwitch.node,
          h("p", { class: "small muted" }, MODE_ALWAYS),
        )

    replaceContent(
      shown.head,
      h("div", { class: "tile-label" }, terminal ? "Run result" : waiting ? "SOC checkpoint" : "Active run"),
      h("div", { class: "inline-actions" }, pill(modeLabel(mode), mode === "manual" ? "neutral" : "info"), pill(run.state ?? status)),
    )
    replaceContent(
      shown.summary,
      h("p", { class: "run-status" }, status),
      h("p", { class: "small code" }, `Run ID: ${runId}`),
      terminal
        ? null
        : h("p", { class: "small muted hunt-background-note" }, waiting ? "The checkpoint is durable. The agent will not continue until SOC decides, or until the approval mode covers it." : "Safe to leave this page · the server continues independently of this tab."),
      inconclusive && run.summary === undefined ? inconclusiveSummary(events, status) : null,
      receipts.length === 0
        ? null
        : h(
            "details",
            { class: "execution-receipts" },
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
      modeControl,
      programForm,
      cancelForm,
    )
  }

  /** Fetches the selected run now, for an action that should show its effect at once. */
  async function refreshRun(runId) {
    const [fresh, events] = await Promise.all([
      get(`/api/hunts/${encodeURIComponent(runId)}`),
      get(`/api/hunts/${encodeURIComponent(runId)}/events`),
    ])
    if (!result.isConnected) return undefined
    return renderRun(fresh.data ?? {}, events.data ?? [])
  }

  async function changeMode(wanted, operatorInput, control) {
    const run = latestRun
    if (run === null || (run.approvalMode ?? "manual") === wanted) return
    const operatorId = text(operatorInput.value)
    if (operatorId === "") {
      toast("Enter your operator ID to change the approval mode: the mode acts in your name.", "error")
      operatorInput.focus()
      return
    }
    control.show(wanted)
    try {
      await post(`/api/hunts/${encodeURIComponent(run.runId)}/mode`, { mode: wanted, operatorId })
      remember("splunkth.operator", operatorId)
      toast(`Approval mode is now ${modeLabel(wanted)}.`)
      const view = await refreshRun(run.runId)
      // A hunt that was waiting may be running again: make sure it is watched.
      if (view !== undefined && !view.terminal) void watchRun(run.runId)
    } catch (error) {
      control.show(run.approvalMode ?? "manual")
      toast(error.message, "error")
    }
  }

  async function recordProgram(event) {
    event.preventDefault()
    const run = latestRun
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
      remember("splunkth.operator", text(values.operatorId))
      await refreshRun(run.runId)
      await refreshHistory()
      toast("Hunt recorded in the program. Program metrics now include it.")
    } catch (error) {
      button.disabled = false
      toast(error.message, "error")
    }
  }

  /** Records the analyst's answer to the proposed finding. The verdict is not changed by it. */
  async function decideFinding(event) {
    event.preventDefault()
    const run = latestRun
    const decision = event.submitter?.value
    const values = formData(event.currentTarget)
    const buttons = [...event.currentTarget.querySelectorAll("button[type=submit]")]
    for (const button of buttons) button.disabled = true
    try {
      await post(`/api/hunts/${encodeURIComponent(run.runId)}/finding`, {
        expectedRevision: run.revision,
        reviewerId: text(values.reviewerId),
        decision,
        ...(text(values.entityId) === "" ? {} : { entityId: text(values.entityId) }),
        ...(text(values.note) === "" ? {} : { note: text(values.note) }),
      })
      remember("splunkth.operator", text(values.reviewerId))
      await refreshRun(run.runId)
      toast(`Finding ${decision}. The hunt's verdict is unchanged.`)
    } catch (error) {
      for (const button of buttons) button.disabled = false
      toast(error.message, "error")
      // Someone else may have decided meanwhile: show what is recorded.
      if (error.status === 409) await refreshRun(run.runId)
    }
  }

  async function cancelRun(event) {
    event.preventDefault()
    const run = latestRun
    const button = event.currentTarget.querySelector("button[type=submit]")
    const values = formData(event.currentTarget)
    button.disabled = true
    try {
      await post(`/api/hunts/${encodeURIComponent(run.runId)}/cancel`, {
        expectedRevision: run.revision,
        operatorId: text(values.operatorId),
        comment: text(values.comment),
      })
      remember("splunkth.operator", text(values.operatorId))
      await refreshRun(run.runId)
      await refreshHistory()
      toast("Hunt cancelled. Any pending approval was superseded.")
    } catch (error) {
      button.disabled = false
      toast(error.message, "error")
    }
  }

  /**
   * Keeps the selected run current until it ends. It keeps watching while the
   * run waits for a decision, more slowly: the decision may come from the
   * Decision queue in another tab, or from a change of approval mode.
   * `onSettle` is told once, the first time the run stops or waits.
   */
  async function watchRun(runId, onSettle) {
    const generation = ++watchGeneration
    let told = false
    // Events only grow: each poll asks for the ones after the last it holds.
    const events = []
    let shown = ""
    let view
    let failures = 0
    while (result.isConnected) {
      const after = events.at(-1)?.sequence ?? 0
      let payload
      let eventPayload
      try {
        ;[payload, eventPayload] = await Promise.all([
          get(`/api/hunts/${encodeURIComponent(runId)}`),
          get(`/api/hunts/${encodeURIComponent(runId)}/events${after === 0 ? "" : `?after=${after}`}`),
        ])
        failures = 0
      } catch (error) {
        // A poll that fails (the console restarting, a dropped connection) is not the hunt failing:
        // what is shown stays, and the view asks again. A run that is gone, or a console silent for
        // a minute, ends the watch with a word to the reader instead of a page that stands still.
        if (!result.isConnected || generation !== watchGeneration) return undefined
        failures += 1
        if (error.status === 404 || failures >= MAX_POLL_FAILURES) {
          toast(`The live view of this run stopped: ${error.message}. Reload the page to resume.`, "error")
          return undefined
        }
        if (failures === 1) toast("The console did not answer; the run's view resumes when it does.", "error")
        await new Promise((resolveDelay) => setTimeout(resolveDelay, 3_000))
        continue
      }
      if (!result.isConnected) return undefined
      // A newer watcher (another run, or this one restarted) has taken over.
      if (generation !== watchGeneration) return undefined
      const run = payload.data ?? {}
      if (run.state !== historyState) {
        historyState = run.state
        await refreshHistory().catch(() => {})
        if (!result.isConnected) return undefined
      }
      events.push(...(eventPayload.data ?? []))
      // Rebuilding the page is the slow part; an unchanged poll keeps what is shown.
      const seen = `${events.length}:${JSON.stringify(run)}`
      if (seen !== shown || view === undefined) {
        shown = seen
        view = renderRun(run, events)
      }
      if ((view.terminal || view.waiting) && !told) {
        told = true
        onSettle?.(run)
      }
      if (view.terminal) return run
      await new Promise((resolveDelay) => setTimeout(resolveDelay, document.hidden ? 5_000 : view.waiting ? 2_500 : 1_000))
    }
    return undefined
  }

  function announce(run) {
    if (run.state === "awaiting-plan-approval") toast("Hunt created. Review and approve its plan in Decision queue.")
    else if (run.state === "awaiting-evidence-approval") toast("The agent paused before reading raw evidence. SOC approval is required.")
    else if (run.state === "awaiting-scope-approval") toast("The agent needs an index outside the approved plan. SOC scope approval is required.")
    else if (run.proposal !== undefined) toast("Proposal written. A named human must review it.")
    else if (TERMINAL_RUN_STATES.has(run.state)) toast(`Hunt finished: ${run.status}.`, run.state === "failed" ? "error" : "info")
  }

  async function submit(event) {
    event.preventDefault()
    const data = formData(form)
    const button = form.querySelector("button[type=submit]")
    button.disabled = true
    shown = null
    replaceContent(resultContent, loadingState("Starting the hunt…"))
    try {
      const accepted = await post("/api/hunts", {
        threat: { id: text(data.id), kind: text(data.kind), title: text(data.title), text: text(data.text) },
        approvalMode: composerMode,
        ...(text(data.operatorId) === "" ? {} : { operatorId: text(data.operatorId) }),
        ...(text(data.noExclusionsJustification) === ""
          ? {}
          : { noExclusionsJustification: text(data.noExclusionsJustification) }),
      })
      const runId = accepted.data?.runId
      if (typeof runId !== "string" || runId === "") throw new Error("the server accepted the hunt without a run id")
      remember("splunkth.approvalMode", composerMode)
      if (text(data.operatorId) !== "") remember("splunkth.operator", text(data.operatorId))
      window.history.replaceState(null, "", `#/hunts?run=${encodeURIComponent(runId)}`)
      await refreshHistory()
      void watchRun(runId, announce)
    } catch (error) {
      replaceContent(resultContent, errorState(error.message))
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
  const briefLists = approvalPayload.briefLists ?? { concepts: [], dimensions: [], scopes: [] }

  return [
    pageIntro(
      "Human authority",
      "SOC decision queue",
      "Approve the exact plan or guarded SPL—not a vague agent intention. Decisions are immutable, revision-checked and remain available after refresh or server restart.",
      h("a", { class: "btn", href: "#/hunts" }, "Open agent hunts"),
    ),
    metricCard("Pending decisions", String(approvals.length), "Plan and evidence checkpoints", "D", approvals.length > 0 ? "amber" : "mint"),
    metricCard("Needs context", String(waitingForContext.length), "Runs waiting for SOC guidance", "C", waitingForContext.length > 0 ? "amber" : "slate"),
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
    const reading = approval.kind === "hunt-plan" ? briefEditor(run?.briefReading, briefLists) : null
    const primaryLabel = approval.kind === "hunt-plan"
      ? "Approve plan"
      : approval.kind === "scope-expansion"
        ? "Approve scope expansion once"
        : "Allow exact query once"
    const form = h(
      "form",
      { class: "decision-form", onSubmit: (event) => void decide(event, approval, run, reading) },
      h("div", { class: "form-row" },
        h("div", { class: "field" }, h("label", {}, "Operator ID"), actorInput({ name: "operatorId", required: true, placeholder: "SOC analyst name" })),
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
        reading?.node ?? null,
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
        h("div", { class: "field" }, h("label", {}, "Operator ID"), actorInput({ name: "operatorId", required: true, placeholder: "SOC analyst name" })),
        h("div", { class: "field" }, h("label", {}, "Operational context"), h("input", { name: "text", type: "text", required: true, placeholder: "Known assets, expected behavior, scope correction or investigation priority" })),
      ),
      h("button", { class: "btn-primary", type: "submit" }, "Submit context and replan"),
    )
    return tile({ span: "12", label: "SOC context requested", value: pill(run.state), meta: run.threat?.title ?? run.runId, body: h("div", { class: "stack" }, h("p", {}, run.status), form) })
  }

  async function decide(event, approval, run, reading) {
    event.preventDefault()
    const button = event.submitter
    const values = formData(event.currentTarget)
    const decision = button?.value ?? ""
    if (decision === "") return
    // Sent only when the analyst read the brief differently; the server checks it against the lists.
    const briefReading = decision === "allow-once" ? reading?.changed() : undefined
    for (const control of event.currentTarget.querySelectorAll("button")) control.disabled = true
    try {
      await post(`/api/approvals/${encodeURIComponent(approval.approvalId)}/decision`, {
        expectedRevision: run?.revision ?? approval.runRevision,
        decision,
        operatorId: text(values.operatorId),
        comment: text(values.comment),
        idempotencyKey: globalThis.crypto?.randomUUID?.() ?? `${Date.now()}-${approval.approvalId}`,
        ...(briefReading === undefined ? {} : { briefReading }),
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
      actorInput({ id: "reviewer", name: "reviewer", required: true, placeholder: "your name" }),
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
    h("div", { class: "field" }, h("label", { for: "rec-id" }, "Threat ID"), h("input", { id: "rec-id", name: "id", type: "text", required: true, placeholder: "Unique program hunt ID" })),
    h("div", { class: "field" }, h("label", { for: "rec-title" }, "Title"), h("input", { id: "rec-title", name: "title", type: "text", required: true, placeholder: "Investigation title" })),
    h("div", { class: "field" }, h("label", { for: "rec-text" }, "Threat brief"), h("textarea", { id: "rec-text", name: "text", required: true, placeholder: "Behavior and question to investigate" })),
    h("div", { class: "form-actions" }, h("button", { class: "btn-primary", type: "submit" }, "Record hunt")),
  )
  const recordResult = h("div", { class: "small muted" }, "Records one execution into the store; it does not decide anything.")
  // "path — 0 execution(s), …" and "0 (open 0, closed 0, recurring 0)": a headline number plus a caption.
  const [storePath = "", storeCounts = ""] = (p.store ?? "").split(" — ")
  const [, gapTotal = "0", gapBreakdown = ""] = /^(\d+)\s*\(?([^)]*)\)?$/.exec(p.gapsSummary ?? "") ?? []
  return [
    pageIntro("Continuous improvement", "Threat hunting program", "Turn individual investigations into an auditable backlog of findings, environment gaps and detection candidates."),
    metricCard("Executions", String(m.hunts ?? 0), storeCounts || "No execution recorded yet", "E", "blue"),
    metricCard("Candidates", String(m.candidates ?? 0), `${m.supported ?? 0} supported · ${m.refuted ?? 0} refuted`, "C"),
    metricCard("Gaps", gapTotal, sentenceCase(gapBreakdown || "Derived register"), "G", Number(gapTotal) > 0 ? "amber" : "mint"),
    metricCard("Environment-limited", `${m.environmentLimited ?? 0}%`, "Hunts stopped by an insufficient environment", "L", (m.environmentLimited ?? 0) > 0 ? "amber" : "slate"),
    tile({
      span: "12",
      label: "Gap register",
      body: p.gaps.length === 0
        ? emptyState("No gaps recorded", "Telemetry and coverage gaps appear here once a recorded hunt is limited by the environment.")
        : table(
            ["Gap", "Kind", "Status", "Seen", "Detail"],
            p.gaps.map((gap) => [gap.id, gap.kind, pill(sentenceCase(gap.status)), `${gap.occurrences}×`, sentenceCase(gap.detail)]),
          ),
    }),
    tile({ span: "4", label: "Record a hunt", body: h("div", { class: "stack" }, recordForm, recordResult) }),
    p.report === "" && p.caveats.length === 0 && storePath === ""
      ? null
      : tile({
          span: "8",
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

// ── evidence pages: shared pieces ───────────────────────────────────────────

/** A count with thousands separators; anything that is not a number stays unknown. */
function countText(value) {
  const number = Number(value)
  return value === undefined || value === null || value === "" || !Number.isFinite(number) ? "—" : number.toLocaleString("en-US")
}

/** An instant in UTC to the minute: estate times are compared with query windows, which are UTC. */
function instantText(value) {
  const date = new Date(value)
  return Number.isFinite(date.getTime()) ? `${date.toISOString().slice(0, 16).replace("T", " ")} UTC` : (value ?? "—")
}

/** A share of a whole as a bar with its figure beside it. */
function meter(percent) {
  const share = Math.max(0, Math.min(100, Number(percent) || 0))
  return h(
    "div",
    { class: "meter-cell" },
    h("span", {}, share > 0 && share < 1 ? "<1%" : `${Math.round(share)}%`),
    h("span", { class: "meter", "aria-hidden": "true" }, h("span", { class: "meter-fill", style: { width: `${share}%` } })),
  )
}

/** The command's own lines, kept one click away so the reading above can be checked against them. */
function rawOutput(lines) {
  return h("details", { class: "raw-output" }, h("summary", {}, `Raw command output · ${lines.length} line(s)`), logBlock(lines))
}

function facts(pairs) {
  return h("dl", { class: "fact-list" }, pairs.filter(([, value]) => value !== undefined && value !== "").flatMap(([name, value]) => [h("dt", {}, name), h("dd", {}, value)]))
}

function tileWith(className, label, badge, ...body) {
  return h("section", { class: `tile ${className}` }, h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, label), badge), ...body)
}

// ── data ────────────────────────────────────────────────────────────────────

export async function data() {
  const status = (await get("/api/status").catch(() => ({ data: {} }))).data ?? {}
  const allowed = status.indexes ?? []
  const loadButton = h("button", { class: "btn-primary", type: "button", onClick: () => void loadAll() }, "Load estate")
  const summary = h("div", { class: "contents" })
  const sourcetypes = h("section", { class: "tile tile--wide tile--tall" })
  const indexes = h("section", { class: "tile" })
  const matches = h("section", { class: "tile tile--full" })
  const form = h(
    "form",
    { class: "tile", onSubmit: (event) => void collect(event) },
    h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, "Find a field")),
    h("p", { class: "small muted" }, "Asks every allowed index and sourcetype where a field appears, and how well it is populated."),
    h("div", { class: "field" }, h("label", { for: "collect-field" }, "Field"), h("input", { id: "collect-field", name: "field", type: "text", required: true, placeholder: "field name" })),
    h("div", { class: "field" }, h("label", { for: "collect-index" }, "Index", h("span", { class: "optional" }, "Optional")), h("input", { id: "collect-index", name: "index", type: "text", placeholder: "limit discovery to one allowed index" })),
    h("div", { class: "form-actions" }, h("button", { class: "btn-primary", type: "submit" }, "Collect")),
  )

  replaceContent(
    summary,
    metricCard("Evidence", status.evidence === "ready" ? "Ready" : status.evidence ?? "unknown", "Live health check of the Splunk plane", "E", status.evidence === "ready" ? "mint" : "amber"),
    metricCard("Allowed indexes", String(allowed.length), allowed.join(", ") || "None configured", "I", "blue"),
    metricCard("Sourcetypes", "—", "Load the estate to count them", "S", "slate"),
    metricCard("Events", "—", "Load the estate to count them", "N", "slate"),
  )
  replaceContent(
    sourcetypes,
    h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, "Sourcetypes")),
    emptyState("Estate not loaded", "Reading the estate asks Splunk for every sourcetype of the allowed indexes. It never falls back to synthetic data.", h("button", { class: "btn-primary", type: "button", onClick: () => void loadAll() }, "Load estate")),
  )
  replaceContent(
    indexes,
    h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, "Indexes")),
    allowed.length === 0
      ? h("p", { class: "small muted" }, "No index is on the allowlist, so no search can run.")
      : h("ul", { class: "list-clean small" }, allowed.map((name) => h("li", { class: "mono" }, name))),
    h("p", { class: "small muted" }, "The allowlist comes from configuration. Counts and extent appear once the estate is loaded."),
  )
  replaceContent(
    matches,
    h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, "Field matches")),
    emptyState("No field looked up", "A match names the index and sourcetype that carry the field, its coverage and sample values."),
  )

  return [
    pageIntro("Live telemetry", "Evidence plane", "Discover what the connected Splunk estate actually exposes. Missing and unavailable remain different states.", loadButton),
    summary,
    sourcetypes,
    indexes,
    form,
    matches,
  ]

  async function loadAll() {
    loadButton.disabled = true
    replaceContent(sourcetypes, h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, "Sourcetypes")), loadingState("Reading the estate… this can take a moment on a busy index."))
    try {
      const payload = await get("/api/data/all")
      const lines = linesOf(payload)
      const parsed = parseDataAll(lines)
      const partial = !payload.ok && parsed.indexes.length > 0
      const total = parsed.indexes.reduce((sum, index) => sum + (Number(index.events) || 0), 0)
      const listed = parsed.sourcetypes.reduce((sum, sourcetype) => sum + (Number(sourcetype.events) || 0), 0)
      replaceContent(
        summary,
        metricCard("Evidence", partial ? "partial" : payload.ok ? "live" : "refused", parsed.summary || "No summary returned", "E", payload.ok ? "mint" : "amber"),
        metricCard("Indexes", String(parsed.indexes.length), parsed.indexes.map((index) => index.name).join(", ") || "None reported", "I", "blue"),
        metricCard("Sourcetypes", String(parsed.sourcetypes.length), "Reported by the allowed indexes", "S"),
        metricCard("Events", countText(total), parsed.indexes.length === 0 ? "No index reported a count" : "Across the indexes below", "N", "blue"),
      )
      replaceContent(
        sourcetypes,
        h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, "Sourcetypes"), pill(partial ? "partial" : payload.ok ? "live" : "refused", partial ? "open" : payload.ok ? "supported" : "refuted")),
        table(
          ["Sourcetype", "Index", "Events", "Share of listed", "Last seen"],
          [...parsed.sourcetypes]
            .sort((left, right) => (Number(right.events) || 0) - (Number(left.events) || 0))
            .map((sourcetype) => [
              h("span", { class: "mono" }, sourcetype.name),
              sourcetype.index ?? "—",
              countText(sourcetype.events),
              listed === 0 ? "—" : meter(((Number(sourcetype.events) || 0) / listed) * 100),
              instantText(sourcetype.lastSeen),
            ]),
          { empty: "No sourcetype reported." },
        ),
        parsed.errors.length === 0 ? null : h("div", { class: "error" }, h("h3", {}, "The estate refused part of the reading"), h("p", { class: "code" }, parsed.errors.join("\n"))),
        rawOutput(lines),
      )
      replaceContent(
        indexes,
        h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, "Indexes")),
        parsed.indexes.length === 0
          ? h("p", { class: "small muted" }, "No index reported.")
          : parsed.indexes.map((index) => {
              const [from, to] = String(index.extent ?? "").split("..")
              return h(
                "div",
                { class: "fact-card" },
                h("div", { class: "fact-card-title mono" }, index.name),
                facts([
                  ["Events", countText(index.events)],
                  ["First event", from === "" ? undefined : instantText(from)],
                  ["Last event", to === undefined ? undefined : instantText(to)],
                  ["Measured over", index.over],
                ]),
              )
            }),
        h("div", { class: "tile-label fact-card-section" }, "Data models"),
        parsed.models.length === 0
          ? h("p", { class: "small muted" }, "None reported. Read the notes below before treating that as none existing.")
          : h("ul", { class: "list-clean small" }, parsed.models.map((model) => h("li", {}, h("span", { class: "mono" }, model.name), ` · accelerated ${model.accelerated ?? "unknown"}`))),
        parsed.source === "" ? null : h("p", { class: "small muted" }, parsed.source),
        parsed.warnings.map((warning) => h("p", { class: "small warning" }, warning)),
      )
      if (!payload.ok && !partial) toast("The estate refused the reading; see the output.", "error")
    } catch (error) {
      replaceContent(sourcetypes, h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, "Sourcetypes")), errorState(error.message, () => void loadAll()))
      toast(error.message, "error")
    } finally {
      loadButton.disabled = false
      loadButton.textContent = "Reload estate"
    }
  }

  async function collect(event) {
    event.preventDefault()
    const formValues = formData(form)
    replaceContent(matches, h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, "Field matches")), loadingState("Asking every sourcetype…"))
    try {
      const query = new URLSearchParams({ field: text(formValues.field) })
      if (text(formValues.index) !== "") query.set("index", text(formValues.index))
      const payload = await get(`/api/data/collect?${query.toString()}`)
      const lines = linesOf(payload)
      const parsed = parseCollect(lines)
      replaceContent(
        matches,
        h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, `Field matches · ${text(formValues.field)}`), pill(payload.ok ? "found" : "not found", payload.ok ? "supported" : "env")),
        table(
          ["Index", "Sourcetype", "Field", "Type", "Coverage", "Samples"],
          parsed.matches.map((match) => [
            match.index,
            h("span", { class: "mono" }, match.sourcetype),
            h("span", { class: "mono" }, match.field),
            match.type,
            meter(Number.parseFloat(match.coverage)),
            h("span", { class: "cell-wrap" }, match.samples ?? "—"),
          ]),
          { empty: parsed.notFound || "No match." },
        ),
        h("p", { class: "small muted" }, parsed.summary),
        parsed.errors.length === 0 ? null : h("div", { class: "error" }, h("p", { class: "code" }, parsed.errors.join("\n"))),
        rawOutput(lines),
      )
      if (!payload.ok) toast("No index reports that field.", "error")
    } catch (error) {
      replaceContent(matches, h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, "Field matches")), errorState(error.message))
      toast(error.message, "error")
    }
  }
}

// ── baseline ────────────────────────────────────────────────────────────────

export async function baseline() {
  const summary = h("div", { class: "contents" })
  const outliers = h("section", { class: "tile tile--wide" })
  const detail = h("div", { class: "contents" })
  const form = h(
    "form",
    { class: "tile", onSubmit: (event) => void run(event) },
    h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, "Profile one slice")),
    h("div", { class: "field" }, h("label", { for: "base-index" }, "Index"), h("input", { id: "base-index", name: "index", type: "text", required: true, placeholder: "allowed index" })),
    h("div", { class: "field" }, h("label", { for: "base-concept" }, "Behavior concept"), h("input", { id: "base-concept", name: "concept", type: "text", required: true, placeholder: "what behavior is being profiled?" })),
    h("div", { class: "field" }, h("label", { for: "base-sourcetype" }, "Sourcetype", h("span", { class: "optional" }, "Optional")), h("input", { id: "base-sourcetype", name: "sourcetype", type: "text" })),
    h("div", { class: "field" }, h("label", { for: "base-lookback" }, "Lookback days", h("span", { class: "optional" }, "1 to 7")), h("input", { id: "base-lookback", name: "lookbackDays", type: "number", min: "1", max: "7", value: "7" })),
    h("div", { class: "form-actions" }, h("button", { class: "btn-primary", type: "submit" }, "Profile")),
  )
  const idle = (label) => metricCard(label, "—", "Run a profile to measure it", label.charAt(0), "slate")
  replaceContent(summary, idle("Usable fields"), idle("Excluded fields"), idle("Outliers"), idle("Slice"))
  replaceContent(
    outliers,
    h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, "Outliers")),
    emptyState("No profile run", "A baseline ranks entities by the values exclusive to them. Abnormal is not malicious."),
  )
  return [
    pageIntro("Behavioral context", "Estate baseline", "Rank unusual entity behavior inside one bounded slice. Outlier means investigate—not malicious."),
    summary,
    form,
    outliers,
    detail,
  ]

  async function run(event) {
    event.preventDefault()
    const values = formData(form)
    const button = form.querySelector("button[type=submit]")
    button.disabled = true
    replaceContent(outliers, h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, "Outliers")), loadingState("Profiling one bounded slice…"))
    replaceContent(detail)
    try {
      const payload = await post("/api/baselines", {
        index: text(values.index),
        concept: text(values.concept),
        ...(text(values.sourcetype) === "" ? {} : { sourcetype: text(values.sourcetype) }),
        ...(values.lookbackDays === "" ? {} : { lookbackDays: Number(values.lookbackDays) }),
      })
      const lines = linesOf(payload)
      const parsed = parseBaseline(lines)
      const slice = parseKv(parsed.profile)
      const usable = parsed.offers.filter((offer) => offer.usable)
      const excluded = parsed.offers.filter((offer) => !offer.usable)
      const [verdict = "", ...reason] = parsed.baseline.split(" — ")
      replaceContent(
        summary,
        metricCard("Usable fields", String(usable.length), "At or above the coverage floor", "U"),
        metricCard("Excluded fields", String(excluded.length), "Below the floor, never grouped by", "X", excluded.length > 0 ? "amber" : "mint"),
        metricCard("Outliers", String(parsed.outliers.length), "Entities carrying a value no other carries", "O", parsed.outliers.length > 0 ? "amber" : "blue"),
        metricCard("Slice", slice.window ?? "—", [slice.index, slice.sourcetype].filter(Boolean).join(" · ") || "No slice reported", "S", "blue"),
      )
      replaceContent(
        outliers,
        h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, "Outliers"), pill(verdict || (payload.ok ? "profiled" : "refused"), payload.ok ? "supported" : "env")),
        reason.length === 0 ? null : h("p", { class: "small" }, reason.join(" — ")),
        table(
          ["Entity", "Exclusive values", "Events", "Reason"],
          parsed.outliers.map((outlier) => [h("span", { class: "mono" }, outlier.entity), `${outlier.exclusive} of ${outlier.distinct} (${outlier.share}%)`, countText(outlier.events), h("span", { class: "cell-wrap" }, outlier.reason)]),
          { empty: "No entity carries an exclusive value." },
        ),
        parsed.ambiguous === "" ? null : h("p", { class: "small muted" }, parsed.ambiguous),
        parsed.warnings.map((warning) => h("p", { class: "small warning" }, warning)),
      )
      replaceContent(
        detail,
        tileWith(
          "tile--wide",
          "Fields offered",
          null,
          table(
            ["Field", "Coverage", "Use", "Reason"],
            [...usable, ...excluded.slice(0, 20)].map((offer) => [h("span", { class: "mono" }, offer.name), meter(offer.coverage), pill(offer.usable ? "usable" : "excluded", offer.usable ? "supported" : "env"), h("span", { class: "cell-wrap" }, offer.reason)]),
            { empty: "No field was offered.", scroll: true },
          ),
          h("p", { class: "small muted" }, `${usable.length} usable · ${excluded.length} below the floor (first 20 shown)`),
        ),
        tileWith(
          "",
          "Query",
          parsed.guard === "" ? null : pill(parsed.guard),
          facts([
            ["Index", slice.index],
            ["Sourcetype", slice.sourcetype],
            ["Concept", slice.concept],
            ["Entity field", slice.entity],
            ["Value field", slice.value],
            ["Window", slice.window],
          ]),
          parsed.spl === "" ? null : codeBlock(parsed.spl, "executed SPL"),
          rawOutput(lines),
        ),
      )
    } catch (error) {
      replaceContent(outliers, h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, "Outliers")), errorState(error.message))
      toast(error.message, "error")
    } finally {
      button.disabled = false
    }
  }
}

// ── status ──────────────────────────────────────────────────────────────────

/** Up to two capital letters from a name: "SOC Administrator" → "SA". */
function initials(name) {
  return String(name).split(/[\s._-]+/).filter(Boolean).slice(0, 2).map((part) => part[0].toUpperCase()).join("") || "?"
}

export async function profile() {
  const session = await me()
  const user = session.user ?? {}
  const passwordForm = h(
    "form",
    { class: "tile tile--wide profile-security" },
    h("div", { class: "tile-label" }, "Change password"),
    h("div", { class: "grid-2" },
      h("div", { class: "field" }, h("label", { for: "profile-current-password" }, "Current password"), h("input", { id: "profile-current-password", name: "currentPassword", type: "password", autocomplete: "current-password", required: true })),
      h("div", { class: "field" }, h("label", { for: "profile-new-password" }, "New password"), h("input", { id: "profile-new-password", name: "newPassword", type: "password", autocomplete: "new-password", minlength: "10", maxlength: "128", required: true })),
    ),
    h("div", { class: "field" }, h("label", { for: "profile-confirm-password" }, "Confirm new password"), h("input", { id: "profile-confirm-password", name: "confirmPassword", type: "password", autocomplete: "new-password", minlength: "10", maxlength: "128", required: true })),
    h("div", { class: "form-actions" }, h("button", { type: "submit", class: "btn-primary" }, "Update password")),
  )
  passwordForm.addEventListener("submit", async (event) => {
    event.preventDefault()
    const values = formData(passwordForm)
    if (values.newPassword !== values.confirmPassword) {
      toast("New password confirmation does not match.", "error")
      return
    }
    const button = passwordForm.querySelector("button[type=submit]")
    button.disabled = true
    try {
      await changePassword(String(values.currentPassword ?? ""), String(values.newPassword ?? ""))
      passwordForm.reset()
      toast("Password updated. Other sessions were signed out.")
    } catch (error) {
      toast(error.message, "error")
    } finally {
      button.disabled = false
    }
  })
  return [
    pageIntro("Account", "Profile"),
    h(
      "section",
      { class: "tile profile-identity" },
      h("span", { class: "account-avatar profile-avatar", "aria-hidden": "true" }, initials(user.displayName ?? user.username ?? "?")),
      h("div", { class: "profile-identity-copy" },
        h("strong", {}, user.displayName ?? user.username ?? "Unknown"),
        h("span", { class: "muted" }, `@${user.username ?? "unknown"}`),
        h("div", { class: "tag-list" }, ...(user.roles ?? []).map((role) => pill(role, "neutral"))),
      ),
      h("dl", { class: "profile-session" },
        h("dt", {}, session.authMode === "local" ? "Local account" : "Single operator"),
        h("dd", {}, session.expiresAt === undefined ? "No session expiry" : `Until ${new Date(session.expiresAt).toLocaleString()}`),
      ),
    ),
    session.authMode === "local" ? passwordForm : null,
    tile({
      // Beside the password form when there is one, else the full row.
      span: session.authMode === "local" ? "4" : "12",
      label: `Capabilities · ${session.capabilities?.length ?? 0}`,
      body: h("div", { class: "profile-capabilities" }, ...(session.capabilities ?? []).map((capability) => h("code", {}, capability))),
    }),
  ]
}

export async function status() {
  const payload = await get("/api/status")
  const s = payload.data ?? {}
  const ready = s.ready === true
  const indexes = s.indexes ?? []
  const features = s.features ?? []
  const modelReady = ["ready", "configured"].includes(s.model)
  const planes = [
    ["Splunk evidence", s.evidence ?? "unknown", s.evidence === "ready", s.evidence === "ready" ? "The metadata health check passed." : "Configure the endpoint and an explicit index allowlist."],
    ["Model planner", s.model ?? "unknown", modelReady, s.model === "not-configured" ? "No model key is set, so no agent hunt can plan." : "The planner's action protocol is enabled."],
    ["Knowledge plane", s.knowledge ?? "unknown", s.knowledge !== "unavailable", s.knowledge === "unavailable" ? "Hunts continue degraded; overlap with existing detections stays unknown." : "A reviewed estate pack is selected."],
    ["Human review", "required", true, "Decisions are persisted immutably beside proposal digests."],
    ["API token", s.tokenPresent === true ? "present" : "missing", s.tokenPresent === true, "Every route but the page itself refuses a request without it."],
  ]
  const limits = [
    "The server refuses non-loopback binding and short or blank API tokens.",
    "No synthetic evidence or ACME knowledge can be selected from a production route.",
    "The frontend cannot publish, deploy, enable or schedule a detection.",
    "Unknown, unavailable and zero are rendered as different states.",
  ]
  return [
    pageIntro("Runtime truth", "System readiness", "These states come from current configuration and a live evidence health check. Nothing is hard-coded green.", h("button", { type: "button", onClick: () => window.dispatchEvent(new HashChangeEvent("hashchange")) }, "Check again")),
    metricCard("Readiness", ready ? "READY" : "SETUP", ready ? "Evidence and model planes available" : "Finish the configuration below", "R", ready ? "mint" : "amber"),
    metricCard("Environment", s.environment === "live" ? "Live" : s.environment ?? "unknown", "Where evidence is read from", "E", s.environment === "live" ? "blue" : "amber"),
    metricCard("Indexes", String(indexes.length), indexes.join(", ") || "None configured", "I", indexes.length > 0 ? "blue" : "amber"),
    metricCard("Version", s.version ?? "—", "Local · loopback · token required", "V", "slate"),
    tile({
      span: "8",
      label: "Runtime planes",
      body: h(
        "div",
        { class: "plane-list" },
        planes.map(([name, value, ok, note]) =>
          h(
            "div",
            { class: "plane-row" },
            h("span", { class: `plane-dot plane-dot--${ok ? "ready" : "attention"}`, "aria-hidden": "true" }),
            h("span", { class: "plane-name" }, name),
            h("span", { class: "plane-value" }, value),
            h("span", { class: "plane-detail" }, note),
          ),
        ),
      ),
    }),
    tile({
      span: "4",
      label: `Features · ${features.length}`,
      body: h(
        "div",
        { class: "stack" },
        features.length === 0 ? h("p", { class: "small muted" }, "This build reports no feature.") : h("div", { class: "tag-list" }, features.map((feature) => h("span", { class: "tag-chip" }, feature))),
        h("div", { class: "tile-label fact-card-section" }, "Limits"),
        h("ul", { class: "list-clean small" }, limits.map((limit) => h("li", {}, limit))),
      ),
    }),
  ]
}

export function notFound() {
  return [emptyState("Not found", "That section does not exist.", h("a", { href: "#/overview" }, "Back to overview"))]
}

// ── access: accounts and roles ──────────────────────────────────────────────

/**
 * Accounts, roles and what each role may do. Needs `admin.platform`; the
 * server checks it on every route.
 */
export async function access() {
  const payload = await get("/api/admin/users")
  const data = payload.data ?? {}
  const users = Array.isArray(data.users) ? data.users : []
  const roles = Array.isArray(data.roles) ? data.roles : []
  const capabilities = Array.isArray(data.capabilities) ? data.capabilities : []
  const roleLabel = new Map(roles.map((role) => [role.id, role.label]))
  const reload = () => window.dispatchEvent(new HashChangeEvent("hashchange"))
  const submitting = async (form, run) => {
    const buttons = [...form.querySelectorAll("button")]
    for (const button of buttons) button.disabled = true
    try {
      await run()
      return true
    } catch (error) {
      toast(error.message, "error")
      return false
    } finally {
      for (const button of buttons) button.disabled = false
    }
  }
  const roleChecks = (name, held = []) =>
    h("div", { class: "check-grid" }, roles.map((role) =>
      h("label", { class: "check" }, h("input", { type: "checkbox", name, value: role.id, checked: held.includes(role.id) }), h("span", {}, role.label), h("code", {}, role.id))))
  const checked = (form, name) => [...form.querySelectorAll(`input[name="${name}"]:checked`)].map((input) => input.value)

  // New account
  const createForm = h(
    "form",
    { class: "tile tile--full access-form" },
    h("div", { class: "tile-label" }, "New account"),
    h("div", { class: "form-row form-row--3" },
      h("div", { class: "field" }, h("label", { for: "new-username" }, "Username"), h("input", { id: "new-username", name: "username", autocomplete: "off", required: true, pattern: "[a-z0-9][a-z0-9._-]{2,63}" })),
      h("div", { class: "field" }, h("label", { for: "new-display" }, "Display name"), h("input", { id: "new-display", name: "displayName", required: true, maxlength: "120" })),
      h("div", { class: "field" }, h("label", { for: "new-password" }, "Password"), h("input", { id: "new-password", name: "password", type: "password", autocomplete: "new-password", minlength: "10", maxlength: "128", required: true })),
    ),
    h("div", { class: "field" }, h("label", {}, "Roles"), roleChecks("roles")),
    h("div", { class: "form-actions" }, h("button", { type: "submit", class: "btn-primary" }, "Create account")),
  )
  createForm.addEventListener("submit", async (event) => {
    event.preventDefault()
    const values = formData(createForm)
    const ok = await submitting(createForm, () =>
      post("/api/admin/users", { username: text(values.username), displayName: text(values.displayName), password: String(values.password ?? ""), roles: checked(createForm, "roles") }))
    if (ok) {
      toast(`Account ${text(values.username)} created.`)
      reload()
    }
  })

  // Accounts: one row each, opening an editor in place.
  const accountRows = users.map((user) => {
    const editor = h(
      "form",
      { class: "access-editor", hidden: true },
      h("div", { class: "form-row form-row--3" },
        h("div", { class: "field" }, h("label", {}, "Display name"), h("input", { name: "displayName", value: user.displayName, maxlength: "120", required: true })),
        h("div", { class: "field" }, h("label", {}, "State"), h("select", { name: "state" }, h("option", { value: "active", selected: user.state === "active" }, "Active"), h("option", { value: "disabled", selected: user.state === "disabled" }, "Disabled"))),
        h("div", { class: "field" }, h("label", {}, "New password", h("span", { class: "optional" }, "Optional")), h("input", { name: "password", type: "password", autocomplete: "new-password", minlength: "10", maxlength: "128" })),
      ),
      h("div", { class: "field" }, h("label", {}, "Roles"), roleChecks("roles", user.roles ?? [])),
      h("div", { class: "form-actions" }, h("button", { type: "submit", class: "btn-primary" }, "Save")),
    )
    editor.addEventListener("submit", async (event) => {
      event.preventDefault()
      const values = formData(editor)
      const password = String(values.password ?? "")
      const ok = await submitting(editor, () =>
        post(`/api/admin/users/${encodeURIComponent(user.id)}`, {
          displayName: text(values.displayName),
          state: values.state,
          roles: checked(editor, "roles"),
          ...(password === "" ? {} : { password }),
        }))
      if (ok) {
        toast(`Account ${user.username} saved.`)
        reload()
      }
    })
    const edit = h("button", { type: "button", onClick: () => (editor.hidden = !editor.hidden) }, "Edit")
    return [
      [
        h("strong", {}, user.displayName),
        h("span", { class: "code" }, user.username),
        h("div", { class: "tag-list" }, (user.roles ?? []).map((role) => pill(roleLabel.get(role) ?? role, "neutral"))),
        pill(user.state, user.state === "active" ? "supported" : "refuted"),
        user.lastLoginAt === undefined ? h("span", { class: "muted" }, "never") : new Date(user.lastLoginAt).toLocaleString(),
        edit,
      ],
      editor,
    ]
  })
  const accountsBody = h("tbody")
  for (const [cells, editor] of accountRows) {
    accountsBody.append(h("tr", {}, cells.map((cell) => h("td", {}, cell))), h("tr", { class: "row-detail-row" }, h("td", { colspan: 6, class: "row-detail" }, editor)))
  }
  // An editor row is shown only while its form is open.
  for (const row of accountsBody.querySelectorAll(".row-detail-row")) {
    const form = row.querySelector("form")
    row.hidden = true
    new MutationObserver(() => (row.hidden = form.hidden)).observe(form, { attributes: true, attributeFilter: ["hidden"] })
  }
  const accountsTile = tile({
    span: "12",
    label: `Accounts · ${users.length}`,
    body: h("div", { class: "table-wrap" }, h("table", { class: "table-runs" },
      h("thead", {}, h("tr", {}, ["Name", "Username", "Roles", "State", "Last sign-in", ""].map((header) => h("th", { scope: "col" }, header)))),
      accountsBody)),
  })

  // Roles: what each grants, by area. Built-in roles are read-only.
  const areas = [...new Set(capabilities.map((capability) => capability.area))]
  const matrix = h("div", { class: "table-wrap" }, h("table", { class: "access-matrix" },
    h("thead", {}, h("tr", {}, h("th", { scope: "col" }, "Capability"), roles.map((role) => h("th", { scope: "col", title: role.description || role.label }, role.label)))),
    h("tbody", {}, areas.flatMap((area) => [
      h("tr", { class: "access-area" }, h("th", { scope: "rowgroup", colspan: roles.length + 1 }, area)),
      ...capabilities.filter((capability) => capability.area === area).map((capability) =>
        h("tr", {},
          h("th", { scope: "row" }, h("span", {}, capability.label), h("code", {}, capability.id)),
          roles.map((role) => h("td", { class: "access-cell" }, (role.capabilities ?? []).includes(capability.id) ? h("span", { class: "access-yes", "aria-label": "granted" }, "●") : h("span", { class: "access-no", "aria-label": "not granted" }, "·"))),
        )),
    ])),
  ))

  const capabilityChecks = (held = []) =>
    h("div", { class: "access-capabilities" }, areas.map((area) =>
      h("fieldset", {}, h("legend", {}, area), capabilities.filter((capability) => capability.area === area).map((capability) =>
        h("label", { class: "check" }, h("input", { type: "checkbox", name: "capabilities", value: capability.id, checked: held.includes(capability.id) }), h("span", {}, capability.label))))))

  const roleForm = (role) => {
    const form = h(
      "form",
      { class: role === undefined ? "tile tile--full access-form" : "access-editor" },
      role === undefined ? h("div", { class: "tile-label" }, "New role") : null,
      h("div", { class: "form-row form-row--3" },
        h("div", { class: "field" }, h("label", {}, "Role id"), h("input", { name: "id", value: role?.id ?? "", required: true, pattern: "[a-z][a-z0-9-]{1,39}", readonly: role !== undefined })),
        h("div", { class: "field" }, h("label", {}, "Label"), h("input", { name: "label", value: role?.label ?? "", required: true, maxlength: "80" })),
        h("div", { class: "field" }, h("label", {}, "Description", h("span", { class: "optional" }, "Optional")), h("input", { name: "description", value: role?.description ?? "", maxlength: "300" })),
      ),
      h("div", { class: "field" }, h("label", {}, "Capabilities"), capabilityChecks(role?.capabilities ?? [])),
      h("div", { class: "form-actions" },
        h("button", { type: "submit", class: "btn-primary" }, role === undefined ? "Create role" : "Save role"),
        role === undefined ? null : h("button", { type: "button", class: "btn-danger", disabled: role.holders > 0, title: role.holders > 0 ? "Take the role from every account first" : "Delete this role", onClick: async (event) => {
          if (!window.confirm(`Delete the role ${role.id}?`)) return
          const ok = await submitting(event.currentTarget.closest("form"), () => post(`/api/admin/roles/${encodeURIComponent(role.id)}/delete`, {}))
          if (ok) {
            toast(`Role ${role.id} deleted.`)
            reload()
          }
        } }, role.holders > 0 ? `Held by ${role.holders}` : "Delete"),
      ),
    )
    form.addEventListener("submit", async (event) => {
      event.preventDefault()
      const values = formData(form)
      const ok = await submitting(form, () => post("/api/admin/roles", { id: text(values.id), label: text(values.label), description: text(values.description), capabilities: checked(form, "capabilities") }))
      if (ok) {
        toast(`Role ${text(values.id)} saved.`)
        reload()
      }
    })
    return form
  }
  const custom = roles.filter((role) => !role.builtIn)

  return [
    pageIntro("Administration", "Access"),
    metricCard("Accounts", String(users.length), `${users.filter((user) => user.state === "active").length} active`, "A", "mint"),
    metricCard("Roles", String(roles.length), `${custom.length} added`, "R", "blue"),
    metricCard("Capabilities", String(capabilities.length), "each one checked by the server", "C", "slate"),
    metricCard("Administrators", String(users.filter((user) => user.state === "active" && (user.roles ?? []).some((id) => (roles.find((role) => role.id === id)?.capabilities ?? []).includes("admin.platform"))).length), "active accounts that manage access", "M", "amber"),
    accountsTile,
    createForm,
    tile({ span: "12", label: "Permissions by role", body: matrix }),
    ...custom.map((role) => tile({ span: "12", label: `Role · ${role.label}`, body: roleForm(role) })),
    roleForm(undefined),
  ]
}

// ── brief reading ───────────────────────────────────────────────────────────

const ORIGIN_LABEL = { table: "keyword table", vocabulary: "approved phrase", model: "reading model", analyst: "analyst" }

/**
 * What the brief was read as, on its plan: concepts, dimensions and side, each
 * pressed when read, with who read it and the words it came from. The analyst
 * may press differently; `changed()` gives the new reading, or undefined.
 */
function briefEditor(reading, lists) {
  const chosen = {
    concepts: new Set((reading?.concepts ?? []).map((item) => item.value)),
    dimensions: new Set((reading?.dimensions ?? []).map((item) => item.value)),
    scope: reading?.scope?.value ?? null,
  }
  const snapshot = () => ({ concepts: [...chosen.concepts].sort(), dimensions: [...chosen.dimensions].sort(), scope: chosen.scope })
  const initial = JSON.stringify(snapshot())
  const titleOf = (item) => (item === undefined ? "not read from the brief" : `${ORIGIN_LABEL[item.origin] ?? item.origin}${item.quote ? `: “${item.quote}”` : ""}`)
  const toggles = (key, values) =>
    h("div", { class: "inline-actions" },
      ...values.map((value) => {
        const button = h("button", {
          type: "button",
          class: "chip",
          "aria-pressed": String(chosen[key].has(value)),
          title: titleOf((reading?.[key] ?? []).find((item) => item.value === value)),
          onClick: () => {
            if (chosen[key].has(value)) chosen[key].delete(value)
            else chosen[key].add(value)
            button.setAttribute("aria-pressed", String(chosen[key].has(value)))
          },
        }, value)
        return button
      }),
    )
  const scopeButtons = []
  const scopeRow = h("div", { class: "inline-actions" },
    ...[...lists.scopes, null].map((value) => {
      const button = h("button", {
        type: "button",
        class: "chip",
        "aria-pressed": String(chosen.scope === value),
        title: value === null ? "the brief does not place the acting source" : titleOf(reading?.scope?.value === value ? reading.scope : undefined),
        onClick: () => {
          chosen.scope = value
          for (const [option, node] of scopeButtons) node.setAttribute("aria-pressed", String(chosen.scope === option))
        },
      }, value ?? "not stated")
      scopeButtons.push([value, button])
      return button
    }),
  )
  const items = [...(reading?.concepts ?? []), ...(reading?.dimensions ?? []), ...(reading?.scope === undefined ? [] : [reading.scope])]
  const node = h("div", { class: "stack brief-reading" },
    h("span", { class: "tile-label" }, "Brief read as"),
    h("p", { class: "small muted" }, reading === undefined
      ? "This plan carries no reading of its brief; the hunt reads it with the keyword table."
      : "What the hunt searches and what a supported verdict must measure. Press differently before approving to change it."),
    h("div", { class: "field" }, h("label", {}, "Telemetry"), toggles("concepts", lists.concepts)),
    h("div", { class: "field" }, h("label", {}, "Stands out by"), toggles("dimensions", lists.dimensions)),
    h("div", { class: "field" }, h("label", {}, "Acting source"), scopeRow),
    items.length === 0 ? null : h("ul", { class: "list-clean small" },
      ...items.map((item) => h("li", {}, h("strong", {}, item.value), ` · ${ORIGIN_LABEL[item.origin] ?? item.origin}`, item.quote ? h("span", { class: "muted" }, ` — “${item.quote}”`) : null)),
    ),
    ...(reading?.unsupported ?? []).map((need) => h("p", { class: "warning small" }, `Not searchable yet: ${need.need} (“${need.quote}”).`)),
    ...(reading?.uncertainty ?? []).map((note) => h("p", { class: "small muted" }, note)),
  )
  return { node, changed: () => (JSON.stringify(snapshot()) === initial ? undefined : snapshot()) }
}

// ── vocabulary ──────────────────────────────────────────────────────────────

/**
 * Phrases briefs are read with: proposed by the reading model, applied to
 * later briefs only once approved; a rejected phrase is never proposed again.
 * Below them, what briefs needed that no telemetry concept covers.
 */
export async function vocabulary() {
  let entries = []
  let needs = []
  let readingModel = false
  let unavailable
  try {
    const [payload, needPayload] = await Promise.all([get("/api/vocabulary"), get("/api/vocabulary/needs")])
    entries = Array.isArray(payload.data) ? payload.data : []
    readingModel = payload.readingModel === true
    needs = Array.isArray(needPayload.data) ? needPayload.data : []
  } catch (error) {
    if (error.status !== 503) throw error
    unavailable = error.message
  }
  const canDecide = can("soc.manage")
  const decide = async (entry, decision, button) => {
    button.disabled = true
    try {
      await post(`/api/vocabulary/${encodeURIComponent(entry.id)}/${decision}`, {})
      toast(decision === "approve" ? `Approved: briefs saying “${entry.phrase}” are read as ${entry.value}.` : `Rejected: “${entry.phrase}” is not applied and will not be proposed again.`)
      window.dispatchEvent(new HashChangeEvent("hashchange"))
    } catch (error) {
      button.disabled = false
      toast(error.message, "error")
    }
  }
  const count = (state) => entries.filter((entry) => entry.state === state).length
  return [
    pageIntro("Evidence", "Brief vocabulary"),
    metricCard("Approved", String(count("approved")), "read in every later brief", "A", "mint"),
    metricCard("Awaiting review", String(count("proposed")), "proposed, not applied until approved", "R", "amber"),
    metricCard("Rejected", String(count("rejected")), "never applied, never proposed again", "X", "slate"),
    metricCard("Reading model", readingModel ? "on" : "off", readingModel ? "reads what the table and the phrases leave unread" : "briefs are read by the table and the phrases only", "M", "blue"),
    tile({
      span: "12",
      label: `Phrases · ${entries.length}`,
      body: unavailable !== undefined
        ? h("p", { class: "small muted" }, unavailable)
        : table(
            ["Phrase", "Means", "State", "Used", "Seen in", "Proposed by", ""],
            entries.map((entry) => [
              h("span", { class: "code" }, entry.phrase),
              `${entry.kind}: ${entry.value}`,
              pill(entry.state, entry.state === "approved" ? "supported" : entry.state === "rejected" ? "refuted" : "info"),
              countText(entry.hits),
              h("span", { class: "cell-wrap small" },
                `“${entry.exampleQuote}”`,
                entry.exampleRun === undefined ? null : h("a", { href: `#/hunts?run=${encodeURIComponent(entry.exampleRun)}` }, " · hunt"),
              ),
              entry.proposedBy.startsWith("model:") ? "reading model" : entry.proposedBy,
              !canDecide
                ? null
                : h("div", { class: "inline-actions" },
                    entry.state !== "approved" ? h("button", { type: "button", onClick: (event) => void decide(entry, "approve", event.currentTarget) }, "Approve") : null,
                    entry.state !== "rejected" ? h("button", { type: "button", class: "btn-danger", onClick: (event) => void decide(entry, "reject", event.currentTarget) }, "Reject") : null,
                  ),
            ]),
            { empty: "No phrase yet. When the reading model reads a brief the keyword table could not, the words it relied on are proposed here." },
          ),
    }),
    tile({
      span: "12",
      label: `Needed, not searchable · ${needs.length}`,
      body: unavailable !== undefined
        ? null
        : table(
            ["Need", "Briefs", "Last asked as", ""],
            needs.map((need) => [
              h("strong", {}, need.need),
              countText(need.count),
              h("span", { class: "cell-wrap small" }, `“${need.lastQuote}”`),
              h("a", { href: `#/hunts?run=${encodeURIComponent(need.lastRun)}` }, "hunt"),
            ]),
            { empty: "No brief has asked for telemetry the concept list does not cover." },
          ),
    }),
  ]
}

// ── exploit intel ───────────────────────────────────────────────────────────

const SOURCE_KIND_LABEL = { advisory: "Advisory", writeup: "Writeup", report: "Report", patch: "Patch", poc: "Proof of concept" }

/**
 * What an advisory, writeup, report, patch or PoC says exploitation leaves in
 * logs. The source is read as text by the reading model (masked first, never
 * run); an analyst keeps or drops each value, approves the set, starts a hunt
 * from it, and records each lab replay of the PoC as a run.
 */
export async function observables() {
  let sets = []
  let readingModel = false
  let labKits = false
  let labSelfApprove = false
  let unavailable
  try {
    const payload = await get("/api/observables")
    sets = Array.isArray(payload.data) ? payload.data : []
    readingModel = payload.readingModel === true
    labKits = payload.labKits === true
    labSelfApprove = payload.labSelfApprove === true
  } catch (error) {
    if (error.status !== 503) throw error
    unavailable = error.message
  }
  const canManage = can("intel.manage")
  const canHunt = can("hunt.start")
  const reload = () => window.dispatchEvent(new HashChangeEvent("hashchange"))

  const form = h("form", { class: "stack", onSubmit: (event) => void read(event) },
    h("div", { class: "form-row" },
      h("div", { class: "field" }, h("label", {}, "Title"), h("input", { name: "title", type: "text", required: true, maxlength: "160", placeholder: "e.g. Joomla object injection" })),
      h("div", { class: "field" }, h("label", {}, "Source"), h("select", { name: "sourceKind" }, ...Object.entries(SOURCE_KIND_LABEL).map(([value, label]) => h("option", { value }, label)))),
    ),
    h("div", { class: "field" }, h("label", {}, "Text"), h("textarea", { name: "text", rows: "10", required: true, placeholder: "Paste the advisory, writeup, report, patch or PoC. It is masked before it is read, and never run." })),
    h("div", { class: "form-actions" }, h("button", { class: "btn-primary", type: "submit", disabled: !canManage || !readingModel }, "Read observables")),
    readingModel ? null : h("p", { class: "small muted" }, "No reading model is configured (POC_MODEL_* or STRONG_MODEL_*): sets already read can still be reviewed and hunted."),
  )

  async function read(event) {
    event.preventDefault()
    const values = formData(event.currentTarget)
    const button = event.currentTarget.querySelector("button[type=submit]")
    button.disabled = true
    button.textContent = "Reading… (up to two minutes)"
    try {
      const payload = await post("/api/observables", { title: text(values.title), sourceKind: values.sourceKind, text: values.text })
      toast(payload.reused === true ? "This source was read before: its set is shown." : `${payload.data?.observables?.length ?? 0} observable(s) read. Review them before approving.`)
      reload()
    } catch (error) {
      button.disabled = false
      button.textContent = "Read observables"
      toast(error.message, "error")
    }
  }

  const act = async (button, path, body, done) => {
    button.disabled = true
    try {
      const payload = await post(path, body)
      toast(done(payload))
      reload()
    } catch (error) {
      button.disabled = false
      toast(error.message, "error")
    }
  }

  /**
   * Lab kits of an approved set: asked for per CVE, generated in the
   * background (polled), read before a decision, downloaded once a person
   * holding lab.approve approved the exact files read.
   */
  function labsBlock(set) {
    const labsPath = `/api/observables/${encodeURIComponent(set.id)}/labs`
    const list = h("div", { class: "stack" }, h("p", { class: "small muted" }, "Loading lab kits…"))
    const detail = h("div", { class: "stack" })
    let timer
    const refresh = async () => {
      window.clearTimeout(timer)
      // Once the page moved on, stop polling.
      if (timer !== undefined && !list.isConnected) return
      try {
        const labs = (await get(labsPath)).data ?? []
        replaceContent(list, labTable(labs))
        timer = labs.some((lab) => lab.state === "generating") ? window.setTimeout(() => void refresh(), 3000) : undefined
      } catch (error) {
        replaceContent(list, h("p", { class: "small muted" }, error.message))
      }
    }
    const show = async (button, lab, withSource) => {
      button.disabled = true
      try {
        const full = (await get(`${labsPath}/${encodeURIComponent(lab.id)}`)).data
        const files = withSource ? (await get(`${labsPath}/${encodeURIComponent(lab.id)}/source`)).data : undefined
        replaceContent(detail, labDetail(full, files))
      } catch (error) {
        toast(error.message, "error")
      } finally {
        button.disabled = false
      }
    }
    const decide = async (button, lab, action) => {
      button.disabled = true
      try {
        await post(`${labsPath}/${encodeURIComponent(lab.id)}/${action}`, action === "approve" ? { expectedDigest: lab.artifactDigest } : {})
        toast(action === "approve" ? "Approved: the files can be downloaded." : lab.state === "approved" ? "Approval withdrawn: the files are no longer downloaded." : "Rejected.")
        replaceContent(detail)
        void refresh()
      } catch (error) {
        button.disabled = false
        toast(error.message, "error")
      }
    }
    const save = async (button, lab) => {
      button.disabled = true
      try {
        for (const file of lab.manifest) await download(`${labsPath}/${encodeURIComponent(lab.id)}/files/${encodeURIComponent(file.path)}`)
        toast(`Saved ${lab.manifest.length} file(s). Run them only in an isolated lab.`)
      } catch (error) {
        toast(error.message, "error")
      } finally {
        button.disabled = false
      }
    }
    const mine = (lab) => lab.createdBy === identity()?.user?.id
    function labTable(labs) {
      return table(
        ["Kit", "Mode", "State", "Reason", ""],
        labs.map((lab) => [
          h("div", {},
            // A title often opens with the CVE id already.
            h("div", {}, `#${lab.generation} `, lab.title && lab.title.includes(lab.cveId) ? lab.title : h("span", {}, h("span", { class: "code" }, lab.cveId), lab.title ? ` ${lab.title}` : "")),
            h("span", { class: "cell-wrap" }, `lab kit ${lab.id} · asked by ${lab.createdBy}${lab.decidedBy === undefined ? "" : ` · ${lab.state} by ${lab.decidedBy}${lab.selfApproved && lab.state === "approved" ? " (self-approved)" : ""}`}`),
          ),
          lab.mode === undefined ? "—" : h("div", {},
            pill(LAB_MODE_LABEL[lab.mode] ?? lab.mode, lab.mode === "benign-reproducer" ? "info" : "neutral"),
          ),
          pill(lab.state, LAB_STATE_TONE[lab.state] ?? "neutral"),
          h("span", { class: "cell-wrap small muted" }, lab.reason),
          h("div", { class: "inline-actions" },
            lab.state === "generating" ? null : h("button", { type: "button", onClick: (event) => void show(event.currentTarget, lab, false) }, "Details"),
            canManage && lab.state !== "generating" ? h("button", { type: "button", onClick: (event) => void show(event.currentTarget, lab, true) }, lab.manifest.length > 0 ? "Read files" : "Read answer") : null,
            // Approve is under the files (Read files): an approval is of files read.
            ["proposed", "blocked", "inconclusive", "approved"].includes(lab.state) && can("lab.approve")
              ? h("button", { type: "button", class: "btn-danger", ...(lab.state === "approved" ? { title: "Withdraws the approval: the files are no longer downloaded" } : {}), onClick: (event) => void decide(event.currentTarget, lab, "reject") }, lab.state === "approved" ? "Withdraw" : "Reject")
              : null,
            lab.state === "approved" && canManage ? h("button", { type: "button", onClick: (event) => void save(event.currentTarget, lab) }, "Download") : null,
            lab.state === "approved" && canManage
              ? h("button", { type: "button", title: "A lab run that names this kit: its correlation id is what CORRELATION_ID is set to", onClick: (event) => void act(event.currentTarget, `/api/observables/${encodeURIComponent(set.id)}/runs`, { labId: lab.id }, (payload) => `Run created for kit #${lab.generation}. Set CORRELATION_ID=${payload.data?.correlationId}`) }, "New run with kit")
              : null,
          ),
        ]),
        { scroll: true, empty: "No lab kit yet. A kit is optional: a public PoC can be replayed with a lab run alone." },
      )
    }
    function labDetail(lab, source) {
      const research = lab.research ?? {}
      const assessment = lab.assessment ?? {}
      const lists = [["Why not a reproducer", assessment.gate], ["Still missing", assessment.missingRequirements], ["Assumed", assessment.assumptions], ["Scan findings (best-effort, proves nothing)", lab.safety?.findings]]
      return h("div", { class: "stack" },
        h("strong", {}, `Kit #${lab.generation} for ${lab.cveId}`),
        h("p", { class: "small muted" }, `Sources: ${research.sourceQuality ?? "—"} quality · ${(research.sources ?? []).map((entry) => `${entry.sourceId}${entry.truncated ? " (cut)" : ""}`).join(", ") || "none"}${(research.cwe ?? []).length > 0 ? ` · ${research.cwe.join(", ")}` : ""}`),
        research.publicPocFound ? h("p", { class: "small" }, "A public PoC is referenced; the system does not fetch or run it. The reviewer reads it themselves.") : null,
        (research.failures ?? []).length === 0 ? null : h("p", { class: "small muted" }, `Not reached: ${research.failures.map((failure) => `${failure.provider} (${failure.reason})`).join("; ")}`),
        (research.references ?? []).length === 0 ? null : h("details", {}, h("summary", { class: "small" }, `${research.references.length} reference(s)`),
          h("ul", { class: "small" }, ...research.references.map((reference) => h("li", {}, h("span", { class: "code" }, reference.url), reference.tags.length > 0 ? ` · ${reference.tags.join(", ")}` : "")))),
        table(["Evidence", "Source", "Quote"], (assessment.evidence ?? []).map((entry) => [entry.kind, entry.sourceId, h("span", { class: "cell-wrap small" }, `“${entry.quote}”`)]), { empty: "No quote survived the check against its source." }),
        ...lists.filter(([, entries]) => Array.isArray(entries) && entries.length > 0)
          .map(([label, entries]) => h("div", {}, h("span", { class: "small" }, label), h("ul", { class: "small muted" }, ...entries.map((entry) => h("li", {}, entry))))),
        lab.artifactDigest === undefined ? null : h("p", { class: "small muted code" }, `digest ${lab.artifactDigest}`),
        lab.target === undefined ? null : h("p", { class: "small muted" }, lab.target.strategy === "image" ? `Target: ${lab.target.image}@${lab.target.digest}, port ${lab.target.port}, version ${lab.target.version ?? "not given"}` : `Target: run by the operator, version ${lab.target.version ?? "not given"}`),
        source === undefined ? null : h("div", { class: "stack" },
          ...source.files.map((file) => h("details", {}, h("summary", { class: "small code" }, `${file.path} · ${file.sha256.slice(0, 12)}`), h("pre", { class: "code" }, file.content))),
          // Kept for every kit, a blocked one included: what the reviewer of a refusal reads.
          text(source.pocSource) === "" ? null : h("details", {}, h("summary", { class: "small" }, "The model's answer, as received"), h("pre", { class: "code" }, source.pocSource)),
          // Only here, under the files just read, and for their digest.
          lab.state === "proposed" && can("lab.approve") && (!mine(lab) || labSelfApprove)
            ? h("div", { class: "form-actions" }, h("button", { type: "button", class: "btn-primary", title: "Approves exactly the files shown above; a kit that changed is refused", onClick: (event) => void decide(event.currentTarget, lab, "approve") }, "Approve these files"))
            : null,
        ),
      )
    }
    const target = (values) => {
      const version = text(values.version) === "" ? {} : { version: text(values.version) }
      if (values.strategy === "image") return { strategy: "image", image: text(values.image), digest: text(values.digest), port: Number(values.port), ...version }
      if (values.strategy === "external") return { strategy: "external", ...version }
      return undefined
    }
    const form = !canManage ? null : h("form", { class: "stack", onSubmit: async (event) => {
      event.preventDefault()
      const values = formData(event.currentTarget)
      const button = event.currentTarget.querySelector("button[type=submit]")
      button.disabled = true
      try {
        const payload = await post(labsPath, { cveId: text(values.cveId), target: target(values), sources: text(values.source) === "" ? [] : [values.source] })
        toast(`Kit #${payload.data?.generation} is being made: read, assessed and checked by code before anyone may approve it.`)
        void refresh()
      } catch (error) {
        toast(error.message, "error")
      } finally {
        button.disabled = false
      }
    } },
      h("div", { class: "form-row" },
        h("div", { class: "field" }, h("label", {}, "CVE"), set.cveIds.length > 0
          ? h("select", { name: "cveId" }, ...set.cveIds.map((id) => h("option", { value: id }, id)))
          : h("input", { name: "cveId", type: "text", required: true, placeholder: "CVE-2024-12345" })),
        h("div", { class: "field" }, h("label", {}, "Target"), h("select", { name: "strategy" }, h("option", { value: "image" }, "an image I name"), h("option", { value: "external" }, "a target I run myself"))),
        h("div", { class: "field" }, h("label", {}, "Version"), h("input", { name: "version", type: "text", required: true, placeholder: "the version you deploy" })),
      ),
      h("div", { class: "form-row" },
        h("div", { class: "field" }, h("label", {}, "Image"), h("input", { name: "image", type: "text", placeholder: "vulhub/product:2.3.0" })),
        h("div", { class: "field" }, h("label", {}, "Digest"), h("input", { name: "digest", type: "text", placeholder: "sha256:…" })),
        h("div", { class: "field" }, h("label", {}, "Port"), h("input", { name: "port", type: "number", min: "1", max: "65535" })),
      ),
      h("div", { class: "field" }, h("label", {}, "More source (optional)"), h("textarea", { name: "source", rows: "3", placeholder: "Text to add to the assessment, masked before it is read" })),
      h("div", { class: "form-actions" }, h("button", { class: "btn-primary", type: "submit" }, "Make lab kit")),
    )
    void refresh()
    return h("div", { class: "stack" },
      h("strong", {}, "Lab kits"),
      h("p", { class: "small muted" }, "The server never runs a PoC, a container or a kit. A kit's reproducer is written by a model, scanned by code (best-effort) and downloadable only after a person holding lab.approve approves it."),
      form,
      list,
      detail,
    )
  }

  function setCard(set) {
    const proposed = set.state === "proposed"
    const keep = new Map(set.observables.map((observable) => [observable.position, observable.kept]))
    const rows = set.observables.map((observable) => [
      proposed && canManage
        ? h("input", { type: "checkbox", checked: observable.kept, "aria-label": `keep ${observable.value}`, onChange: (event) => keep.set(observable.position, event.currentTarget.checked) })
        : observable.kept ? "kept" : h("span", { class: "muted" }, "dropped"),
      pill(observable.stage, observable.stage === "attack" ? "open" : "info"),
      observable.kind,
      h("span", { class: "code" }, observable.value),
      h("span", { class: "cell-wrap small muted" }, `“${observable.quote}”`),
    ])
    const source = h("div", {})
    const showSource = async (button) => {
      if (source.childNodes.length > 0) return replaceContent(source)
      button.disabled = true
      try {
        const detail = await get(`/api/observables/${encodeURIComponent(set.id)}`)
        replaceContent(source, h("pre", { class: "code" }, detail.data?.sourceText ?? ""))
      } catch (error) {
        toast(error.message, "error")
      } finally {
        button.disabled = false
      }
    }
    const runs = Array.isArray(set.runs) ? set.runs : []
    const runsPath = `/api/observables/${encodeURIComponent(set.id)}/runs`
    const instant = (value) => (text(value) === "" ? undefined : new Date(value).toISOString())
    // One form reports any run of the set: when it ran, what the target showed, and how a hunt of it read.
    const reportForm = runs.length === 0 ? null : h("form", { class: "stack", onSubmit: (event) => {
      event.preventDefault()
      const values = formData(event.currentTarget)
      const body = {
        startedAt: instant(values.startedAt),
        endedAt: instant(values.endedAt),
        outcome: values.outcome === "failed" ? "failed" : undefined,
        proofText: text(values.proofText) === "" ? undefined : values.proofText,
        result: values.result === "" ? undefined : values.result,
        huntRunId: text(values.huntRunId) === "" ? undefined : text(values.huntRunId),
        note: text(values.note) === "" ? undefined : text(values.note),
      }
      void act(event.currentTarget.querySelector("button"), `${runsPath}/${encodeURIComponent(values.run)}`, body, (payload) => `Run reported: reproduction ${payload.data?.validation ?? "unchanged"}.`)
    } },
      h("div", { class: "form-row" },
        h("div", { class: "field" }, h("label", {}, "Report run"), h("select", { name: "run" }, ...runs.map((run) => h("option", { value: run.id }, run.marker)))),
        h("div", { class: "field" }, h("label", {}, "Started"), h("input", { name: "startedAt", type: "datetime-local" })),
        h("div", { class: "field" }, h("label", {}, "Ended"), h("input", { name: "endedAt", type: "datetime-local" })),
        h("div", { class: "field" }, h("label", {}, "Outcome"), h("select", { name: "outcome" }, h("option", { value: "" }, "ran"), h("option", { value: "failed" }, "failed: the flaw was not reached"))),
      ),
      h("div", { class: "field" }, h("label", {}, "What the target showed"), h("textarea", { name: "proofText", rows: "3", placeholder: "Paste the response, file listing or command output. The reproduction is verified only if it holds the run's marker." })),
      h("div", { class: "form-row" },
        h("div", { class: "field" }, h("label", {}, "A hunt of this run"), h("select", { name: "result" }, h("option", { value: "" }, "not judged"), h("option", { value: "caught" }, "caught by the hunt"), h("option", { value: "missed" }, "missed by the hunt"))),
        h("div", { class: "field" }, h("label", {}, "Hunt run id"), h("input", { name: "huntRunId", type: "text", value: set.huntRunId ?? "", placeholder: "the run that hunted the lab replay" })),
        h("div", { class: "field" }, h("label", {}, "Note"), h("input", { name: "note", type: "text", placeholder: "what was replayed, where" })),
        h("div", { class: "field" }, h("label", {}, "\u00a0"), h("div", {}, h("button", { type: "submit" }, "Report"))),
      ),
    )
    const runsBlock = set.state !== "approved" ? null : h("div", { class: "stack" },
      h("div", { class: "inline-actions" },
        h("strong", {}, "Lab runs"),
        canManage ? h("button", { type: "button", onClick: (event) => void act(event.currentTarget, runsPath, {}, (payload) => `Run created. Put its marker into what you send: ${payload.data?.marker}`) }, "New lab run") : null,
      ),
      table(
        ["Marker", "Ran", "Reproduction", "Telemetry", "Detection", "Hunt", "Note", ""],
        runs.map((run) => [
          h("div", {}, h("span", { class: "code" }, run.marker), run.labId === undefined ? null : h("div", { class: "small muted" }, `made with lab kit ${run.labId}`)),
          run.startedAt === undefined ? "not reported" : windowText({ earliest: run.startedAt, latest: run.endedAt ?? run.startedAt }),
          pill(run.validation, LAB_TONE[run.validation] ?? "neutral"),
          pill(run.telemetry, LAB_TONE[run.telemetry] ?? "neutral"),
          pill(run.detection, LAB_TONE[run.detection] ?? "neutral"),
          run.analystResult === undefined
            ? "—"
            : h("span", {}, pill(run.analystResult.result, run.analystResult.result === "caught" ? "supported" : "refuted"), ` by ${run.analystResult.by}`, run.analystResult.huntRunId ? h("a", { href: `#/hunts?run=${encodeURIComponent(run.analystResult.huntRunId)}` }, " · run") : null),
          h("span", { class: "cell-wrap small muted" }, run.note ?? ""),
          canHunt && run.startedAt !== undefined
            ? h("button", { type: "button", title: "Searches the lab index for this run's marker and for each kept value", onClick: (event) => void act(event.currentTarget, `${runsPath}/${encodeURIComponent(run.id)}/check`, {}, (payload) => `Checked: telemetry ${payload.data?.telemetry}, detection ${payload.data?.detection}.`) }, run.checkedAt === undefined ? "Check" : "Check again")
            : "",
        ]),
        { scroll: true, empty: "No lab run yet. Create one before replaying: its marker is what ties the lab's events to the run." },
      ),
      ...runs.filter((run) => run.checkedAt !== undefined).map((run) =>
        h("details", {},
          h("summary", { class: "small" }, `What the check of ${run.marker} saw · ${new Date(run.checkedAt).toLocaleString()} by ${run.checkedBy}`),
          table(
            ["Looked for", "Result", "Searches"],
            run.evidence.filter((entry) => entry.source === "lab-check").map((entry) => [
              entry.position === undefined ? "the run's marker" : h("span", { class: "code" }, entry.detail?.value ?? `value ${entry.position}`),
              pill(LAB_CHECK_LABEL[entry.result] ?? entry.result, LAB_TONE[entry.result] ?? "neutral"),
              h("span", { class: "cell-wrap small code" }, (entry.position === undefined ? [entry.detail] : entry.detail?.searches ?? []).map((search) => `${search.spl} → ${search.status === "ok" ? `${search.events} event(s)` : `${search.status}: ${search.reason}`}`).join("\n")),
            ]),
            { scroll: true },
          ),
        ),
      ),
      canManage ? reportForm : null,
    )
    return tile({
      span: "12",
      label: `${SOURCE_KIND_LABEL[set.sourceKind] ?? set.sourceKind} · ${set.cveIds.join(", ") || "no CVE named"}`,
      value: pill(set.state, set.state === "approved" ? "supported" : set.state === "rejected" ? "refuted" : "info"),
      meta: `${set.title} · read ${new Date(set.createdAt).toLocaleString()} by ${set.createdBy}`,
      body: h("div", { class: "stack" },
        set.summary === "" ? null : h("p", {}, set.summary),
        table(["Keep", "Stage", "Kind", "Value", "In the source"], rows, { empty: "The reading model found no value specific enough to search. Reject this set or read a fuller source." }),
        set.note === undefined ? null : h("p", { class: "small muted" }, `${set.decidedBy}: ${set.note}`),
        h("div", { class: "inline-actions" },
          proposed && canManage ? h("button", { type: "button", class: "btn-primary", onClick: (event) => void act(event.currentTarget, `/api/observables/${encodeURIComponent(set.id)}/approve`, { kept: [...keep].filter(([, kept]) => kept).map(([position]) => position) }, () => "Approved: a hunt can start from the kept values.") }, "Approve kept") : null,
          proposed && canManage ? h("button", { type: "button", class: "btn-danger", onClick: (event) => void act(event.currentTarget, `/api/observables/${encodeURIComponent(set.id)}/reject`, {}, () => "Rejected.") }, "Reject") : null,
          set.state === "approved" && canHunt ? h("button", { type: "button", class: "btn-primary", onClick: (event) => void act(event.currentTarget, `/api/observables/${encodeURIComponent(set.id)}/hunt`, {}, (payload) => {
            window.setTimeout(() => { window.location.hash = `#/hunts?run=${encodeURIComponent(payload.data.runId)}` }, 0)
            return "Hunt created from the kept values. Review its plan."
          }) }, "Start hunt") : null,
          set.huntRunId === undefined ? null : h("a", { class: "btn", href: `#/hunts?run=${encodeURIComponent(set.huntRunId)}` }, "Last hunt"),
          h("button", { type: "button", onClick: (event) => void showSource(event.currentTarget) }, "Source"),
        ),
        source,
        set.state === "approved" && labKits ? labsBlock(set) : null,
        runsBlock,
      ),
    })
  }

  const count = (state) => sets.filter((set) => set.state === state).length
  const judged = (set, result) => (Array.isArray(set.runs) ? set.runs : []).some((run) => run.analystResult?.result === result)
  return [
    pageIntro("Evidence", "Exploit intel", "From an advisory, writeup, report, patch or PoC to what exploitation leaves in logs, and a hunt for it. Sources are read as text, masked first; nothing is run here. Replay a PoC only in a lab, and record whether the hunt caught it."),
    metricCard("Awaiting review", String(count("proposed")), "read, not yet hunted", "R", "amber"),
    metricCard("Approved", String(count("approved")), "a hunt can start from them", "A", "mint"),
    metricCard("Caught in the lab", String(sets.filter((set) => judged(set, "caught")).length), "replayed by a person, caught by the hunt", "L", "blue"),
    metricCard("Missed in the lab", String(sets.filter((set) => judged(set, "missed")).length), "the hunt needs other values or telemetry", "M", "slate"),
    tile({ span: "12", label: "Read a source", body: unavailable !== undefined ? h("p", { class: "small muted" }, unavailable) : form }),
    ...(unavailable !== undefined ? [] : sets.map(setCard)),
    unavailable === undefined && sets.length === 0 ? tile({ span: "12", label: "Sets", body: emptyState("No source read yet", "Paste an advisory or a PoC above.") }) : null,
  ].filter(Boolean)
}

// ── known benign ────────────────────────────────────────────────────────────

/**
 * Routine behaviour measured on an analyst's order (present every day for a
 * month, at its usual rate, with no outside address). A measured routine is
 * proposed; approved, hunts show it as a label for 30 days and hide nothing.
 */
export async function knownBenign(_segments, params = new URLSearchParams()) {
  let entries = []
  let unavailable
  try {
    const payload = await get("/api/known-benign")
    entries = Array.isArray(payload.data) ? payload.data : []
  } catch (error) {
    if (error.status !== 503) throw error
    unavailable = error.message
  }
  const canDecide = can("soc.manage")
  const inForce = entries.filter((entry) => !entry.expired)
  const soon = Date.now() + 7 * 86_400_000
  const decide = async (entry, decision, button) => {
    const note = decision === "revoke" ? window.prompt(`Why is ${entry.field}=${entry.value} not benign?`) ?? undefined : undefined
    if (decision === "revoke" && note === undefined) return
    button.disabled = true
    try {
      await post(`/api/known-benign/${encodeURIComponent(entry.id)}/${decision}`, note === undefined || note === "" ? {} : { note })
      toast(decision === "approve" ? "Approved: hunts label it known benign for 30 days. It stays listed and ranked, and a hunt does not investigate it by itself." : "Revoked: hunts no longer label it known benign.")
      window.dispatchEvent(new HashChangeEvent("hashchange"))
    } catch (error) {
      button.disabled = false
      toast(error.message, "error")
    }
  }
  const stateOf = (entry) => (entry.expired ? pill("expired", "neutral") : pill(entry.state, entry.state === "revoked" ? "refuted" : entry.state === "approved" ? "supported" : "info"))
  return [
    pageIntro(
      "Evidence",
      "Whitelist",
      "What your SOC has said it trusts: rules an analyst wrote about the network, and routines a hunt measured and a person approved. A labelled entity stays in every ranking with its numbers; a hunt does not investigate it by itself, and an analyst can order that from the hunt's ledger.",
    ),
    whitelistRules(params.get("member") ?? ""),
    metricCard("Routines approved", String(inForce.filter((entry) => entry.state === "approved").length), "labelled in every hunt, hidden from none", "K", "mint"),
    metricCard("Measured", String(inForce.filter((entry) => entry.origin === "agent").length), "present every day, no outside address", "M", "blue"),
    metricCard("Awaiting review", String(inForce.filter((entry) => entry.state === "proposed").length), "proposed, not in force until approved", "R", "amber"),
    metricCard("Expiring in 7 days", String(inForce.filter((entry) => Date.parse(entry.expiresAt) < soon).length), "check it again or let it lapse", "E", "slate"),
    tile({
      span: "12",
      label: `Measured routines · ${entries.length}`,
      body: unavailable !== undefined
        ? h("p", { class: "small muted" }, unavailable)
        : table(
            ["Entity", "Source", "State", "Usual per day", "Matched", "Expires", "Why", ""],
            entries.map((entry) => [
              h("span", { class: "code" }, `${entry.field}=${entry.value}`),
              h("span", { class: "code" }, entry.source),
              stateOf(entry),
              countText(entry.medianPerDay),
              `${entry.hits}${entry.lastMatchedAt === undefined ? "" : ` · ${new Date(entry.lastMatchedAt).toLocaleDateString()}`}`,
              new Date(entry.expiresAt).toLocaleDateString(),
              h("span", { class: "cell-wrap small" }, entry.decisionNote === undefined ? entry.reason : `${entry.reason} — ${entry.decidedBy}: ${entry.decisionNote}`),
              !canDecide || entry.expired
                ? null
                : h("div", { class: "inline-actions" },
                    entry.state === "proposed" ? h("button", { type: "button", onClick: (event) => void decide(entry, "approve", event.currentTarget) }, "Approve") : null,
                    entry.state !== "revoked" ? h("button", { type: "button", class: "btn-danger", onClick: (event) => void decide(entry, "revoke", event.currentTarget) }, "Revoke") : null,
                  ),
            ]),
            { empty: "No routine behaviour proposed yet. Press Check on an entity in a hunt's summary: one present every day for a month, with no outside address, is proposed here." },
          ),
    }),
  ]
}
