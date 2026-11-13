/**
 * What a hunt keeps beyond its summary, and what an analyst says about their
 * own network: the investigation ledger of a run, the whitelist rules, and the
 * lessons a hunt was shown. Each block reads and writes through the REST API
 * and builds its nodes with the shared helpers.
 */

import { can, get, post } from "./api.js"
import { h, makeCollapsible, pill, replaceContent, table, toast } from "./ui.js"

const GROUP_LABEL = { outlier: "stands out", investigated: "investigated", whitelisted: "whitelisted", measured: "measured" }
const GROUP_TONE = { outlier: "open", investigated: "supported", whitelisted: "neutral", measured: "neutral" }
const GROUP_ORDER = ["outlier", "investigated", "whitelisted", "measured"]
const STEP_LABEL = { narrowed: "narrowed to", described: "described", "raw-read": "raw events read", followed: "value followed" }
const RULE_TONE = { proposed: "info", approved: "supported", revoked: "refuted", expired: "open" }
const PAGE_SIZE = 25

/** The marker the server leaves where a value held a secret. */
const kept = (entry) => String(entry.value).includes("[redacted]")
const number = (value) => (typeof value === "number" ? value.toLocaleString("en-US") : "—")
const day = (iso) => (typeof iso === "string" && iso !== "" ? iso.slice(0, 16).replace("T", " ") : "—")

function section(id, label, badge, ...body) {
  const node = h("section", { class: "tile tile--full", id }, h("div", { class: "tile-head" }, h("div", { class: "tile-label" }, label), badge), ...body)
  return makeCollapsible(node, { label }).node
}

/**
 * One investigation an analyst ordered: what the entity's events carry, when
 * it was active, where else its value appears. It folds open under the table,
 * at the block's width: inside a row it would widen the entity's column and
 * push the rest of the row out of view.
 */
function investigationDetail(entityId, investigation) {
  const failed = (investigation.searches ?? []).filter((search) => search.status !== "ok")
  return h(
    "details",
    { class: "ledger-detail" },
    h("summary", { class: "small" }, h("span", { class: "code" }, entityId), ` · investigated ${day(investigation.at)} by ${investigation.by || "an analyst"} · ${investigation.source}`),
    investigation.activity === undefined
      ? h("p", { class: "small muted" }, "Activity: the search did not complete, so nothing is known about its hours.")
      : investigation.activity.events === 0
        ? h("p", { class: "small muted" }, "Activity: no event of this entity in the period.")
        : h(
            "p",
            { class: "small" },
            `Active in ${number(investigation.activity.activeHours)} hour(s) from ${day(investigation.activity.firstHour)} to ${day(investigation.activity.lastHour)} · ${number(investigation.activity.events)} event(s) · busiest hour ${day(investigation.activity.peakHour)} with ${number(investigation.activity.peakEvents)}`,
          ),
    investigation.fields === undefined
      ? h("p", { class: "small muted" }, "Fields: the search did not complete.")
      : table(
          ["Field of its latest events", "Values", "Leading values"],
          investigation.fields.slice(0, 20).map((field) => [
            h("span", { class: "code" }, field.field),
            number(field.distinct),
            h("span", { class: "cell-wrap small" }, field.top.map((value) => `${value.value} (${number(value.count)})`).join(" · ") || "—"),
          ]),
          { scroll: true, empty: "Its latest events carry no other field." },
        ),
    (investigation.presence ?? []).length === 0
      ? null
      : h(
          "p",
          { class: "small" },
          "Its value in other sources: ",
          ...investigation.presence.flatMap((entry, index) => [
            index === 0 ? "" : " · ",
            h("span", { class: "code" }, entry.source),
            entry.events === undefined ? " unknown (the search did not complete)" : ` ${number(entry.events)} event(s)`,
          ]),
        ),
    failed.length === 0 ? null : h("p", { class: "small muted" }, `Not completed: ${failed.map((search) => `${search.step}${search.source ? ` in ${search.source}` : ""} (${search.status}: ${search.reason ?? "no reason given"})`).join("; ")}`),
    h("details", {}, h("summary", { class: "small muted" }, `${(investigation.searches ?? []).length} search(es)`), h("pre", { class: "code" }, (investigation.searches ?? []).map((search) => `${search.step}: ${search.spl}`).join("\n"))),
  )
}

/**
 * The investigation ledger of a finished run: every entity the hunt measured
 * or aimed a search at, in four groups, paged by the server. "Investigate"
 * asks for one entity's fields, hours and presence in other sources.
 */
export function ledgerBlock(runId) {
  const path = `/api/hunts/${encodeURIComponent(runId)}`
  const body = h("div", { class: "stack" }, h("p", { class: "small muted" }, "Loading the ledger…"))
  const badge = h("span", {})
  let group
  let page = 1
  let busy = false
  // An investigation runs searches and returns the estate's own values: it needs both capabilities.
  const canInvestigate = can("hunt.start") && can("data.unmask")

  const investigate = async (button, entityIds) => {
    if (busy) return
    busy = true
    button.disabled = true
    const label = button.textContent
    try {
      for (const [index, entityId] of entityIds.entries()) {
        button.textContent = entityIds.length === 1 ? "Investigating…" : `Investigating ${index + 1} of ${entityIds.length}…`
        const result = (await post(`${path}/investigate`, { entityId })).data
        const incomplete = (result?.searches ?? []).filter((search) => search.status !== "ok").length
        toast(`${entityId}: ${(result?.searches ?? []).length} search(es)${incomplete > 0 ? `, ${incomplete} did not complete` : ""}.`, incomplete > 0 ? "error" : "info")
      }
    } catch (error) {
      toast(error.message, "error")
    } finally {
      busy = false
      button.disabled = false
      button.textContent = label
      await load()
    }
  }

  const row = (entry) => [
    h(
      "div",
      {},
      h("span", { class: "cell-wrap code" }, entry.entityId),
      (entry.investigations ?? []).length === 0 ? null : h("div", { class: "small muted" }, `${entry.investigations.length} investigation(s) ordered since: below the table`),
    ),
    entry.searchId === undefined
      ? h("span", { class: "small muted" }, "no ranking held it")
      : h(
          "div",
          {},
          h("div", {}, number(entry.count), entry.ratioToMedian === undefined ? "" : ` · ${entry.ratioToMedian}× the median`),
          h("div", { class: "small muted" }, `${entry.searchId}${entry.population === undefined ? "" : ` · among ${number(entry.population)}`}${entry.source ? ` · ${entry.source}` : ""}`),
          // Measured inside a filter, the numbers compare it with that filter's values only.
          entry.within === undefined ? null : h("div", { class: "cell-wrap small muted" }, `inside ${entry.within}`),
        ),
    h("div", {}, pill(GROUP_LABEL[entry.group] ?? entry.group, GROUP_TONE[entry.group] ?? "neutral"), (entry.outlierOn ?? []).length === 0 ? null : h("div", { class: "small muted" }, `on ${entry.outlierOn.join(", ")}`)),
    h(
      "span",
      { class: "cell-wrap small" },
      entry.labelBroken !== undefined ? `not whitelisted here: ${entry.labelBroken}` : (entry.labelNow ?? ""),
    ),
    h("span", { class: "cell-wrap small muted" }, (entry.steps ?? []).map((step) => `${STEP_LABEL[step.step] ?? step.step} (${step.searchId})`).join(", ") || "—"),
    h(
      "div",
      { class: "inline-actions" },
      // A value that held a secret is kept without it: there is nothing left to search for, or to write a rule on.
      canInvestigate && entry.source !== undefined && !kept(entry)
        ? h("button", { type: "button", class: "chip", title: "Fields, hours and presence in other sources: aggregates only, no raw events", onClick: (event) => void investigate(event.currentTarget, [entry.entityId]) }, "Investigate")
        : null,
      can("hunt.start") && entry.labelNow === undefined && !kept(entry)
        ? h("a", { class: "chip", href: `#/known-benign?member=${encodeURIComponent(entry.value)}`, title: "Propose a whitelist rule for this value" }, "Whitelist")
        : null,
    ),
  ]

  /** The investigations ordered since the hunt for the entities on this page, each folding open at the block's width. */
  const ordered = (rows) => {
    const details = rows.flatMap((entry) => (entry.investigations ?? []).map((investigation) => investigationDetail(entry.entityId, investigation)))
    return details.length === 0 ? null : h("div", { class: "stack ledger-ordered" }, h("div", { class: "tile-label" }, `Investigations ordered since the hunt · ${details.length} on this page`), ...details)
  }

  const render = (view) => {
    const pages = Math.max(1, Math.ceil(view.total / view.pageSize))
    const all = GROUP_ORDER.reduce((sum, name) => sum + (view.counts[name] ?? 0), 0)
    replaceContent(badge, pill(`${number(all)} entit${all === 1 ? "y" : "ies"}`, "neutral"))
    const filter = (name, label, count) =>
      h("button", { type: "button", class: "chip", "aria-pressed": String(group === name), onClick: () => { group = name; page = 1; void load() } }, `${label} ${number(count)}`)
    replaceContent(
      body,
      h(
        "div",
        { class: "inline-actions" },
        filter(undefined, "All", all),
        ...GROUP_ORDER.map((name) => filter(name, GROUP_LABEL[name][0].toUpperCase() + GROUP_LABEL[name].slice(1), view.counts[name] ?? 0)),
        canInvestigate && view.next.length > 0
          ? h(
              "button",
              { type: "button", class: "btn-primary", title: `Next, not investigated and not whitelisted: ${view.next.join(", ")}`, onClick: (event) => void investigate(event.currentTarget, view.next) },
              `Investigate next ${view.next.length}`,
            )
          : null,
      ),
      view.omitted > 0 ? h("p", { class: "small muted" }, `${number(view.omitted)} more entities were measured than the ledger keeps.`) : null,
      table(["Entity", "Measured", "Group", "Label", "The hunt itself", ""], view.rows.map(row), { scroll: true, empty: "No entity in this group." }),
      ordered(view.rows),
      pages <= 1
        ? null
        : h(
            "div",
            { class: "inline-actions" },
            h("button", { type: "button", class: "chip", disabled: view.page <= 1, onClick: () => { page = view.page - 1; void load() } }, "Previous"),
            h("span", { class: "small muted" }, `Page ${view.page} of ${pages}`),
            h("button", { type: "button", class: "chip", disabled: view.page >= pages, onClick: () => { page = view.page + 1; void load() } }, "Next"),
          ),
    )
  }

  async function load() {
    try {
      const query = new URLSearchParams({ page: String(page), pageSize: String(PAGE_SIZE) })
      if (group !== undefined) query.set("group", group)
      render((await get(`${path}/ledger?${query}`)).data)
    } catch (error) {
      replaceContent(body, h("p", { class: "small muted" }, error.status === 409 ? "This run has no ledger: it ended before ledgers were kept." : error.message))
    }
  }

  void load()
  return section("ledger-block", "Investigation ledger · every entity this hunt measured, and what was done with it", badge, body)
}

/** The lessons a hunt was shown: what earlier hunts of the same kind of brief measured before an analyst confirmed them. */
export function lessonsBlock(lessons) {
  if (!Array.isArray(lessons) || lessons.length === 0) return null
  return section(
    "lessons-block",
    "Lessons · what earlier hunts of this kind of brief measured before an analyst confirmed them",
    pill(`${lessons.length} shown to the planner`, "neutral"),
    table(
      ["From the hunt", "Entity in", "Measurements that led to the finding"],
      lessons.map((lesson) => [
        h("div", {}, h("a", { href: `#/hunts?run=${encodeURIComponent(lesson.runId)}` }, lesson.title), h("div", { class: "small muted" }, `confirmed by ${lesson.decidedBy} · ${day(lesson.at)}`)),
        h("span", { class: "code" }, lesson.entityField),
        h("ol", { class: "small" }, ...lesson.steps.map((step) => h("li", {}, step.question, " ", h("span", { class: "muted code" }, step.source)))),
      ]),
      { scroll: true },
    ),
    h("p", { class: "small muted" }, "Hints, not answers: a lesson names no entity, and the hunt concludes only on what it measured itself."),
  )
}

/**
 * Whitelist rules: named sets of addresses, ranges or exact values an analyst
 * trusts. A member stays in every ranking with its numbers; the hunt does not
 * investigate it by itself.
 */
export function whitelistRules(prefill = "") {
  const list = h("div", { class: "stack" }, h("p", { class: "small muted" }, "Loading whitelist rules…"))

  const decide = async (button, rule, action) => {
    button.disabled = true
    try {
      await post(`/api/whitelist/${encodeURIComponent(rule.id)}/${action}`, {})
      toast(action === "approve" ? `"${rule.name}" is in force for 90 days. Its members stay listed and are not investigated by a hunt itself.` : `"${rule.name}" is revoked: hunts no longer label its members.`)
      await load()
    } catch (error) {
      button.disabled = false
      toast(error.message, "error")
    }
  }

  async function load() {
    try {
      const rules = (await get("/api/whitelist")).data ?? []
      replaceContent(
        list,
        table(
          ["Rule", "Members", "State", "Who", ""],
          rules.map((rule) => {
            const state = rule.expired ? "expired" : rule.state
            return [
              h(
                "div",
                {},
                h("strong", {}, rule.name),
                h("div", { class: "cell-wrap small muted" }, rule.reason),
                // What a search can check about the reason, on a line of its own: a column of it wraps a word at a time.
                h("div", { class: "cell-wrap small" }, rule.condition === "isolated" ? "Isolated: its members talk only to each other, and a hunt checks its addresses by a search." : "Nothing a search can check."),
              ),
              h("span", { class: "cell-wrap small code" }, `${rule.members.slice(0, 4).join(", ")}${rule.members.length > 4 ? ` +${rule.members.length - 4} more` : ""}`),
              h("div", {}, pill(state, RULE_TONE[state] ?? "neutral"), rule.state === "approved" && rule.expiresAt ? h("div", { class: "small muted" }, `review by ${rule.expiresAt.slice(0, 10)}`) : null),
              h("span", { class: "cell-wrap small muted" }, `proposed by ${rule.createdBy}${rule.decidedBy ? ` · ${rule.state} by ${rule.decidedBy}` : ""}${rule.note ? ` · ${rule.note}` : ""}`),
              h(
                "div",
                { class: "inline-actions" },
                can("soc.manage") && rule.state === "proposed" ? h("button", { type: "button", class: "btn-primary", onClick: (event) => void decide(event.currentTarget, rule, "approve") }, "Approve") : null,
                can("soc.manage") && rule.state !== "revoked" ? h("button", { type: "button", class: "btn-danger", onClick: (event) => void decide(event.currentTarget, rule, "revoke") }, "Revoke") : null,
              ),
            ]
          }),
          { scroll: true, empty: "No whitelist rule yet. Propose one for what you know about your own network: a privileged-access gateway, a lab range, a partner's addresses." },
        ),
      )
    } catch (error) {
      replaceContent(list, h("p", { class: "small muted" }, error.message))
    }
  }

  const form = !can("hunt.start")
    ? null
    : h(
        "form",
        {
          class: "stack",
          id: "whitelist-form",
          onSubmit: async (event) => {
            event.preventDefault()
            const target = event.currentTarget
            const values = Object.fromEntries(new FormData(target).entries())
            const button = target.querySelector("button[type=submit]")
            button.disabled = true
            try {
              const members = String(values.members ?? "").split(/[\n,]+/).map((member) => member.trim()).filter((member) => member !== "")
              await post("/api/whitelist", { name: String(values.name ?? ""), reason: String(values.reason ?? ""), condition: String(values.condition ?? "none"), members })
              toast("Proposed. It applies once someone who manages the SOC approves it.")
              target.reset()
              await load()
            } catch (error) {
              toast(error.message, "error")
            } finally {
              button.disabled = false
            }
          },
        },
        h(
          "div",
          { class: "form-row" },
          h("div", { class: "field" }, h("label", { for: "wl-name" }, "Rule name"), h("input", { id: "wl-name", name: "name", type: "text", required: true, maxlength: "80", placeholder: "e.g. privileged-access gateways" })),
          h(
            "div",
            { class: "field" },
            h("label", { for: "wl-condition" }, "What a search can check"),
            h("select", { id: "wl-condition", name: "condition" }, h("option", { value: "none" }, "nothing"), h("option", { value: "isolated" }, "isolated: members talk only to each other")),
          ),
        ),
        h("div", { class: "field" }, h("label", { for: "wl-reason" }, "Why these values are trusted"), h("input", { id: "wl-reason", name: "reason", type: "text", required: true, maxlength: "300", placeholder: "e.g. every administrative session goes through them" })),
        h(
          "div",
          { class: "field" },
          h("label", { for: "wl-members" }, "Members", h("span", { class: "optional" }, "1 to 50 · one per line: an address, a CIDR range, or an exact value")),
          h("textarea", { id: "wl-members", name: "members", rows: "3", required: true, placeholder: "10.9.0.0/28\nsvc-backup" }, prefill),
        ),
        h("div", { class: "form-actions" }, h("button", { class: "btn-primary", type: "submit" }, "Propose rule")),
      )

  void load()
  return h(
    "section",
    { class: "tile tile--full", id: "whitelist-rules" },
    h("div", { class: "tile-head" }, h("div", {}, h("div", { class: "tile-label" }, "Whitelist rules"), h("h3", {}, "What you know about your own network"))),
    h("p", { class: "small muted" }, "A member stays in every ranking and list with its numbers and this label. A hunt does not investigate it by itself; an analyst can order that from the hunt's ledger. An address or range labels a value only in a field that holds addresses."),
    form,
    list,
  )
}
