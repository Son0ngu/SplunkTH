/**
 * The hunt as a graph: what was searched, where, what it surfaced, and what
 * the next search drilled into.
 *
 * A pure reading of the durable record (the run, its events, its approvals).
 * It adds nothing the record does not hold: a relation appears here because an
 * event states it. Events written before trace lines carried structured data
 * are read from their text and guarded SPL, which yields fewer relations and
 * never a guessed one.
 */

import type { JsonValue } from "../../types/json.ts"
import { analyseSpl } from "../../permissions/spl-risk.ts"
import {
  TERMINAL_HUNT_RUN_STATES,
  type HuntApprovalRequest,
  type HuntEvent,
  type HuntEventType,
  type HuntRunRecord,
} from "./types.ts"

export type HuntGraphNodeKind = "run" | "hypothesis" | "query" | "telemetry" | "entity" | "analysis"
export type HuntGraphEdgeKind =
  | "investigates"
  | "tests"
  | "searches"
  | "surfaced"
  | "drills"
  | "assessed"
  | "next"

export interface HuntGraphFact {
  readonly name: string
  readonly value: string
}

export interface HuntGraphNode {
  readonly id: string
  readonly kind: HuntGraphNodeKind
  readonly label: string
  /** One word the view colours by. */
  readonly state: string
  /** Relative size, 0 to 1. */
  readonly weight: number
  /** What the detail panel shows, in order. */
  readonly facts: readonly HuntGraphFact[]
  /** Text shown as code: the guarded SPL of a query. */
  readonly code?: string
  /** The sequence of the last event that touched the node, so a view can mark what is new. */
  readonly sequence: number
}

export interface HuntGraphEdge {
  readonly id: string
  readonly from: string
  readonly to: string
  readonly kind: HuntGraphEdgeKind
}

export interface HuntGraph {
  readonly runId: string
  /** Differs whenever the graph could differ. */
  readonly version: string
  /** False once no further query can arrive. */
  readonly live: boolean
  readonly nodes: readonly HuntGraphNode[]
  readonly edges: readonly HuntGraphEdge[]
  /** What was left out to keep the graph readable. */
  /** What a cap left out. `runs` is set only by the cross-hunt view. */
  readonly hidden: { readonly entities: number; readonly runs?: number }
}

/**
 * One hunt's graph draws this many entities unless asked for another number;
 * the rest are left out by priority (drilled into, then how far they stand
 * out, then how much activity). Graphs that combine hunts default to all.
 */
export const MAX_GRAPH_ENTITIES = 120
/** The largest entity limit a caller may ask for by number; beyond it, "all". */
export const MAX_ENTITY_LIMIT = 100_000

/**
 * An entity limit from a query string: a whole number from 1, or "all".
 * Absent gives `fallback`; anything else gives undefined, which the caller refuses.
 */
export function entityLimitFrom(text: string | null, fallback: number): number | undefined {
  if (text === null || text === "") return fallback
  if (text === "all") return Number.POSITIVE_INFINITY
  if (!/^[1-9]\d*$/.test(text)) return undefined
  const limit = Number(text)
  return limit > MAX_ENTITY_LIMIT ? undefined : limit
}
const MAX_LABEL = 34

interface QueryDraft {
  readonly id: string
  order: number
  stage: string
  concept?: string
  hypothesisId?: string
  indexes: string[]
  sourcetypes: string[]
  groupBy: string[]
  narrowed: { field: string; value: string }[]
  guard?: string
  status: string
  spl?: string
  totalEvents?: number
  returnedRows?: number
  elapsedMs?: number
  failure?: string
  lookbackSeconds?: number
  permission?: string
  surfaced: EntityDraft[]
  surfacedTotal?: number
  sequence: number
}

interface EntityDraft {
  readonly field: string
  readonly value: string
  count: number
  ratioToMedian?: number
  shareOfTotal?: number
  isLargest?: boolean
}

interface AnalysisDraft {
  readonly id: string
  queryId?: string
  hypothesisId?: string
  stance: string
  confidence?: number
  finding: string
  sequence: number
}

export function versionOf(run: HuntRunRecord, events: readonly HuntEvent[]): string {
  return `${run.revision}:${events.at(-1)?.sequence ?? 0}`
}

const LINE_EVENTS: readonly (readonly [RegExp, HuntEventType])[] = [
  [/^action\s+/, "planner.action"],
  [/^mcp-spl\s+/, "query.guarded"],
  [/^mcp-query\s+/, "query.started"],
  [/^mcp-result\s+/, "query.completed"],
  [/^analysis\s+/, "analysis.updated"],
  [/^verdict\s+/, "run.concluded"],
]

/**
 * A run recorded before the event log existed keeps only its trace lines.
 * They carry the same prefixes the event log is written from, so the same
 * reader draws them.
 */
function eventsFromLines(run: HuntRunRecord): HuntEvent[] {
  return (run.lines ?? []).flatMap((line, index) => {
    const type = LINE_EVENTS.find(([pattern]) => pattern.test(line))?.[1]
    return type === undefined
      ? []
      : [{ version: 1 as const, runId: run.runId, sequence: index + 1, eventId: `line-${index + 1}`, type, at: run.startedAt, payload: { line } }]
  })
}

export function buildHuntGraph(
  run: HuntRunRecord,
  recorded: readonly HuntEvent[],
  approvals: readonly HuntApprovalRequest[],
  options: { readonly entityLimit?: number } = {},
): HuntGraph {
  const entityLimit = options.entityLimit ?? MAX_GRAPH_ENTITIES
  const events = recorded.length === 0 ? eventsFromLines(run) : recorded
  const queries = new Map<string, QueryDraft>()
  const analyses = new Map<string, AnalysisDraft>()
  let plannerActions = 0

  const queryOf = (id: string, sequence: number): QueryDraft => {
    let draft = queries.get(id)
    if (draft === undefined) {
      draft = {
        id,
        order: queries.size + 1,
        stage: "search",
        indexes: [],
        sourcetypes: [],
        groupBy: [],
        narrowed: [],
        status: "pending",
        surfaced: [],
        sequence,
      }
      queries.set(id, draft)
    }
    draft.sequence = sequence
    return draft
  }

  for (const event of events) {
    const payload = record(event.payload)
    const line = text(payload["line"])
    switch (event.type) {
      case "planner.action":
        plannerActions += 1
        break
      case "query.guarded": {
        const id = event.queryId ?? event.stepId ?? /^mcp-spl\s+(\S+)/.exec(line ?? "")?.[1]
        if (id === undefined) break
        const draft = queryOf(id, event.sequence)
        const spl = text(payload["guardedSpl"]) ?? /^mcp-spl\s+\S+\s+—\s+(.*)$/.exec(line ?? "")?.[1]
        if (spl !== undefined) readSpl(draft, spl)
        const operation = text(payload["operation"])
        if (operation !== undefined && draft.stage === "search") draft.stage = operation
        for (const index of strings(payload["indexes"])) add(draft.indexes, index)
        break
      }
      case "permission.decided": {
        if (event.stepId === undefined || !queries.has(event.stepId)) break
        const draft = queryOf(event.stepId, event.sequence)
        const decision = text(payload["decision"])
        const reason = text(payload["reason"])
        if (decision !== undefined) draft.permission = reason === undefined ? decision : `${decision} — ${reason}`
        if (decision === "deny") draft.status = "denied"
        break
      }
      case "query.started": {
        const fact = record(payload["query"])
        const id = text(fact["id"]) ?? event.queryId ?? /^mcp-query\s+(\S+)/.exec(line ?? "")?.[1]
        if (id === undefined) break
        const draft = queryOf(id, event.sequence)
        const parsed = /^mcp-query\s+\S+\s+—\s+(\S+)\s+guard=(\S+)\s+status=(\S+)/.exec(line ?? "")
        const stage = text(fact["stage"]) ?? stageName(parsed?.[1])
        if (stage !== undefined) draft.stage = stage
        draft.guard = text(fact["guard"]) ?? parsed?.[2] ?? draft.guard
        const concept = text(fact["concept"])
        if (concept !== undefined) draft.concept = concept
        const hypothesisId = text(fact["hypothesisId"])
        if (hypothesisId !== undefined) draft.hypothesisId = hypothesisId
        for (const index of strings(fact["indexes"])) add(draft.indexes, index)
        for (const sourcetype of strings(fact["sourcetypes"])) add(draft.sourcetypes, sourcetype)
        if (Array.isArray(fact["groupBy"])) draft.groupBy = strings(fact["groupBy"])
        if (Array.isArray(fact["entities"])) draft.narrowed = pairs(fact["entities"])
        const lookback = number(fact["lookbackSeconds"])
        if (lookback !== undefined) draft.lookbackSeconds = lookback
        if (parsed?.[3] === "not-run" && draft.status === "pending") draft.status = "denied"
        break
      }
      case "query.completed":
      case "query.failed": {
        const fact = record(payload["result"])
        const id = text(fact["id"]) ?? event.queryId ?? /^mcp-result\s+(\S+)/.exec(line ?? "")?.[1]
        if (id === undefined) break
        const draft = queryOf(id, event.sequence)
        const status = text(fact["status"]) ?? /\bstatus=(\S+)/.exec(line ?? "")?.[1]
        draft.status = event.type === "query.failed" ? "error" : statusName(status)
        draft.totalEvents = number(fact["totalEvents"]) ?? numberIn(line, /\bevents=(\d+)/) ?? draft.totalEvents
        draft.returnedRows = number(fact["returnedRows"]) ?? numberIn(line, /\brows=(\d+)/) ?? draft.returnedRows
        draft.elapsedMs = number(fact["elapsedMs"]) ?? numberIn(line, /\belapsed=(\d+)ms/) ?? draft.elapsedMs
        draft.failure = text(fact["failure"]) ?? /\berror=(\S+)/.exec(line ?? "")?.[1] ?? draft.failure
        if (Array.isArray(fact["entities"])) {
          draft.surfaced = fact["entities"].flatMap((value) => {
            const entity = record(value)
            const field = text(entity["field"])
            const entityValue = text(entity["value"])
            const count = number(entity["count"])
            if (field === undefined || entityValue === undefined || count === undefined) return []
            const ratio = number(entity["ratioToMedian"])
            const share = number(entity["shareOfTotal"])
            return [{
              field,
              value: entityValue,
              count,
              ...(ratio === undefined ? {} : { ratioToMedian: ratio }),
              ...(share === undefined ? {} : { shareOfTotal: share }),
              ...(typeof entity["isLargest"] === "boolean" ? { isLargest: entity["isLargest"] } : {}),
            }]
          })
          draft.surfacedTotal = number(fact["entitiesTotal"]) ?? draft.surfaced.length
        }
        break
      }
      case "analysis.updated": {
        const fact = record(payload["analysis"])
        const parsed = /^analysis\s+(\S+)\s+—\s+(\S+)\s+confidence=(\d+)%;\s*(.*)$/.exec(line ?? "")
        const id = text(fact["id"]) ?? parsed?.[1]
        if (id === undefined) break
        const confidence = number(fact["confidence"]) ?? (parsed === null ? undefined : Number(parsed[3]) / 100)
        const queryId = text(fact["queryId"])
        const hypothesisId = text(fact["hypothesisId"])
        analyses.set(id, {
          id,
          ...(queryId === undefined ? {} : { queryId }),
          ...(hypothesisId === undefined ? {} : { hypothesisId }),
          stance: text(fact["stance"]) ?? parsed?.[2] ?? "neutral",
          ...(confidence === undefined ? {} : { confidence }),
          finding: text(fact["finding"]) ?? parsed?.[4] ?? "",
          sequence: event.sequence,
        })
        break
      }
      default:
        break
    }
  }

  // An approval is tied to a query through its step id.
  const approvalByStep = new Map<string, HuntApprovalRequest>()
  for (const approval of [...approvals].sort((left, right) => left.createdAt.localeCompare(right.createdAt))) {
    approvalByStep.set(approval.stepId, approval)
  }
  for (const draft of queries.values()) {
    const approval = approvalByStep.get(draft.id)
    if (approval === undefined) continue
    if (approval.status === "pending") draft.status = "waiting"
    else if (approval.status === "denied" && draft.status === "pending") draft.status = "denied"
  }

  // ── entities: merge every mention, then keep the ones worth drawing ──────
  const entities = new Map<string, EntityDraft & { surfacedBy: string[]; drilledBy: string[]; sequence: number }>()
  const entityOf = (field: string, value: string, sequence: number) => {
    const id = `ent:${field}=${value}`
    let entity = entities.get(id)
    if (entity === undefined) {
      entity = { field, value, count: 0, surfacedBy: [], drilledBy: [], sequence }
      entities.set(id, entity)
    }
    entity.sequence = Math.max(entity.sequence, sequence)
    return entity
  }
  for (const draft of queries.values()) {
    for (const surfaced of draft.surfaced) {
      const entity = entityOf(surfaced.field, surfaced.value, draft.sequence)
      entity.count = Math.max(entity.count, surfaced.count)
      if (surfaced.ratioToMedian !== undefined) entity.ratioToMedian = Math.max(entity.ratioToMedian ?? 0, surfaced.ratioToMedian)
      if (surfaced.shareOfTotal !== undefined) entity.shareOfTotal = Math.max(entity.shareOfTotal ?? 0, surfaced.shareOfTotal)
      if (surfaced.isLargest === true) entity.isLargest = true
      add(entity.surfacedBy, draft.id)
    }
    for (const narrowed of draft.narrowed) add(entityOf(narrowed.field, narrowed.value, draft.sequence).drilledBy, draft.id)
  }
  const ranked = [...entities.entries()].sort(
    ([leftId, left], [rightId, right]) =>
      Number(right.drilledBy.length > 0) - Number(left.drilledBy.length > 0) ||
      (right.ratioToMedian ?? 0) - (left.ratioToMedian ?? 0) ||
      right.count - left.count ||
      leftId.localeCompare(rightId),
  )
  const kept = new Map(Number.isFinite(entityLimit) ? ranked.slice(0, entityLimit) : ranked)
  const maxCount = Math.max(1, ...[...kept.values()].map((entity) => entity.count))

  // ── nodes ────────────────────────────────────────────────────────────────
  const nodes: HuntGraphNode[] = []
  const edges: HuntGraphEdge[] = []
  const edge = (from: string, to: string, kind: HuntGraphEdgeKind): void => {
    const id = `${kind}:${from}>${to}`
    if (!edges.some((candidate) => candidate.id === id)) edges.push({ id, from, to, kind })
  }
  const label = (id: string): string => {
    const draft = queries.get(id)
    return draft === undefined ? id : `#${draft.order} ${draft.stage}`
  }

  const verdict = verdictWord(run)
  const plan = [...approvals]
    .filter((approval) => approval.kind === "hunt-plan")
    .sort((left, right) => left.createdAt.localeCompare(right.createdAt))
    .at(-1)
  const runNodeId = "run"
  nodes.push({
    id: runNodeId,
    kind: "run",
    label: clip(run.threat.title === "" ? run.threat.id : run.threat.title),
    state: verdict ?? run.state,
    weight: 1,
    facts: facts([
      ["Threat", run.threat.id],
      ["Source type", run.threat.kind],
      ["State", run.state],
      ["Verdict", verdict],
      ["Status", run.status],
      ["Approval mode", run.approvalMode ?? "manual"],
      ["Plan approval", plan === undefined ? undefined : approvalText(plan)],
      ["Started by", run.startedBy],
      ["Started", run.startedAt],
      ["Planner actions", plannerActions === 0 ? undefined : String(plannerActions)],
      ["Queries", String(queries.size)],
    ]),
    sequence: events.at(-1)?.sequence ?? 0,
  })

  const hypothesisIds = new Set<string>()
  for (const draft of queries.values()) if (draft.hypothesisId !== undefined) hypothesisIds.add(draft.hypothesisId)
  for (const analysis of analyses.values()) if (analysis.hypothesisId !== undefined) hypothesisIds.add(analysis.hypothesisId)
  for (const hypothesisId of hypothesisIds) {
    const own = [...queries.values()].filter((draft) => draft.hypothesisId === hypothesisId)
    const findings = [...analyses.values()].filter((analysis) => analysis.hypothesisId === hypothesisId)
    nodes.push({
      id: `hyp:${hypothesisId}`,
      kind: "hypothesis",
      label: clip(hypothesisId.replace(/^hypothesis-/, "")),
      state: findings.at(-1)?.stance ?? "open",
      weight: 0.75,
      facts: facts([
        ["Hypothesis", hypothesisId],
        ["Queries", String(own.length)],
        ["Findings", String(findings.length)],
        ["Latest finding", findings.at(-1)?.finding],
      ]),
      sequence: Math.max(0, ...own.map((draft) => draft.sequence), ...findings.map((analysis) => analysis.sequence)),
    })
    edge(runNodeId, `hyp:${hypothesisId}`, "investigates")
  }

  const telemetry = new Map<string, { index: string; sourcetype: string; queries: string[]; events: number; fields: string[]; sequence: number }>()
  let previousQuery: string | undefined
  for (const draft of queries.values()) {
    const id = `query:${draft.id}`
    const approval = approvalByStep.get(draft.id)
    nodes.push({
      id,
      kind: "query",
      label: `#${draft.order} ${draft.stage}`,
      state: draft.status,
      weight: 0.6,
      facts: facts([
        ["Query", draft.id],
        ["Stage", draft.stage],
        ["Concept", draft.concept],
        ["Indexes", list(draft.indexes)],
        ["Sourcetypes", list(draft.sourcetypes)],
        ["Grouped by", list(draft.groupBy)],
        ["Narrowed to", list(draft.narrowed.map((entity) => `${entity.field}=${entity.value}`))],
        ["Window", draft.lookbackSeconds === undefined ? undefined : duration(draft.lookbackSeconds)],
        ["Guard", draft.guard],
        ["Permission", draft.permission],
        ["Approval", approval === undefined ? undefined : approvalText(approval)],
        ["Status", draft.status],
        ["Events matched", draft.totalEvents === undefined ? undefined : String(draft.totalEvents)],
        ["Rows returned", draft.returnedRows === undefined ? undefined : String(draft.returnedRows)],
        ["Elapsed", draft.elapsedMs === undefined ? undefined : `${draft.elapsedMs} ms`],
        ["Failure", draft.failure],
        ["Entities surfaced", draft.surfacedTotal === undefined ? undefined : String(draft.surfacedTotal)],
      ]),
      ...(draft.spl === undefined ? {} : { code: draft.spl }),
      sequence: draft.sequence,
    })
    edge(draft.hypothesisId === undefined ? runNodeId : `hyp:${draft.hypothesisId}`, id, draft.hypothesisId === undefined ? "investigates" : "tests")
    if (previousQuery !== undefined) edge(previousQuery, id, "next")
    previousQuery = id

    for (const index of draft.indexes) {
      for (const sourcetype of draft.sourcetypes.length === 0 ? ["*"] : draft.sourcetypes) {
        const key = `tel:${index}/${sourcetype}`
        let entry = telemetry.get(key)
        if (entry === undefined) {
          entry = { index, sourcetype, queries: [], events: 0, fields: [], sequence: draft.sequence }
          telemetry.set(key, entry)
        }
        add(entry.queries, draft.id)
        entry.events += draft.totalEvents ?? 0
        for (const field of draft.groupBy) add(entry.fields, field)
        entry.sequence = Math.max(entry.sequence, draft.sequence)
        edge(id, key, "searches")
      }
    }
    for (const surfaced of draft.surfaced) {
      const entityId = `ent:${surfaced.field}=${surfaced.value}`
      if (kept.has(entityId)) edge(id, entityId, "surfaced")
    }
    for (const narrowed of draft.narrowed) {
      const entityId = `ent:${narrowed.field}=${narrowed.value}`
      if (kept.has(entityId)) edge(entityId, id, "drills")
    }
  }

  for (const [id, entry] of telemetry) {
    nodes.push({
      id,
      kind: "telemetry",
      label: clip(entry.sourcetype === "*" ? entry.index : `${entry.index} / ${entry.sourcetype}`),
      state: "telemetry",
      weight: Math.min(1, 0.5 + 0.1 * entry.queries.length),
      facts: facts([
        ["Index", entry.index],
        ["Sourcetype", entry.sourcetype === "*" ? "not named by the query" : entry.sourcetype],
        ["Queries", `${entry.queries.length}: ${entry.queries.map(label).join(", ")}`],
        ["Events matched", String(entry.events)],
        ["Fields grouped by", list(entry.fields)],
      ]),
      sequence: entry.sequence,
    })
  }

  for (const [id, entity] of kept) {
    nodes.push({
      id,
      kind: "entity",
      label: clip(entity.value),
      state: entity.drilledBy.length > 0 ? "drilled" : (entity.ratioToMedian ?? 0) >= 10 ? "outlier" : "seen",
      weight: 0.25 + 0.5 * (Math.log1p(entity.count) / Math.log1p(maxCount)),
      facts: facts([
        ["Field", entity.field],
        ["Value", entity.value],
        ["Count", entity.surfacedBy.length === 0 ? undefined : String(entity.count)],
        ["Ratio to median", entity.ratioToMedian === undefined ? undefined : `${entity.ratioToMedian}×`],
        ["Share of total", entity.shareOfTotal === undefined ? undefined : `${Math.round(entity.shareOfTotal * 1000) / 10}%`],
        ["Largest of its field", entity.isLargest === true ? "yes" : undefined],
        ["Surfaced by", list(entity.surfacedBy.map(label))],
        ["Drilled into by", list(entity.drilledBy.map(label))],
      ]),
      sequence: entity.sequence,
    })
  }

  for (const analysis of analyses.values()) {
    const id = `ana:${analysis.id}`
    nodes.push({
      id,
      kind: "analysis",
      // A finding is evidence prose, not an entity. Showing only its stance
      // made several findings look like anonymous entity markers in the 3D
      // view; the stance and confidence remain explicit facts and colours.
      label: clip(analysis.finding === "" ? analysis.stance : analysis.finding),
      state: analysis.stance,
      weight: 0.45,
      facts: facts([
        ["Finding", analysis.finding],
        ["Stance", analysis.stance],
        ["Confidence", analysis.confidence === undefined ? undefined : `${Math.round(analysis.confidence * 100)}%`],
        ["Rests on", analysis.queryId === undefined ? undefined : label(analysis.queryId)],
        ["Hypothesis", analysis.hypothesisId],
      ]),
      sequence: analysis.sequence,
    })
    const source =
      analysis.queryId !== undefined && queries.has(analysis.queryId)
        ? `query:${analysis.queryId}`
        : analysis.hypothesisId !== undefined
          ? `hyp:${analysis.hypothesisId}`
          : runNodeId
    edge(source, id, "assessed")
  }

  return {
    runId: run.runId,
    version: versionOf(run, recorded),
    live: !TERMINAL_HUNT_RUN_STATES.has(run.state) && run.state !== "awaiting-proposal-review",
    nodes,
    edges,
    hidden: { entities: entities.size - kept.size },
  }
}

// ── reading the guarded SPL of an event written without structured data ────

function readSpl(draft: QueryDraft, spl: string): void {
  draft.spl = spl
  const analysis = analyseSpl(spl, "aggregate")
  for (const index of analysis.declaredIndexes) add(draft.indexes, index)
  for (const sourcetype of analysis.declaredSourcetypes) add(draft.sourcetypes, sourcetype)
  if (draft.groupBy.length === 0) {
    const by = /\|\s*stats\b[^|]*?\bby\s+([^|]+)/i.exec(spl)?.[1]
    if (by !== undefined) draft.groupBy = by.split(/[\s,]+/).filter((field) => /^[A-Za-z_][\w.]*$/.test(field))
  }
  if (draft.narrowed.length === 0) {
    // The search terms before the first pipe: `field="value"` pairs name the
    // entities the search was narrowed to.
    const head = spl.split("|")[0] ?? ""
    for (const match of head.matchAll(/([A-Za-z_][\w.]*)\s*=\s*"((?:[^"\\]|\\.)*)"/g)) {
      const field = match[1] ?? ""
      if (["index", "sourcetype", "earliest", "latest"].includes(field.toLowerCase())) continue
      draft.narrowed.push({ field, value: (match[2] ?? "").replace(/\\(.)/g, "$1") })
    }
  }
}

export function verdictWord(run: HuntRunRecord): string | undefined {
  if (run.state === "cancelled") return "cancelled"
  if (run.state === "failed" || run.state === "denied") return "failed"
  const word = /^([\w-]+)/.exec(run.status)?.[1]
  return word !== undefined && ["supported", "refuted", "inconclusive", "insufficient-environment"].includes(word)
    ? word
    : undefined
}

function approvalText(approval: HuntApprovalRequest): string {
  if (approval.decision === undefined) return approval.status
  const how = approval.decision.automatic === true ? "accepted by the approval mode" : approval.decision.kind
  return `${approval.status} — ${how}, ${approval.decision.operatorId}`
}

function stageName(word: string | undefined): string | undefined {
  if (word === undefined) return undefined
  return word === "aggregation" ? "aggregate" : word === "discovery" ? "metadata" : word
}

function statusName(status: string | undefined): string {
  if (status === undefined) return "ok"
  if (status === "rewritten") return "ok"
  if (status === "not-run") return "denied"
  return status
}

function duration(seconds: number): string {
  if (seconds % 86_400 === 0) return `${seconds / 86_400} d`
  if (seconds % 3_600 === 0) return `${seconds / 3_600} h`
  if (seconds % 60 === 0) return `${seconds / 60} min`
  return `${seconds} s`
}

function facts(entries: readonly (readonly [string, string | undefined])[]): HuntGraphFact[] {
  return entries.flatMap(([name, value]) => (value === undefined || value === "" ? [] : [{ name, value }]))
}

function list(values: readonly string[]): string | undefined {
  return values.length === 0 ? undefined : values.join(", ")
}

function clip(value: string): string {
  return value.length <= MAX_LABEL ? value : `${value.slice(0, MAX_LABEL - 1)}…`
}

function add(values: string[], value: string): void {
  if (!values.includes(value)) values.push(value)
}

function record(value: JsonValue | undefined): Readonly<Record<string, JsonValue>> {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value : {}
}

function text(value: JsonValue | undefined): string | undefined {
  return typeof value === "string" && value !== "" ? value : undefined
}

function number(value: JsonValue | undefined): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined
}

function numberIn(line: string | undefined, pattern: RegExp): number | undefined {
  const match = pattern.exec(line ?? "")?.[1]
  return match === undefined ? undefined : Number(match)
}

function strings(value: JsonValue | undefined): string[] {
  return Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === "string" && entry !== "") : []
}

function pairs(value: JsonValue | undefined): { field: string; value: string }[] {
  if (!Array.isArray(value)) return []
  return value.flatMap((entry) => {
    const pair = record(entry)
    const field = text(pair["field"])
    const entityValue = text(pair["value"])
    return field === undefined || entityValue === undefined ? [] : [{ field, value: entityValue }]
  })
}
