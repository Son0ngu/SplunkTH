/**
 * A hunt as a file a person can keep: a readable report, a structured record,
 * or a workbook.
 *
 * Everything here is read from the durable run record, its events and the hunt
 * graph built from them. Nothing is searched again and nothing is derived that
 * the console does not already show. What a cap left out is said in the export.
 */

import type { HuntGraph, HuntGraphNode, HuntGraphNodeKind } from "../threat-hunting/runtime/hunt-graph.ts"
import { verdictWord } from "../threat-hunting/runtime/hunt-graph.ts"
import type { HuntLedger, LedgerEntry } from "../threat-hunting/autonomy/hunt-ledger.ts"
import { findingsOf, type HuntFinding, type HuntSummary } from "../threat-hunting/autonomy/hunt-summary.ts"
import { investigationsOf } from "../threat-hunting/runtime/ledger-view.ts"
import { summaryOf } from "../threat-hunting/runtime/run-summary.ts"
import { findingDecisionOf, type HuntEvent, type HuntRunRecord } from "../threat-hunting/runtime/types.ts"
import type { JsonValue } from "../types/json.ts"
import { writeXlsx, type XlsxCell } from "./xlsx.ts"

export const HUNT_EXPORT_FORMATS = ["txt", "json", "xlsx"] as const
export type HuntExportFormat = (typeof HUNT_EXPORT_FORMATS)[number]

export function isHuntExportFormat(value: string): value is HuntExportFormat {
  return (HUNT_EXPORT_FORMATS as readonly string[]).includes(value)
}

export interface HuntExportInput {
  readonly run: HuntRunRecord
  readonly events: readonly HuntEvent[]
  readonly graph: HuntGraph
  /** The investigation ledger the hunt wrote when it ended; absent for a run that kept none. */
  readonly ledger?: HuntLedger
  /** ISO 8601, from the caller's clock. */
  readonly exportedAt: string
}

export interface HuntExportFile {
  readonly filename: string
  readonly contentType: string
  readonly body: Buffer
}

const CONTENT_TYPES: Readonly<Record<HuntExportFormat, string>> = {
  txt: "text/plain; charset=utf-8",
  json: "application/json; charset=utf-8",
  xlsx: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
}

type Table = readonly (readonly XlsxCell[])[]

export function exportHunt(input: HuntExportInput, format: HuntExportFormat): HuntExportFile {
  const body =
    format === "json"
      ? Buffer.from(`${JSON.stringify(record(input), null, 2)}\n`, "utf8")
      : format === "txt"
        ? Buffer.from(report(input), "utf8")
        : writeXlsx([
            { name: "Summary", rows: summaryTable(input) },
            ...findingSheets(input),
            { name: "Trace", rows: traceTable(input.events) },
            { name: "Queries", rows: nodeTable(input.graph, "query") },
            { name: "Findings", rows: nodeTable(input.graph, "analysis") },
            { name: "Entities", rows: nodeTable(input.graph, "entity") },
            ...(input.ledger === undefined ? [] : [{ name: "Ledger", rows: ledgerTable(input.ledger, input.events) }]),
          ])
  return {
    // The run id is a file name of ours already; anything else in it is replaced, never trusted.
    filename: `splunkth-hunt-${input.run.runId.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 120)}.${format}`,
    contentType: CONTENT_TYPES[format],
    body,
  }
}

/** One line per event: the trace line it carried, or its type and payload. */
function traceLine(event: HuntEvent): string {
  const payload = event.payload
  if (payload !== null && typeof payload === "object" && !Array.isArray(payload) && typeof payload["line"] === "string") {
    return payload["line"]
  }
  return `${event.type} ${JSON.stringify(payload)}`
}

function nodesOf(graph: HuntGraph, kind: HuntGraphNodeKind): readonly HuntGraphNode[] {
  return graph.nodes.filter((node) => node.kind === kind)
}

function summaryPairs(input: HuntExportInput): readonly (readonly [string, string])[] {
  const { run, graph } = input
  const pairs: [string, string | undefined][] = [
    ["Run ID", run.runId],
    ["Threat ID", run.threat.id],
    ["Title", run.threat.title],
    ["Kind", run.threat.kind],
    ["Brief", run.threat.text],
    ["Planner", run.planner],
    ["Started by", run.startedBy],
    ["Approval mode", run.approvalMode ?? "manual"],
    ["State", run.state],
    ["Verdict", verdictWord(run)],
    ["Status", run.status],
    ["Started", run.startedAt],
    ["Completed", run.completedAt],
    ["Proposal", run.proposal],
    ["Queries", String(nodesOf(graph, "query").length)],
    ["Findings", String(nodesOf(graph, "analysis").length)],
    ["Entities", String(nodesOf(graph, "entity").length)],
    ["Entities left out by the graph's size cap", String(graph.hidden.entities)],
    ["Events", String(input.events.length)],
    ...statisticsPairs(summaryOf(input.events)),
    ["Exported", input.exportedAt],
  ]
  return pairs.filter((pair): pair is [string, string] => pair[1] !== undefined)
}

/** What the hunt's own summary counted. Empty for a run from before summaries existed. */
function statisticsPairs(summary: HuntSummary | undefined): [string, string | undefined][] {
  if (summary === undefined) return []
  const s = summary.statistics
  return [
    ["Verdict detail", summary.verdict.detail],
    ["Analyzer reason", summary.verdict.analyzerReason],
    ["Aggregate searches", String(s.searches.aggregate)],
    ["Raw-event searches", String(s.searches.evidence)],
    ["Time-profile searches", String(s.searches.timeProfile)],
    ["Sample reads", String(s.searches.samples ?? 0)],
    ["Failed searches", String(s.searches.failed)],
    ["Searches not run", String(s.searches.notRun)],
    ["Events counted", String(s.eventsCounted)],
    ["Raw events read", String(s.rawEventsRead)],
    ["Sources searched", s.sources.join(", ")],
    ["Period covered", s.covered === undefined ? undefined : `${s.covered.earliest} .. ${s.covered.latest}`],
    ["Planner turns", String(s.plannerTurns)],
    ["Planner replies refused", String(s.refusedActions)],
    ["Planner calls without an answer", String(s.plannerFailures)],
    ...summary.open.map((open, index): [string, string] => [`Not established ${index + 1}`, open]),
  ]
}

/** Which kind of finding it is, in the words the console uses. */
function findingKind(finding: HuntFinding): string {
  return finding.carriedByEvidence
    ? "carried by the evidence rules"
    : "the planner's judgement of the measurements; a person decides"
}

function findingPairs(finding: HuntFinding, run: HuntRunRecord, count: number): readonly (readonly [string, string])[] {
  const decided = findingDecisionOf(run, finding.entityId, count)
  const pairs: [string, string | undefined][] = [
    ["Entity", finding.entityId],
    ["Field", finding.field],
    ["Value", finding.value],
    ["Proposed conclusion", finding.conclusion],
    ["Kind", findingKind(finding)],
    ["Planner's statement", finding.statement],
    ["Analyst decision", decided?.decision ?? "not decided"],
    ["Decided by", decided?.decidedBy],
    ["Decided at", decided?.decidedAt],
    ["Analyst note", decided?.note],
  ]
  return pairs.filter((pair): pair is [string, string] => pair[1] !== undefined)
}

const MEASUREMENT_HEADERS = ["Entity", "Search", "Source", "Question", "From", "To", "Value", "Ratio to median", "Population", "Share of total"] as const

function measurementRows(finding: HuntFinding): Table {
  return finding.measurements.map((measurement) => [
    finding.entityId,
    measurement.searchId,
    measurement.source,
    measurement.question,
    measurement.window.earliest,
    measurement.window.latest,
    measurement.value,
    measurement.ratioToMedian ?? "",
    measurement.population ?? "",
    measurement.shareOfTotal ?? "",
  ])
}

function findingSheets(input: HuntExportInput): readonly { name: string; rows: Table }[] {
  const summary = summaryOf(input.events)
  const findings = summary === undefined ? [] : findingsOf(summary)
  if (findings.length === 0) return []
  return [
    { name: "Finding", rows: [["Field", "Value"], ...findings.flatMap((finding, index) => [...(index === 0 ? [] : [["", ""]]), ...findingPairs(finding, input.run, findings.length)])] },
    { name: "Measurements", rows: [[...MEASUREMENT_HEADERS], ...findings.flatMap(measurementRows)] },
  ]
}

function summaryTable(input: HuntExportInput): Table {
  return [["Field", "Value"], ...summaryPairs(input)]
}

function traceTable(events: readonly HuntEvent[]): Table {
  return [["Sequence", "Time", "Type", "Line"], ...events.map((event) => [event.sequence, event.at, event.type, traceLine(event)])]
}

/** The most ledger lines the readable report prints; the workbook and the record carry them all. */
const REPORT_LEDGER_LINES = 50

/** What the hunt itself did to a ledger entity: the searches it aimed at it. */
function ledgerSteps(entry: LedgerEntry): string {
  return entry.steps.map((step) => `${step.searchId} ${step.step}`).join(", ")
}

/** Every entity the hunt measured or aimed a search at, as it stood when the hunt ended, with the investigations ordered since. */
function ledgerTable(ledger: HuntLedger, events: readonly HuntEvent[]): Table {
  const ordered = investigationsOf(events)
  return [
    ["Field", "Value", "Events", "Times the median", "Share of total", "Ranked among", "Search", "Source", "Stands out on", "Searches aimed at it", "Label in the hunt", "Investigations ordered since"],
    ...ledger.entries.map((entry) => [
      entry.field,
      entry.value,
      entry.count,
      entry.ratioToMedian ?? "",
      entry.shareOfTotal ?? "",
      entry.population ?? "",
      entry.searchId ?? "",
      entry.source ?? "",
      entry.outlierOn.join(", "),
      ledgerSteps(entry),
      entry.label ?? "",
      (ordered.get(entry.entityId) ?? []).map((one) => `${one.at} by ${one.by}`).join("; "),
    ]),
    ...(ledger.omitted === 0 ? [] : [[`${ledger.omitted} more entities were left out of the ledger past its size cap`]]),
  ]
}

/** The strongest ledger entities as report lines, and how many more the other formats carry. */
function ledgerLines(ledger: HuntLedger): string[] {
  const rest = ledger.entries.length - REPORT_LEDGER_LINES + ledger.omitted
  return [
    ...ledger.entries.slice(0, REPORT_LEDGER_LINES).map(
      (entry) =>
        `- ${entry.field}=${entry.value}: ${entry.count} events` +
        (entry.ratioToMedian === undefined ? "" : `, ${entry.ratioToMedian} times the median across ${entry.population ?? "?"} entities`) +
        (entry.searchId === undefined ? "" : ` (${entry.searchId} on ${entry.source ?? "?"})`) +
        (entry.steps.length === 0 ? "" : `; the hunt aimed ${ledgerSteps(entry)} at it`) +
        (entry.label === undefined ? "" : `; label: ${entry.label}`),
    ),
    ...(rest > 0 ? [`(${rest} more entities ranked behind these: the xlsx and json exports carry the ledger in full${ledger.omitted === 0 ? "" : `, less the ${ledger.omitted} the hunt left out past its size cap`})`] : []),
  ]
}

/** Nodes of one kind as rows; a column per fact name, in the order the names first appear. */
function nodeTable(graph: HuntGraph, kind: HuntGraphNodeKind): Table {
  const nodes = nodesOf(graph, kind)
  const names = [...new Set(nodes.flatMap((node) => node.facts.map((fact) => fact.name)))]
  const withCode = nodes.some((node) => node.code !== undefined)
  return [
    ["Label", "State", ...names, ...(withCode ? ["SPL"] : [])],
    ...nodes.map((node) => [
      node.label,
      node.state,
      ...names.map((name) => node.facts.find((fact) => fact.name === name)?.value ?? ""),
      ...(withCode ? [node.code ?? ""] : []),
    ]),
  ]
}

function nodeRecords(graph: HuntGraph, kind: HuntGraphNodeKind): readonly Readonly<Record<string, string>>[] {
  return nodesOf(graph, kind).map((node) => ({
    label: node.label,
    state: node.state,
    ...Object.fromEntries(node.facts.map((fact) => [fact.name, fact.value])),
    ...(node.code === undefined ? {} : { spl: node.code }),
  }))
}

function record(input: HuntExportInput): unknown {
  const { run, graph, events } = input
  return {
    format: "splunkth-hunt-export",
    version: 1,
    exportedAt: input.exportedAt,
    run: {
      runId: run.runId,
      threat: run.threat,
      planner: run.planner,
      startedBy: run.startedBy,
      approvalMode: run.approvalMode ?? "manual",
      state: run.state,
      status: run.status,
      ...(verdictWord(run) === undefined ? {} : { verdict: verdictWord(run) }),
      startedAt: run.startedAt,
      ...(run.completedAt === undefined ? {} : { completedAt: run.completedAt }),
      ...(run.proposal === undefined ? {} : { proposal: run.proposal }),
    },
    ...(summaryOf(events) === undefined ? {} : { summary: summaryOf(events) }),
    ...findingDecisionsJson(run, summaryOf(events)),
    trace: events.map((event) => ({ sequence: event.sequence, at: event.at, type: event.type, line: traceLine(event) })),
    hypotheses: nodeRecords(graph, "hypothesis"),
    telemetry: nodeRecords(graph, "telemetry"),
    queries: nodeRecords(graph, "query"),
    findings: nodeRecords(graph, "analysis"),
    entities: nodeRecords(graph, "entity"),
    entitiesLeftOut: graph.hidden.entities,
    ...(input.ledger === undefined ? {} : { ledger: input.ledger }),
  }
}

function report(input: HuntExportInput): string {
  const { graph, events } = input
  const section = (title: string, lines: readonly string[]): string[] => ["", title, "=".repeat(title.length), ...(lines.length === 0 ? ["(none)"] : lines)]
  const block = (kind: HuntGraphNodeKind): string[] =>
    nodesOf(graph, kind).flatMap((node) => [
      `- ${node.label} [${node.state}]`,
      ...node.facts.map((fact) => `    ${fact.name}: ${fact.value}`),
      ...(node.code === undefined ? [] : [`    SPL: ${node.code}`]),
    ])
  const summary = summaryOf(events)
  const findings = summary === undefined ? [] : findingsOf(summary)
  return [
    "SplunkTH hunt export",
    ...section("Summary", summaryPairs(input).map(([name, value]) => `${name}: ${value}`)),
    ...findings.flatMap((finding, index) => [
          ...section(findings.length === 1 ? "Finding" : `Finding ${index + 1} of ${findings.length}`, findingPairs(finding, input.run, findings.length).map(([name, value]) => `${name}: ${value}`)),
          ...section(
            "Measurements",
            finding.measurements.map(
              (measurement) =>
                `- ${measurement.searchId}: ${measurement.value} in ${measurement.question} on ${measurement.source} ` +
                `(${measurement.window.earliest} .. ${measurement.window.latest})` +
                (measurement.ratioToMedian === undefined ? "" : `, ${measurement.ratioToMedian} times the median across ${measurement.population ?? "?"} entities`),
            ),
          ),
        ]),
    ...section("Findings", block("analysis")),
    ...section("Queries", block("query")),
    ...section("Entities", block("entity")),
    ...(input.ledger === undefined ? [] : section("Investigation ledger", ledgerLines(input.ledger))),
    ...section("Trace", events.map((event) => `${String(event.sequence).padStart(4)}  ${event.at}  ${traceLine(event)}`)),
    "",
  ].join("\n")
}

/** Every finding's recorded answer, by entity id; absent when none was decided. */
function findingDecisionsJson(run: HuntRunRecord, summary: HuntSummary | undefined): { findingDecisions?: Record<string, JsonValue> } {
  const findings = summary === undefined ? [] : findingsOf(summary)
  const decided: Record<string, JsonValue> = {}
  for (const finding of findings) {
    const answer = findingDecisionOf(run, finding.entityId, findings.length)
    if (answer !== undefined) decided[finding.entityId] = answer as unknown as JsonValue
  }
  return Object.keys(decided).length === 0 ? {} : { findingDecisions: decided }
}
