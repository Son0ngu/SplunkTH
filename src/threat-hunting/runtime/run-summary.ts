/**
 * The summary a finished hunt wrote on its trace, read back from the events.
 *
 * `hunt-run.ts` puts the `HuntSummary` on the first `summary` line as trace
 * data; the job service stores it on a `run.summarized` event. A run from
 * before summaries existed has no such event, and that is reported as absent.
 */

import type { RoutineCheck } from "../analysis/recurrence.ts"
import type { HuntSummary } from "../autonomy/hunt-summary.ts"
import type { HuntEvent } from "./types.ts"

export function summaryOf(events: readonly HuntEvent[]): HuntSummary | undefined {
  for (let index = events.length - 1; index >= 0; index -= 1) {
    const payload = events[index]?.payload
    if (payload === null || typeof payload !== "object" || Array.isArray(payload)) continue
    const summary = payload["kind"] === "summary" ? payload["summary"] : undefined
    // The shape was written by this codebase; the checks keep a damaged event from reaching a view.
    if (summary !== null && typeof summary === "object" && !Array.isArray(summary) && "statistics" in summary && "traced" in summary) {
      return withRoutineChecks(summary as unknown as HuntSummary, events.slice(index + 1))
    }
  }
  return undefined
}

/** Routine checks an analyst ordered after the summary was written; a later check of an entity replaces an earlier one. */
function withRoutineChecks(summary: HuntSummary, later: readonly HuntEvent[]): HuntSummary {
  const checks = later
    .filter((event) => event.type === "routine.checked")
    .map((event) => (event.payload as { check?: RoutineCheck } | null)?.check)
    .filter((check): check is RoutineCheck => check !== undefined && check !== null && typeof check.entityId === "string")
  if (checks.length === 0) return summary
  const byEntity = new Map((summary.traced.routine ?? []).map((check) => [check.entityId, check]))
  for (const check of checks) byEntity.set(check.entityId, check)
  return { ...summary, traced: { ...summary.traced, routine: [...byEntity.values()] } }
}

const VERDICT_LINE = /^verdict\s+(\S+) \(([^)]*)\) — (.*)$/
const SPL_LINE = /^mcp-spl\s+(\S+) — (.*)$/
const RESULT_LINE = /^mcp-result\s+(\S+) — status=(\S+)(?: events=(\d+))?(?: rows=(\d+))?/
const QUERY_LINE = /^mcp-query\s+(\S+) — \S+ guard=(\S+) status=(\S+)/
const ACTION_LINE = /^action\s+turn (\d+): (.+?) — ([a-z-]+)[;]? ?/
const ANALYSIS_LINE = /^analysis\s+(\S+) — (\S+) confidence=(\d+)%; (.*)$/

/**
 * A summary for a run that never wrote one, read back from its trace lines.
 *
 * Runs recorded before summaries existed still say, line by line, which
 * searches ran, what each returned and what the analyzer made of the raw
 * events. This counts those lines. It reports nothing the trace does not
 * state, and returns nothing for a run that has not reached a verdict.
 */
export function summaryFromTrace(lines: readonly string[]): HuntSummary | undefined {
  const verdict = lines.map((line) => VERDICT_LINE.exec(line)).find((match) => match !== null)
  if (verdict === undefined || verdict === null) return undefined

  const searches = new Map<string, { spl: string; status: string; events?: number; rows?: number }>()
  const evidence: HuntSummary["traced"]["evidence"][number][] = []
  let turns = 0
  let refused = 0
  let unanswered = 0
  for (const line of lines) {
    const spl = SPL_LINE.exec(line)
    if (spl !== null) {
      searches.set(spl[1]!, { ...searches.get(spl[1]!), spl: spl[2]!, status: searches.get(spl[1]!)?.status ?? "pending" })
      continue
    }
    const query = QUERY_LINE.exec(line)
    if (query !== null) {
      const known = searches.get(query[1]!)
      if (known !== undefined && query[2] === "DENY") known.status = "not-run"
      continue
    }
    const result = RESULT_LINE.exec(line)
    if (result !== null) {
      const known = searches.get(result[1]!)
      if (known === undefined) continue
      known.status = result[2]!
      if (result[3] !== undefined) known.events = Number(result[3])
      if (result[4] !== undefined) known.rows = Number(result[4])
      continue
    }
    const action = ACTION_LINE.exec(line)
    if (action !== null) {
      turns = Math.max(turns, Number(action[1]))
      if (action[2] === "(planner call)") unanswered += 1
      else if (action[3] === "refused" || action[3] === "budget-refused") refused += 1
      continue
    }
    const analysis = ANALYSIS_LINE.exec(line)
    if (analysis !== null) {
      evidence.push({ id: analysis[1]!, stance: analysis[2]!, confidence: Number(analysis[3]) / 100, finding: analysis[4]! })
    }
  }

  const iso = (epoch: string | undefined): string | undefined =>
    epoch === undefined ? undefined : new Date(Number(epoch) * 1000).toISOString()
  const all = [...searches].map(([id, search]) => {
    const kind = /^\| tstats\b/.test(search.spl) ? "timeProfile" : /\| head \d+\s*$/.test(search.spl) ? "evidence" : "aggregate"
    const pipe = search.spl.indexOf(" | ")
    return {
      id,
      kind,
      source: `${/\bindex=(\S+)/.exec(search.spl)?.[1] ?? ""}/${/\bsourcetype=(\S+)/.exec(search.spl)?.[1] ?? ""}`,
      // The search as its trace line states it: what follows the first pipe.
      question: kind === "timeProfile" ? "events per period" : pipe < 0 ? search.spl : search.spl.slice(pipe + 3),
      earliest: iso(/\bearliest=(\d+)/.exec(search.spl)?.[1]),
      latest: iso(/\blatest=(\d+)/.exec(search.spl)?.[1]),
      ...search,
    }
  })
  const ran = all.filter((search) => search.status === "ok" || search.status === "rewritten")
  const planned = all.filter((search) => search.kind !== "timeProfile")
  const instants = ran.flatMap((search) => [search.earliest, search.latest]).filter((instant): instant is string => instant !== undefined).sort()
  const sum = (kind: string, field: "events" | "rows"): number =>
    ran.filter((search) => search.kind === kind).reduce((total, search) => total + (search[field] ?? 0), 0)

  return {
    basis: "trace",
    verdict: { status: verdict[1]!, termination: verdict[2]!, detail: verdict[3]! },
    statistics: {
      plannerTurns: turns,
      refusedActions: refused,
      plannerFailures: unanswered,
      searches: {
        timeProfile: all.filter((search) => search.kind === "timeProfile").length,
        aggregate: ran.filter((search) => search.kind === "aggregate").length,
        evidence: ran.filter((search) => search.kind === "evidence").length,
        failed: all.filter((search) => search.status === "error").length,
        notRun: all.filter((search) => search.status === "not-run").length,
      },
      eventsCounted: sum("aggregate", "events"),
      rawEventsRead: sum("evidence", "rows"),
      sources: [...new Set(ran.map((search) => search.source))].sort(),
      ...(instants.length === 0 ? {} : { covered: { earliest: instants[0]!, latest: instants.at(-1)! } }),
    },
    traced: {
      peaks: [],
      searches: planned.map((search, index) => ({
        id: `s${index + 1}`,
        kind: search.kind === "evidence" ? ("evidence" as const) : ("aggregate" as const),
        source: search.source,
        question: search.question,
        window: { earliest: search.earliest ?? "", latest: search.latest ?? "" },
        status: search.status,
        ...(search.events === undefined ? {} : { events: search.events }),
        ...(search.rows === undefined ? {} : { rows: search.rows }),
      })),
      observations: [],
      entities: [],
      evidence,
    },
    open: [],
  }
}
