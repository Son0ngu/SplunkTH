/**
 * What a hunt did and found, as data a person can read at a glance.
 *
 * The verdict is one word. This is everything behind it: how much was
 * searched, where and when, what each search measured, which entities stood
 * out, what the raw events showed, what was left open, and (when the planner
 * named one) the finding it proposes about a single entity.
 *
 * Every number here is read from a record the hunt already wrote (the query
 * ledger, what each aggregate surfaced, the observations, the evidence
 * ledger). The planner supplies no number: for a proposed finding it names an
 * entity and the searches that measured it, and the measurements are rendered
 * from those searches' own results.
 *
 * The object is JSON: it travels on a trace line and into exports unchanged.
 */

import type { EvidenceLedgerEntry, MeasuredObservation, ObservedEntity } from "../types/evidence.ts"
import type { HuntLesson } from "../analysis/hunt-lessons.ts"
import type { QueryRecord } from "../types/query.ts"
import { seedCoverageOf, type SeedCoverage } from "../analysis/lab-coverage.ts"
import { populationFilter } from "../analysis/observations.ts"
import type { HuntConclusion } from "./actions.ts"

/** One search the planner asked for, under the short id the planner cites. */
export interface HuntSearchSummary {
  /** `s1`, `s2`, … in the order the searches ran. System time-profile searches have no id. */
  id: string
  kind: "aggregate" | "evidence"
  /** The telemetry it read, as `index/sourcetype`. */
  source: string
  /** What it asked, in words: `count by c_ip within uri_path="/x"`. */
  question: string
  /** The same with every value left out: `count by c_ip, narrowed to a value of uri_path`. Absent on a summary rebuilt from an older run's trace. */
  shape?: string
  window: { earliest: string; latest: string }
  status: string
  /** Events the search matched, when it completed. */
  events?: number
  /** Rows (aggregate) or raw events (evidence) it returned. */
  rows?: number
}

/** One measurement of one entity, read from one search's result. */
export interface HuntMeasurement {
  searchId: string
  source: string
  question: string
  /** The question with every value left out; absent on a summary written before shapes were kept. */
  shape?: string
  window: { earliest: string; latest: string }
  /** The entity's own number in that search: its count, its distinct count, or the raw events read. */
  value: number
  /** Present when the search ranked the entity among peers. */
  ratioToMedian?: number
  population?: number
  shareOfTotal?: number
}

/** The planner's proposed conclusion about one entity. A person decides on it. */
export interface HuntFinding {
  entityId: string
  field: string
  value: string
  /** What the planner proposed. */
  conclusion: HuntConclusion
  /**
   * True when the evidence rules themselves support the hypothesis on this
   * entity. False means the finding rests on the planner's judgement of the
   * measurements below and nothing else.
   */
  carriedByEvidence: boolean
  /** The planner's own sentence. Words, not measurement. */
  statement: string
  measurements: readonly HuntMeasurement[]
}

export interface HuntSummary {
  /**
   * `"trace"` when the summary was rebuilt from a finished run's trace lines,
   * because the run predates summaries. It then holds what the trace states
   * (searches, counts, evidence readings) and nothing the trace does not:
   * no measurements, no entities, no finding.
   */
  basis?: "trace"
  verdict: {
    status: string
    termination: string
    detail: string
    /** Why the analyzer said what it last said. */
    analyzerReason?: string
  }
  /** Before findings were a list: the one finding a run proposed. Read through `findingsOf`. */
  finding?: HuntFinding
  /** Every entity the planner named in its conclusion, each a finding a person decides on. */
  findings?: readonly HuntFinding[]
  statistics: {
    plannerTurns: number
    /** Planner replies that were refused (malformed, not allowed, not justified). */
    refusedActions: number
    /** Planner calls that returned no action (provider error, timeout). */
    plannerFailures: number
    /** `samples`: the short reads of the latest matching events taken before an aggregate or a time profile. */
    /** `baselines`: the searches of the window before that a rare aggregate compared against. */
    searches: { timeProfile: number; samples?: number; baselines?: number; aggregate: number; evidence: number; failed: number; notRun: number }
    /** Events matched by the aggregate searches, summed. The same event can be counted by several searches. */
    eventsCounted: number
    rawEventsRead: number
    /** Every telemetry source a search read. */
    sources: readonly string[]
    /** The earliest and latest instants any search covered. */
    covered?: { earliest: string; latest: string }
  }
  traced: {
    /** The hunt plan: each question the brief was restated as, and the searches that answered it. */
    questions?: readonly { id: string; text: string; searches: readonly string[] }[]
    /** Entities set aside as known benign, or checked for a daily routine on an analyst's order, and what was found. */
    routine?: readonly import("../analysis/recurrence.ts").RoutineCheck[]
    /** Lessons from earlier hunts of the same kind of brief, shown to the planner as hints. */
    lessons?: readonly HuntLesson[]
    /** What describe aggregates returned: per field, how many values and which lead. */
    profiles?: readonly { of: string; source: string; fields: readonly { field: string; distinct: number; top: readonly string[] }[] }[]
    /** Periods far busier than the median period, and whether a population search looked there. */
    peaks: readonly { source: string; start: string; count: number; ratioToMedian: number; covered: boolean }[]
    searches: readonly HuntSearchSummary[]
    /** What the searches measured about entities: outliers and links. */
    observations: readonly {
      entityId: string
      dimension: string
      ratioToMedian?: number
      population?: number
      measuredField?: string
      within?: string
      linkedTo?: string
      events?: number
    }[]
    /**
     * Entities measured as outliers on a dimension the brief claims, strongest
     * first, whether or not the planner named them: code's list, not the
     * planner's. A lead for a person, never a verdict.
     */
    suspects?: readonly { entityId: string; dimensions: readonly string[]; ratioToMedian: number; named: boolean; /** An analyst's label is on it: listed, not investigated by the hunt itself. */ whitelisted?: true }[]
    /**
     * The entities that stood out most, heaviest ratio first, with the source
     * and window of the search that ranked them: where a routine check reads.
     */
    entities: readonly {
      entityId: string
      count: number
      ratioToMedian?: number
      shareOfTotal?: number
      /** The filter those numbers were measured inside; absent when among every entity of the field. */
      within?: string
      source?: string
      window?: { earliest: string; latest: string }
      /** What earlier hunts knew about it, when anything. */
      history?: string
    }[]
    /** What the analyzer made of each raw-event read. */
    evidence: readonly { id: string; stance: string; confidence: number; finding: string }[]
  }
  /** What the hunt did not establish. */
  open: readonly string[]
  /** For a hunt started from seeds: which were followed by a search, and what that search saw. */
  seedCoverage?: readonly SeedCoverage[]
}

const MAX_SUMMARY_ENTITIES = 12
/** Of those, how many are kept for entities measured only inside a filter. */
const MAX_SUMMARY_ENTITIES_INSIDE = 4
/** A trace shows the strongest measurements; the data carries every one. */
const MAX_SUMMARY_LINES = 8

/** `s<n>` ids for the planner's searches, in ledger order. Time-profile searches are the system's and get none. */
export function searchIds(records: readonly QueryRecord[]): ReadonlyMap<string, string> {
  const ids = new Map<string, string>()
  for (const record of records) {
    if (record.stage === "DISCOVERY") continue
    ids.set(record.id, `s${ids.size + 1}`)
  }
  return ids
}

/**
 * The strongest of a list of entities measured two ways: among every peer of
 * their field, and inside a filter. Those measured among every peer come
 * first. Each kind keeps room for itself, so an estate's outliers and a
 * drill-down's do not crowd each other out of a short list; a kind with fewer
 * entries leaves its room to the other.
 */
export function strongestOfEachKind<T extends { readonly within?: string; readonly count: number; readonly ratioToMedian?: number }>(all: readonly T[], most: number, insideMost: number): T[] {
  const strongest = (inside: boolean): T[] =>
    all.filter((entry) => (entry.within !== undefined) === inside).sort((left, right) => (right.ratioToMedian ?? -1) - (left.ratioToMedian ?? -1) || right.count - left.count)
  const whole = strongest(false)
  const inside = strongest(true)
  const insideShare = Math.min(inside.length, Math.max(insideMost, most - whole.length))
  return [...whole.slice(0, most - insideShare), ...inside.slice(0, insideShare)]
}

/** What a search asked, in words built from its intent. */
export function searchQuestion(record: QueryRecord): string {
  const within = populationFilter(record.intent)
  return asked(record, within === "" ? "" : ` within ${within}`)
}

/**
 * What a search asked with every value left out: the measure, the grouping and
 * the fields it was narrowed on. A lesson is made of these, so it says how a
 * finding was reached and never which entity it was.
 */
export function searchShape(record: QueryRecord): string {
  const intent = record.intent
  const fields = (items: readonly string[]): string => [...new Set(items)].join(", ")
  const narrowed = fields([...(intent.entities ?? []).map((entity) => entity.field), ...(intent.terms ?? []).map((term) => term.origin)])
  const without = fields((intent.exclude ?? []).map((entity) => entity.field))
  return asked(record, `${narrowed === "" ? "" : `, narrowed to a value of ${narrowed}`}${without === "" ? "" : `, leaving out a leading ${without}`}`)
}

function asked(record: QueryRecord, scope: string): string {
  const intent = record.intent
  if (record.stage !== "AGGREGATION") return `raw events${scope}`
  const by = intent.groupBy.length === 0 ? "" : ` by ${intent.groupBy.join(", ")}`
  const shape = intent.aggregate
  if (shape?.kind === "describe") return `every field${scope}`
  const measure =
    shape?.kind === "distinct"
      ? `distinct ${shape.field}`
      : shape?.kind === "max-length"
        ? `longest ${shape.field}`
        : shape?.kind === "profile"
          ? `count, distinct ${shape.fields.join(", distinct ")}, first and last seen`
          : "count"
  return `${measure}${by}${scope}`
}

export function searchSummary(record: QueryRecord, id: string): HuntSearchSummary {
  return {
    id,
    kind: record.stage === "AGGREGATION" ? "aggregate" : "evidence",
    source: `${record.intent.indexes[0] ?? ""}/${record.intent.sourcetypes?.[0] ?? ""}`,
    question: searchQuestion(record),
    shape: searchShape(record),
    window: { earliest: record.window.earliest, latest: record.window.latest },
    status: record.executionStatus,
    ...(record.resultSummary === undefined
      ? {}
      : { events: record.resultSummary.totalEvents, rows: record.resultSummary.returnedRows }),
  }
}

/**
 * Whether a search was about this entity alone: narrowed to it, or followed
 * its value. Values of one field, and literals of one origin, are
 * alternatives in a search: narrowed to several, its events are those of any
 * of them, and it measured none of them alone.
 */
function searchedFor(record: QueryRecord, entity: { field: string; value: string }): boolean {
  const alone = (values: readonly string[]): boolean => values.length > 0 && values.every((value) => value === entity.value)
  return (
    alone((record.intent.entities ?? []).filter((own) => own.field === entity.field).map((own) => own.value)) ||
    alone((record.intent.terms ?? []).filter((term) => term.origin === entity.field).map((term) => term.value))
  )
}

/**
 * The searches that measured an entity, with the entity's own number in each.
 *
 * An aggregate measured it when its result has a row for it. Any search
 * measured it when it was narrowed to the entity or followed its value: the
 * number is then the events that search matched.
 */
export function measurementsOf(
  entity: { field: string; value: string },
  records: readonly QueryRecord[],
  surfaced: readonly { readonly queryId: string; readonly entities: readonly ObservedEntity[] }[],
): HuntMeasurement[] {
  const ids = searchIds(records)
  const measurements: HuntMeasurement[] = []
  for (const record of records) {
    const id = ids.get(record.id)
    if (id === undefined || (record.executionStatus !== "ok" && record.executionStatus !== "rewritten")) continue
    const row = surfaced
      .find((entry) => entry.queryId === record.id)
      ?.entities.find((own) => own.field === entity.field && own.value === entity.value)
    const about = searchedFor(record, entity)
    if (row === undefined && !about) continue
    const summary = searchSummary(record, id)
    const events = record.resultSummary?.totalEvents ?? 0
    // Read for the entity and empty, the search measured nothing about it.
    if (row === undefined && events <= 0) continue
    measurements.push({
      searchId: id,
      source: summary.source,
      question: summary.question,
      ...(summary.shape === undefined ? {} : { shape: summary.shape }),
      window: summary.window,
      value: row?.count ?? (record.stage === "AGGREGATION" ? events : (record.resultSummary?.returnedRows ?? events)),
      ...(row?.standing?.ratioToMedian === undefined ? {} : { ratioToMedian: row.standing.ratioToMedian }),
      ...(row?.standing === undefined
        ? {}
        : { population: row.standing.distinctValues, shareOfTotal: row.standing.shareOfTotal }),
    })
  }
  return measurements
}

export function buildHuntSummary(input: {
  verdict: HuntSummary["verdict"]
  findings?: readonly HuntFinding[]
  /** The dimensions the brief claims (volume, breadth, …): the measures a suspect stands out on. */
  claimed?: readonly string[]
  plannerTurns: number
  refusedActions: number
  plannerFailures: number
  records: readonly QueryRecord[]
  surfaced: readonly { readonly queryId: string; readonly entities: readonly ObservedEntity[] }[]
  observations: readonly MeasuredObservation[]
  evidence: readonly EvidenceLedgerEntry[]
  peaks: HuntSummary["traced"]["peaks"]
  questions?: NonNullable<HuntSummary["traced"]["questions"]>
  profiles?: NonNullable<HuntSummary["traced"]["profiles"]>
  routine?: NonNullable<HuntSummary["traced"]["routine"]>
  /** Recall labels by entity id, from earlier hunts. */
  recalled?: ReadonlyMap<string, string>
  /** The lessons from earlier confirmed hunts this hunt was shown. */
  lessons?: readonly HuntLesson[]
  open: readonly string[]
  /** The literals the hunt started from, and the origin they carry in a search's terms. */
  seeds?: { readonly origin: string; readonly values: readonly string[] }
}): HuntSummary {
  const ids = searchIds(input.records)
  const ran = (record: QueryRecord): boolean => record.executionStatus === "ok" || record.executionStatus === "rewritten"
  const planned = input.records.filter((record) => ids.has(record.id))
  const instants = input.records.filter(ran).flatMap((record) => [record.window.earliest, record.window.latest]).sort()

  // One line per entity: the strongest standing an aggregate gave it. A ranking of one field over
  // everything measures it among all its peers and wins over one made inside a filter, whose
  // numbers describe that filter; the filter is kept beside them.
  const best = new Map<string, HuntSummary["traced"]["entities"][number]>()
  for (const entry of input.surfaced) {
    const record = input.records.find((candidate) => candidate.id === entry.queryId)
    const filter = record === undefined ? "" : populationFilter(record.intent)
    const within = filter !== "" ? filter : (record?.intent.groupBy.length ?? 1) > 1 ? `a ranking by ${record!.intent.groupBy.join(", ")}` : undefined
    for (const entity of entry.entities) {
      const entityId = `${entity.field}:${entity.value}`
      const ratio = entity.standing?.ratioToMedian
      const known = best.get(entityId)
      if (known !== undefined) {
        const weaker = (known.ratioToMedian ?? 0) >= (ratio ?? 0)
        if (within !== undefined ? known.within === undefined || weaker : known.within === undefined && weaker) continue
      }
      best.set(entityId, {
        entityId,
        count: entity.count,
        ...(ratio === undefined ? {} : { ratioToMedian: ratio }),
        ...(within === undefined ? {} : { within }),
        ...(entity.standing === undefined ? {} : { shareOfTotal: entity.standing.shareOfTotal }),
        ...(record === undefined
          ? {}
          : {
              source: `${record.intent.indexes[0] ?? ""}/${record.intent.sourcetypes?.[0] ?? ""}`,
              window: { earliest: record.window.earliest, latest: record.window.latest },
            }),
      })
    }
  }

  return {
    verdict: input.verdict,
    ...(input.findings === undefined || input.findings.length === 0 ? {} : { findings: input.findings }),
    statistics: {
      plannerTurns: input.plannerTurns,
      refusedActions: input.refusedActions,
      plannerFailures: input.plannerFailures,
      searches: {
        timeProfile: input.records.filter((record) => record.stage === "DISCOVERY" && record.intent.aggregate?.kind === "timeline").length,
        samples: input.records.filter((record) => record.stage === "DISCOVERY" && record.intent.aggregate?.kind === "describe").length,
        ...(input.records.some((record) => record.intent.id.startsWith("intent-baseline"))
          ? { baselines: input.records.filter((record) => record.intent.id.startsWith("intent-baseline")).length }
          : {}),
        aggregate: planned.filter((record) => record.stage === "AGGREGATION" && ran(record)).length,
        evidence: planned.filter((record) => record.stage !== "AGGREGATION" && ran(record)).length,
        failed: input.records.filter((record) => record.executionStatus === "error").length,
        notRun: input.records.filter((record) => record.executionStatus === "not-run").length,
      },
      eventsCounted: planned
        .filter((record) => record.stage === "AGGREGATION")
        .reduce((sum, record) => sum + (record.resultSummary?.totalEvents ?? 0), 0),
      rawEventsRead: planned
        .filter((record) => record.stage !== "AGGREGATION")
        .reduce((sum, record) => sum + (record.resultSummary?.returnedRows ?? 0), 0),
      sources: [...new Set(input.records.filter(ran).map((record) => `${record.intent.indexes[0] ?? ""}/${record.intent.sourcetypes?.[0] ?? ""}`))].sort(),
      ...(instants.length === 0 ? {} : { covered: { earliest: instants[0]!, latest: instants.at(-1)! } }),
    },
    traced: {
      ...(input.questions === undefined || input.questions.length === 0 ? {} : { questions: input.questions }),
      ...(input.profiles === undefined || input.profiles.length === 0 ? {} : { profiles: input.profiles }),
      ...(input.routine === undefined || input.routine.length === 0 ? {} : { routine: input.routine }),
      ...(input.lessons === undefined || input.lessons.length === 0 ? {} : { lessons: input.lessons }),
      ...suspectsOf(input),
      peaks: input.peaks,
      searches: planned.map((record) => searchSummary(record, ids.get(record.id)!)),
      observations: input.observations.map((observation) => ({
        entityId: `${observation.field}:${observation.value}`,
        dimension: observation.dimension,
        ...(observation.linkedTo === undefined
          ? { ratioToMedian: observation.ratioToMedian, population: observation.population }
          : { linkedTo: observation.linkedTo, events: observation.measure }),
        ...(observation.measuredField === undefined ? {} : { measuredField: observation.measuredField }),
        ...(observation.within === undefined ? {} : { within: observation.within }),
      })),
      entities: strongestOfEachKind([...best.values()], MAX_SUMMARY_ENTITIES, MAX_SUMMARY_ENTITIES_INSIDE).map((entry) => {
        const history = input.recalled?.get(entry.entityId)
        return history === undefined ? entry : { ...entry, history }
      }),
      evidence: input.evidence.map((entry) => ({
        id: entry.id,
        stance: entry.stance,
        confidence: entry.confidence,
        finding: entry.finding,
      })),
    },
    open: input.open,
    ...(input.seeds === undefined || input.seeds.values.length === 0
      ? {}
      : { seedCoverage: seedCoverageOf({ seeds: input.seeds.values, origin: input.seeds.origin, records: input.records, ids }) }),
  }
}

/** The summary in a few plain lines, for a terminal or a text export. */
export function summaryLines(summary: HuntSummary): string[] {
  const s = summary.statistics
  const lines = [
    `searched ${s.sources.length} source(s) with ${s.searches.aggregate} aggregate and ${s.searches.evidence} raw-event search(es)` +
      `${s.searches.timeProfile === 0 ? "" : `, after ${s.searches.timeProfile} time-profile search(es)`}` +
      `${s.searches.failed === 0 ? "" : `; ${s.searches.failed} failed`}` +
      `; ${s.eventsCounted} event(s) counted, ${s.rawEventsRead} raw event(s) read` +
      `${s.covered === undefined ? "" : `; between ${s.covered.earliest} and ${s.covered.latest}`}`,
    `planner: ${s.plannerTurns} turn(s), ${s.refusedActions} refused, ${s.plannerFailures} call(s) without an answer`,
  ]
  for (const question of summary.traced.questions ?? []) {
    lines.push(`question ${question.id}: ${question.text} — ${question.searches.length === 0 ? "no search answered it" : `answered by ${question.searches.join(", ")}`}`)
  }
  for (const check of summary.traced.routine ?? []) lines.push(`routine: ${check.reason}`)
  for (const peak of summary.traced.peaks) {
    lines.push(`peak: ${peak.source} on ${peak.start.slice(0, 10)}, ${peak.ratioToMedian} times the median period${peak.covered ? "" : " (not searched)"}`)
  }
  const strongest = [...summary.traced.observations]
    .sort((left, right) => (right.ratioToMedian ?? Infinity) - (left.ratioToMedian ?? Infinity))
    .slice(0, MAX_SUMMARY_LINES)
  for (const observation of strongest) {
    lines.push(
      observation.linkedTo === undefined
        ? observation.dimension === "rarity"
          ? `measured: ${observation.entityId} rarity: ${observation.ratioToMedian} times rarer than the median of ${observation.population} values, and absent from the window before${observation.within === undefined ? "" : ` within ${observation.within}`}`
          : `measured: ${observation.entityId} ${observation.dimension}${observation.measuredField === undefined ? "" : ` (${observation.dimension === "length" ? "longest" : "distinct"} ${observation.measuredField})`} ${observation.ratioToMedian} times the median across ${observation.population} entities${observation.within === undefined ? "" : ` within ${observation.within}`}`
        : `measured: ${observation.entityId} also present in ${observation.linkedTo} (${observation.events} event(s))`,
    )
  }
  if (summary.traced.observations.length > strongest.length) {
    lines.push(`measured: ${summary.traced.observations.length - strongest.length} more, weaker; the summary data lists them all`)
  }
  for (const finding of findingsOf(summary)) {
    lines.push(
      `finding proposed by the planner (${finding.carriedByEvidence ? "carried by the evidence rules" : "its judgement of the measurements; a person decides"}): ` +
        `${finding.conclusion} on ${finding.entityId} — ${finding.statement}`,
    )
    for (const measurement of finding.measurements) {
      lines.push(
        `  ${measurement.searchId}: ${measurement.value} in ${measurement.question} on ${measurement.source}` +
          `${measurement.ratioToMedian === undefined ? "" : `, ${measurement.ratioToMedian} times the median across ${measurement.population} entities`}`,
      )
    }
  }
  for (const open of summary.open) lines.push(`open: ${open}`)
  return lines
}

/** The findings of a summary, a list whether it was written before or after findings were one. */
export function findingsOf(summary: Pick<HuntSummary, "finding" | "findings">): readonly HuntFinding[] {
  return summary.findings ?? (summary.finding === undefined ? [] : [summary.finding])
}

const MAX_SUSPECTS = 10

/** Entities that are outliers on a claimed dimension, strongest first; empty when the brief claims none. */
function suspectsOf(input: {
  readonly observations: readonly MeasuredObservation[]
  readonly claimed?: readonly string[]
  readonly findings?: readonly HuntFinding[]
  readonly routine?: readonly import("../analysis/recurrence.ts").RoutineCheck[]
}): { suspects?: NonNullable<HuntSummary["traced"]["suspects"]> } {
  // Rarity is never claimed by a brief, and is always a lead.
  const claimed = new Set([...(input.claimed ?? []), "rarity"])
  const named = new Set((input.findings ?? []).map((finding) => finding.entityId))
  const labelled = new Set((input.routine ?? []).filter((check) => check.verdict === "known-benign").map((check) => check.entityId))
  const byEntity = new Map<string, { dimensions: Set<string>; ratio: number }>()
  for (const observation of input.observations) {
    if (!claimed.has(observation.dimension) || observation.dimension === "linkage") continue
    const id = `${observation.field}:${observation.value}`
    const entry = byEntity.get(id) ?? { dimensions: new Set<string>(), ratio: 0 }
    entry.dimensions.add(observation.dimension)
    entry.ratio = Math.max(entry.ratio, observation.ratioToMedian)
    byEntity.set(id, entry)
  }
  const suspects = [...byEntity]
    .map(([entityId, entry]) => ({ entityId, dimensions: [...entry.dimensions].sort(), ratioToMedian: entry.ratio, named: named.has(entityId), ...(labelled.has(entityId) ? { whitelisted: true as const } : {}) }))
    .sort((left, right) => right.dimensions.length - left.dimensions.length || right.ratioToMedian - left.ratioToMedian)
    .slice(0, MAX_SUSPECTS)
  return suspects.length === 0 ? {} : { suspects }
}
