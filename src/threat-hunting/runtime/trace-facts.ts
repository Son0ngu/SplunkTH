/**
 * The structured half of a trace line.
 *
 * A hunt reports progress as text lines. Three kinds of line also carry the
 * fact they describe as data, built here from the controller's ledgers, so the
 * hunt graph reads what a query searched and found instead of parsing prose.
 * The values are what the ledgers hold; nothing is derived or guessed here.
 */

import type { EvidenceLedgerEntry, ObservedEntity } from "../types/evidence.ts"
import type { QueryRecord } from "../types/query.ts"
import type { JsonValue } from "../../types/json.ts"
import type { HuntTraceData } from "./types.ts"

/** A query's result names at most this many entities; the count of the rest is kept. */
export const MAX_TRACE_ENTITIES = 12

export interface QueryTraceFact {
  readonly id: string
  readonly stage: string
  readonly concept: string
  readonly hypothesisId: string
  readonly indexes: readonly string[]
  readonly sourcetypes: readonly string[]
  readonly groupBy: readonly string[]
  /** The entities the search was narrowed to. */
  readonly entities: readonly { readonly field: string; readonly value: string }[]
  readonly guard: string
  readonly lookbackSeconds?: number
}

export interface EntityTraceFact {
  readonly field: string
  readonly value: string
  readonly count: number
  readonly ratioToMedian?: number
  readonly shareOfTotal?: number
  readonly isLargest?: boolean
}

export interface ResultTraceFact {
  readonly id: string
  readonly status: string
  readonly totalEvents?: number
  readonly returnedRows?: number
  readonly elapsedMs?: number
  readonly failure?: string
  /** The largest entities the aggregate surfaced, largest first. */
  readonly entities?: readonly EntityTraceFact[]
  /** How many entities the aggregate surfaced in all. */
  readonly entitiesTotal?: number
}

export interface AnalysisTraceFact {
  readonly id: string
  /** The query record the finding rests on, when it can be named. */
  readonly queryId?: string
  readonly hypothesisId: string
  readonly stance: string
  readonly confidence: number
  readonly finding: string
}

const STAGE_NAMES: Readonly<Record<string, string>> = {
  DISCOVERY: "metadata",
  AGGREGATION: "aggregate",
  CANDIDATE: "candidate",
  EVIDENCE: "evidence",
  VALIDATION: "validation",
}

export function queryTraceData(record: QueryRecord): HuntTraceData {
  const fact: QueryTraceFact = {
    id: record.id,
    stage: STAGE_NAMES[record.stage] ?? record.stage.toLowerCase(),
    concept: record.intent.concept,
    hypothesisId: record.hypothesisId,
    indexes: [...record.intent.indexes],
    sourcetypes: [...(record.intent.sourcetypes ?? [])],
    groupBy: [...record.intent.groupBy],
    entities: (record.intent.entities ?? []).map((entity) => ({ field: entity.field, value: entity.value })),
    guard: record.guardDecision.status,
    ...(record.intent.timeRangeSeconds === undefined ? {} : { lookbackSeconds: record.intent.timeRangeSeconds }),
  }
  return { query: fact as unknown as JsonValue }
}

export function resultTraceData(
  record: QueryRecord,
  surfaced: readonly { readonly queryId: string; readonly entities: readonly ObservedEntity[] }[],
): HuntTraceData {
  const summary = record.resultSummary
  const entities = surfaced.findLast((entry) => entry.queryId === record.id)?.entities
  const fact: ResultTraceFact = {
    id: record.id,
    status: record.executionStatus,
    ...(summary === undefined ? {} : { totalEvents: summary.totalEvents, returnedRows: summary.returnedRows }),
    ...(summary?.elapsedMs === undefined ? {} : { elapsedMs: summary.elapsedMs }),
    ...(record.failure === undefined ? {} : { failure: record.failure.category }),
    ...(entities === undefined
      ? {}
      : {
          entities: [...entities]
            .sort((left, right) => right.count - left.count || left.value.localeCompare(right.value))
            .slice(0, MAX_TRACE_ENTITIES)
            .map(entityFact),
          entitiesTotal: entities.length,
        }),
  }
  return { result: fact as unknown as JsonValue }
}

function entityFact(entity: ObservedEntity): EntityTraceFact {
  const standing = entity.standing
  return {
    field: entity.field,
    value: entity.value,
    count: entity.count,
    ...(standing?.ratioToMedian === undefined ? {} : { ratioToMedian: standing.ratioToMedian }),
    ...(standing === undefined ? {} : { shareOfTotal: standing.shareOfTotal, isLargest: standing.isLargest }),
  }
}

export function analysisTraceData(
  entry: EvidenceLedgerEntry,
  records: readonly QueryRecord[],
): HuntTraceData {
  // A ledger entry names the query candidate; the trace names the query record,
  // whose id is `query-<candidate id>-<n>`.
  const record = records.findLast((candidate) => candidate.id.startsWith(`query-${entry.queryId}-`))
  const fact: AnalysisTraceFact = {
    id: entry.id,
    ...(record === undefined ? {} : { queryId: record.id }),
    hypothesisId: entry.hypothesisId,
    stance: entry.stance,
    confidence: entry.confidence,
    finding: entry.finding,
  }
  return { analysis: fact as unknown as JsonValue }
}
