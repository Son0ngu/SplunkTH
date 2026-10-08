/**
 * PEAK-01-03: program metrics, all DERIVED.
 *
 * ── THE RULE THIS MODULE IS BUILT ON ──────────────────────────────────────
 *
 * Nothing here is entered by hand and nothing is inferred from an intention. A
 * metric that counts what was PLANNED rather than what HAPPENED is worse than no
 * metric at all, because it is a number someone will make a decision with. So
 * every count below is a fold over values the pipeline actually produced:
 * executions that ran, gaps that were observed, proposals that were recorded.
 *
 * ── THE SPLIT THAT MATTERS MOST ───────────────────────────────────────────
 *
 * `insufficient-environment` is counted SEPARATELY from `inconclusive`, and
 * `environmentLimitedRate` is its own number. This is not tidiness.
 *
 *   `inconclusive`             the hunt looked and could not tell. The estate is
 *                              visible; the evidence was ambiguous.
 *   `insufficient-environment` the hunt could not look. Widening the time range
 *                              or re-running the same query changes nothing.
 *
 * The remedies are opposite — one is more hunting, the other is more collection —
 * so a metric that merged them would report a visibility problem as a hunting
 * problem and send someone to write a query when they needed to onboard a data
 * source. `HuntOutcome.finalStatus` keeps them apart for exactly this reason, and
 * a count is where the distinction is easiest to lose.
 *
 * ── `environmentLimitedRate` IS NOT A SUCCESS RATE ────────────────────────
 *
 * It is PEAK's "can we even hunt here" number, and it is deliberately not named
 * for quality. A program with a LOW rate may be hunting an estate it cannot see;
 * a program with a HIGH rate may be hunting trivialities it can see perfectly. A
 * reader who wants a success rate has to define success first, and this module
 * will not do that for them.
 *
 * ── WHY THE UNIONS ARE WRITTEN OUT IN FULL ────────────────────────────────
 *
 * Every `by*` record below names each member of its union explicitly rather than
 * being built from a loop over the values observed. Two consequences, both
 * wanted: a member that never occurred reports `0` instead of being absent (a
 * missing key reads as "not measured", which is a different claim), and adding a
 * member to one of these unions becomes a compile error here rather than a
 * silently uncounted category.
 */

import type {
  DetectionOutputLevel,
  GapKind,
  GapRecord,
  HuntBacklogItem,
  HuntBacklogStatus,
  HuntExecution,
  HuntFinalStatus,
  HuntMetrics,
  HuntProposalSummary,
} from "../types/program.ts"

export interface MetricsInput {
  executions: readonly HuntExecution[]
  /** The register, already accumulated — this module never re-derives it. */
  gaps: readonly GapRecord[]
  backlog: readonly HuntBacklogItem[]
  proposals: readonly HuntProposalSummary[]
}

/**
 * The backlog statuses that a gap can still block.
 *
 * A completed hunt is not blocked by anything, and neither is one that was
 * abandoned — the gap may still be open, but it is no longer in the way of
 * anything. Counting those would make `blockedByGap` grow forever as a program
 * matured, which is the opposite of what the number is for.
 */
const OPEN_BACKLOG_STATUSES: readonly HuntBacklogStatus[] = [
  "proposed",
  "approved",
  "running",
  "blocked",
]

export function deriveMetrics(input: MetricsInput): HuntMetrics {
  const { executions, gaps, backlog, proposals } = input

  // ── hunts ────────────────────────────────────────────────────────────────
  const huntsByStatus = {
    open: countHunts(executions, "open"),
    supported: countHunts(executions, "supported"),
    refuted: countHunts(executions, "refuted"),
    inconclusive: countHunts(executions, "inconclusive"),
    "insufficient-environment": countHunts(executions, "insufficient-environment"),
  } satisfies Record<HuntFinalStatus, number>

  // The one record keyed by an OPEN set — a runner may add a termination reason
  // and this must count it rather than ignore it. `Record<string, number>` is
  // how the type says so.
  const huntsByTermination: Record<string, number> = {}
  for (const execution of executions) {
    huntsByTermination[execution.termination] = (huntsByTermination[execution.termination] ?? 0) + 1
  }

  // ── gaps ─────────────────────────────────────────────────────────────────
  const gapsByKind = {
    "telemetry-gap": countGaps(gaps, "telemetry-gap"),
    "documentation-drift": countGaps(gaps, "documentation-drift"),
    "coverage-gap": countGaps(gaps, "coverage-gap"),
    "detection-gap": countGaps(gaps, "detection-gap"),
    "visibility-gap": countGaps(gaps, "visibility-gap"),
    "knowledge-gap": countGaps(gaps, "knowledge-gap"),
    "bounding-gap": countGaps(gaps, "bounding-gap"),
  } satisfies Record<GapKind, number>

  // ── detections ───────────────────────────────────────────────────────────
  const candidates = executions.filter((execution) => execution.detection !== undefined).length
  const approvedProposals = proposals.filter((proposal) => proposal.status === "approved").length

  const byOutputLevel = {
    // A hunt that built no candidate has a finding that is served by the report
    // and nothing more. This is the default outcome, not a failure.
    report: executions.length - candidates,
    // Always zero, and stated rather than omitted: nothing in this repository
    // produces a dashboard, a saved search or a visualization, and no field in
    // it pretends otherwise. A finding that would be best served by one says so
    // and stops.
    dashboard: 0,
    "analytics-in-code": candidates,
    // The top of PEAK's hierarchy, reachable only through a human decision:
    // `recordDecision` refuses any reviewer not marked `kind: "human"`, so this
    // layer cannot reach it on its own by construction.
    signature: approvedProposals,
  } satisfies Record<DetectionOutputLevel, number>

  // ── backlog ──────────────────────────────────────────────────────────────
  const backlogByStatus = {
    proposed: countBacklog(backlog, "proposed"),
    approved: countBacklog(backlog, "approved"),
    running: countBacklog(backlog, "running"),
    completed: countBacklog(backlog, "completed"),
    abandoned: countBacklog(backlog, "abandoned"),
    blocked: countBacklog(backlog, "blocked"),
  } satisfies Record<HuntBacklogStatus, number>

  return {
    hunts: {
      total: executions.length,
      byStatus: huntsByStatus,
      byTermination: huntsByTermination,
    },
    gaps: {
      total: gaps.length,
      open: gaps.filter((gap) => gap.status === "open").length,
      closed: gaps.filter((gap) => gap.status === "closed").length,
      byKind: gapsByKind,
      // The one number here that no single hunt can compute, and the reason the
      // register exists at all. A register whose `recurring` is always zero is
      // either brand new or not accumulating, and those are worth telling apart.
      recurring: gaps.filter((gap) => gap.occurrences.length > 1).length,
    },
    detections: {
      candidates,
      byOutputLevel,
    },
    backlog: {
      total: backlog.length,
      byStatus: backlogByStatus,
      blockedByGap: countBlockedByGap(backlog, gaps),
    },
    environmentLimitedRate:
      executions.length === 0 ? 0 : countHunts(executions, "insufficient-environment") / executions.length,
  }
}

/**
 * How many backlog items the register shows are blocked.
 *
 * THE JOIN, not a stored flag. An item is blocked when one of the telemetry
 * concepts it declared it needs — `requiredConcepts`, stated before the hunt
 * ran — carries an OPEN gap. Nothing sets a `blocked` status from this: the
 * count is a READING of the register, and the status stays the human's to set.
 * That is the same split as everywhere else in this layer — executions are
 * facts, the register is a reading of them, and the only authored state is a
 * decision.
 *
 * Matching is on the gap's `concept` and NOT on its `subject`, and the reason is
 * that the two are different vocabularies. `requiredConcepts` names telemetry
 * concepts; `subject` names whatever the gap is about — a field, an index, a
 * sourcetype, or the bare word `environment`. Only a gap that carries a
 * `concept` is a gap about a concept, so only those can join. Matching on
 * `subject` as well would let a `visibility-gap` on `environment` block any item
 * that happened to declare `environment`, which is a finding about the estate
 * being read as a finding about a hunt.
 */
function countBlockedByGap(
  backlog: readonly HuntBacklogItem[],
  gaps: readonly GapRecord[],
): number {
  const openConcepts = new Set<string>()
  for (const gap of gaps) {
    if (gap.status !== "open" || gap.concept === undefined) continue
    openConcepts.add(gap.concept.trim().toLowerCase())
  }

  return backlog.filter((item) => {
    if (!OPEN_BACKLOG_STATUSES.includes(item.status)) return false
    return item.requiredConcepts.some((concept) => openConcepts.has(concept.trim().toLowerCase()))
  }).length
}

function countHunts(executions: readonly HuntExecution[], status: HuntFinalStatus): number {
  return executions.filter((execution) => execution.finalStatus === status).length
}

function countGaps(gaps: readonly GapRecord[], kind: GapKind): number {
  return gaps.filter((gap) => gap.kind === kind).length
}

function countBacklog(backlog: readonly HuntBacklogItem[], status: HuntBacklogStatus): number {
  return backlog.filter((item) => item.status === status).length
}
