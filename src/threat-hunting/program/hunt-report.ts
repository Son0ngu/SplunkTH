/**
 * PEAK-01-05: the stakeholder artifact.
 *
 * ── THE SENTENCE THAT SHAPES THIS FILE ────────────────────────────────────
 *
 * A report is the artifact most likely to be read by someone who did not build
 * the system, and the failure mode is not that it says too little — it is that it
 * says something TRUE in a way that is read as something else. Three of those
 * readings are available for free here, and this file is organised against them:
 *
 *   **"We could not look" read as "we looked and saw nothing."** Prevented by
 *   structure, not by wording: `findings` and `gaps` are separate fields and
 *   nothing in this module ever concatenates them. A caller cannot interleave
 *   them without going out of their way, and a reader cannot see one list.
 *
 *   **"The hunt was inconclusive" read as "the estate is fine."** Prevented by
 *   carrying `insufficient-environment` through untouched. It is never rendered
 *   as `inconclusive`, because the two want opposite remedies: one is more
 *   hunting, the other is more collection.
 *
 *   **"A proposal exists" read as "a detection is coming."** Prevented by
 *   carrying the proposal's own status — `awaiting-human` is not a soft
 *   approval, and `rejected` is not a queue position.
 *
 * ── WHAT THIS MODULE DOES NOT DO ──────────────────────────────────────────
 *
 * It does not rank, score, summarise or recommend. Every sentence in the output
 * is either the pipeline's own prose, carried verbatim, or a standing caveat
 * written here once. A report that re-worded a finding would be interpreting,
 * and the layer below is where interpretation is supposed to have happened.
 *
 * It also does not decide what a finding is worth. `outputLevel` is COMPUTED
 * from what the hunt actually produced: a hunt that built no candidate cannot
 * claim `analytics-in-code`, and nothing can claim `signature` from here,
 * because `ApprovedDetection` is reachable only through a human decision and
 * this layer never sees one.
 */

import { deriveMetrics } from "./metrics.ts"

import type {
  GapRecord,
  HuntBacklogItem,
  HuntExecution,
  HuntFinding,
  HuntProposalSummary,
  HuntReport,
} from "../types/program.ts"

export interface HuntReportInput {
  id: string
  generatedAt: string
  executions: readonly HuntExecution[]
  /** The register, already accumulated and already filtered by the caller. */
  gaps: readonly GapRecord[]
  backlog: readonly HuntBacklogItem[]
  proposals: readonly HuntProposalSummary[]
}

/**
 * The standing caveats. Always present, never empty.
 *
 * They travel WITH the report rather than living in a document the reader has
 * not opened, and they are written as limits rather than as disclaimers: each
 * one names something a reader might otherwise reasonably assume, and says what
 * is actually true instead.
 */
const STANDING_CAVEATS: readonly string[] = [
  "No hunt in this report has been verified against a live Splunk or NotebookLM deployment. Every result comes " +
    "from offline providers, and no statement here is a claim about a production environment.",
  "Findings and gaps are about different subjects and are never merged. A finding is what was learned about a " +
    "threat; a gap is what was learned about the enterprise's ability to see one. The two counts are not " +
    "comparable and neither is a score.",
  "A `bounding-gap` is about the hunt rather than the enterprise: a result that was truncated, or a gap source " +
    "the runner does not expose. It means part of the picture is unknown, not that the picture was empty.",
  "Nothing in this report has been published, deployed, enabled or scheduled. The program records proposals and " +
    "decisions and produces neither; there is no destination field and no publish method anywhere in this layer.",
  "`awaiting-human` is not an approval in progress. A proposal carrying it has not been decided, a proposal " +
    "marked `rejected` was turned down, and only a decision naming a human reviewer produces an approved artifact.",
]

export function buildHuntReport(input: HuntReportInput): HuntReport {
  const { executions, gaps, backlog, proposals } = input

  const backlogById = new Map(backlog.map((item) => [item.id, item]))
  const huntedBacklogIds = new Set(
    executions
      .map((execution) => execution.backlogItemId)
      .filter((id): id is string => id !== undefined),
  )

  return {
    id: input.id,
    generatedAt: input.generatedAt,

    // ── (1) what we set out to test ─────────────────────────────────────────
    // The items that were actually RUN, not everything anyone ever wanted. What
    // was wanted and not run is section (7), and putting it here too would let a
    // plan read as a result.
    objectives: [...huntedBacklogIds]
      .map((id) => backlogById.get(id))
      .filter((item): item is HuntBacklogItem => item !== undefined)
      .map((item) => ({
        backlogItemId: item.id,
        objective: item.objective,
        hypothesisToTest: item.hypothesisToTest,
        source: item.source,
        techniqueIds: item.techniqueIds ?? [],
      })),

    // ── (2) what we found — a finding about the THREAT ──────────────────────
    findings: executions.map((execution) => findingFor(execution, backlogById)),

    // ── (3) what we could not see — a finding about the ENTERPRISE ──────────
    // Carried whole and never merged with (2). The separation is the reason the
    // register exists, and this is the only place a reader meets both.
    gaps,

    // ── (4) what we propose — recorded, never approved, by this layer ───────
    proposals,

    // ── (5) what is unresolved ──────────────────────────────────────────────
    openQuestions: openQuestions(executions, proposals),

    // ── (6) derived counts ──────────────────────────────────────────────────
    metrics: deriveMetrics({ executions, gaps, backlog, proposals }),

    // ── (7) what we did NOT hunt ────────────────────────────────────────────
    notHunted: backlog
      .filter((item) => !huntedBacklogIds.has(item.id))
      .map((item) => ({
        backlogItemId: item.id,
        objective: item.objective,
        status: item.status,
      })),

    caveats: STANDING_CAVEATS,
  }
}

/**
 * One hunt's finding.
 *
 * The hypothesis is taken from the backlog item the hunt ran from, and when
 * there is none the field says so rather than falling back to the objective. The
 * objective and the hypothesis are different claims — "determine whether X" is a
 * method and "X is observable" is falsifiable — and substituting one for the
 * other would quietly turn a browse into a test in the retelling. That is the
 * exact substitution PEAK's Prepare phase exists to prevent.
 */
function findingFor(
  execution: HuntExecution,
  backlogById: ReadonlyMap<string, HuntBacklogItem>,
): HuntFinding {
  const item = execution.backlogItemId === undefined ? undefined : backlogById.get(execution.backlogItemId)

  return {
    huntId: execution.huntId,
    ...(execution.backlogItemId === undefined ? {} : { backlogItemId: execution.backlogItemId }),
    objective: execution.objective,
    hypothesisStatement:
      item?.hypothesisToTest ??
      "(no hypothesis was stated before this hunt — it was not run from the backlog)",
    status: execution.finalStatus,
    // COMPUTED, never chosen for effect. `signature` is not reachable from an
    // execution at all: it needs a human decision, which arrives as a proposal
    // status in section (4) rather than as a property of the hunt.
    outputLevel: execution.detection === undefined ? "report" : "analytics-in-code",
    ...(execution.detection === undefined ? {} : { detectionId: execution.detection.id }),
    // TH6C §26: the snapshot and the reconciliation records, so a reader can
    // re-derive the finding rather than take it on trust.
    attestationIds: [
      execution.snapshotId,
      ...execution.reconciliationRecords.map((record) => record.id),
    ],
  }
}

/**
 * What the program could not settle.
 *
 * Two sources, and neither is the gap register — gaps are a whole section of
 * their own and restating them here would give a reader the same finding twice
 * in two vocabularies.
 *
 *   a hunt that ended `open` did not reach a conclusion, which is a question
 *   left standing rather than an answer;
 *
 *   a proposal carries the open questions its own author could not resolve, and
 *   those are exactly what a reviewer needs in front of them.
 */
function openQuestions(
  executions: readonly HuntExecution[],
  proposals: readonly HuntProposalSummary[],
): readonly string[] {
  const questions: string[] = []

  for (const execution of executions) {
    if (execution.finalStatus !== "open") continue
    questions.push(
      `\`${execution.objective}\` was left open — the hunt stopped without reaching a conclusion.`,
    )
  }

  for (const proposal of proposals) {
    for (const question of proposal.openQuestions) {
      questions.push(`\`${proposal.proposalId}\`: ${question}`)
    }
  }

  return questions
}
