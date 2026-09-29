/**
 * `CostReading` — what a cost estimate is allowed to claim about itself.
 *
 * DET-01 Phase D, and the one place the brief's "unknown cost != zero cost" is
 * enforced. The distinction it protects is the same one the whole codebase keeps
 * drawing, applied to money:
 *
 *   a MEASURED cost of zero      the query ran and scanned nothing
 *   an UNMEASURED cost           nobody looked
 *
 * `CostEstimate` in `detection-proposal.ts` already has the right SHAPE for this
 * — every figure sits inside `measured[]` entries, so an absent measurement is
 * an absent entry rather than a zero. What the shape does not do is stop an
 * estimate from being internally INCONSISTENT: an object can declare itself
 * `unreliable: false` while carrying no measurements at all, and a reader then
 * has a `CostEstimate` that claims reliability it cannot support. That is "we
 * did not look" wearing "we looked and it was cheap".
 *
 * COST IS NOT A GATE, AND THIS MODULE DOES NOT MAKE IT ONE
 *
 * §7 of DETECTION-ARCHITECTURE.md is explicit: *"An expensive rule is not an
 * invalid rule. Cost enters the proposal as a reported number with its
 * measurement status, and the human decides. Making cost a validator refusal
 * would mean the validator is quietly a policy about budgets."*
 *
 * So nothing here refuses a proposal, and nothing here compares a figure against
 * a threshold — there is no `maxScannedBytes` in this file and no budget. What
 * `validateCost` answers is narrower and entirely internal: is this estimate
 * coherent enough to be REPORTED? A `CostEstimate` that claims a reliability its
 * own `measured` list does not support is refused as an input, because the
 * alternative is putting a number in front of a human with a status flag that
 * lies about where it came from.
 *
 * The two failures it refuses are both the same mistake — the flag disagreeing
 * with the evidence:
 *
 *   `unreliable: false` with no measurements at all. The provider never
 *   answered; saying the figure is reliable is a claim about a figure that does
 *   not exist.
 *
 *   A `measured` entry whose figures are all absent. The list is the record of
 *   what was measured, so an entry carrying no measured value is an entry that
 *   claims a measurement it cannot show.
 *
 * WHAT IT DELIBERATELY DOES NOT CHECK
 *
 * It does not check `unreliable: true`. An estimate that declares itself
 * unreliable while carrying measurements is COHERENT — it is the provider saying
 * "here is a figure and do not trust it", which is a real and useful state, and
 * §7's whole reason for keeping the flag. Refusing it would be this module
 * inventing a policy about how much confidence is enough, which is the exact
 * authority §7 withholds from the pipeline.
 */

import type { CostEstimate } from "./detection-proposal.ts"

/** Why an estimate could not be reported as it stands. */
export interface CostRefusal {
  code: "reliability-unsupported" | "measurement-empty"
  detail: string
}

export interface CostReading {
  estimate: CostEstimate
  /**
   * Which windows were actually measured.
   *
   * Stated as a list rather than a boolean because §7's question is always
   * *what does this number rest on*, and "cost is known" answers it less well
   * than "cost is known from two windows and neither is the one you asked
   * about".
   */
  measuredWindows: readonly string[]
  /**
   * The open questions this estimate raises for the human.
   *
   * Empty is a real answer: an estimate that measured what it needed has nothing
   * to ask. These are not warnings and not a severity — they are the sentences
   * §9 says `openQuestions` is populated from, phrased as facts.
   */
  openQuestions: readonly string[]
}

/**
 * Check an estimate's coherence, and read what it rests on.
 *
 * Returns a `CostRefusal` for an estimate whose reliability flag disagrees with
 * its own measurements, and a `CostReading` otherwise. It never compares a
 * figure to a threshold and never refuses a rule for being expensive.
 */
export function readCost(estimate: CostEstimate): CostReading | CostRefusal {
  const nonEmpty = estimate.measured.filter(hasAnyFigure)

  if (estimate.measured.length === 0 && !estimate.unreliable) {
    return {
      code: "reliability-unsupported",
      detail:
        "the estimate reports no measurement and does not mark itself unreliable, which claims a reliable cost that was never obtained — an unmeasured cost is unknown, and unknown is not zero",
    }
  }

  // An entry in `measured` is a record that a window WAS measured. One carrying
  // no figure records an act that produced nothing, so the list would overstate
  // what the estimate rests on.
  if (estimate.measured.length > 0 && nonEmpty.length === 0) {
    return {
      code: "measurement-empty",
      detail:
        `the estimate lists ${estimate.measured.length} measured window(s) but none carries a figure, ` +
        "so the measurement record and the figures disagree about whether anything was measured",
    }
  }

  const measuredWindows = nonEmpty.map((entry) => entry.window)
  const openQuestions: string[] = []

  if (estimate.unreliable) {
    openQuestions.push(
      "The cost estimate is reported as unreliable by the provider, so its figures are not measurements. " +
        "Whether this rule is affordable on this estate is unresolved.",
    )
  }
  // Sparse rather than absent on purpose: a partial measurement is the ordinary
  // case, and the question is which windows are missing rather than whether the
  // estimate exists. An empty list here would be a silence §9 says must not
  // happen.
  if (measuredWindows.length < estimate.measured.length) {
    const missing = estimate.measured.length - measuredWindows.length
    openQuestions.push(
      `The cost estimate rests on ${measuredWindows.length} window(s) with figures; ${missing} window(s) in its ` +
        "record carry no figure. The reported cost is a lower bound rather than the whole reading.",
    )
  }

  return { estimate, measuredWindows, openQuestions }
}

/** Whether an entry carries any figure at all. Zero counts — a measured zero is a measurement. */
function hasAnyFigure(entry: CostEstimate["measured"][number]): boolean {
  return Number.isFinite(entry.scannedBytes) || Number.isFinite(entry.rowsReturned)
}

/** Narrow a reading from the refusal union. */
export function isCostRefusal(value: CostReading | CostRefusal): value is CostRefusal {
  return "code" in value
}
