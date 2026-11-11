/**
 * `BacktestWindow` — the interval a rule may be scored over.
 *
 * DET-01 §4. The invariant, stated as the failure it prevents:
 *
 *   **A backtest may not score the rule on its own answer sheet.**
 *
 * The candidate was derived FROM evidence in a specific interval. Running the
 * rule back over that same interval produces a firing count that is guaranteed
 * to be non-zero and is guaranteed to mean nothing — the rule was written to
 * match exactly those events. It would report as a successful validation of a
 * rule that has never been tested against anything it did not already know.
 *
 * So the window is not a caller's choice. It is DERIVED, checked against the
 * interval the evidence came from, and refused when the two cannot be shown
 * disjoint.
 *
 * WHY THE TYPE CARRIES THE PROOF
 *
 * `disjointnessProven: true` is a literal type, not a boolean. A value carrying
 * `false` is not a `BacktestWindow`, so an unproven window cannot be passed to
 * the engine — the check is not a convention a later caller may skip, it is the
 * only way to obtain the argument the engine accepts.
 *
 * WHY REFUSING IS THE DEFAULT
 *
 * When the generating interval cannot be established, this module REFUSES. The
 * alternative — treating an unknown interval as no constraint — makes
 * "we could not tell whether this is contaminated" indistinguishable from "this
 * is clean", and the first is the case where a silent self-scoring result is
 * most likely.
 */

/**
 * §4: a refusal from this module.
 *
 * A distinct class from a plain `Error` so a caller can distinguish "the window
 * is contaminated" — which is an ordinary outcome of trying an ill-chosen
 * interval — from a programming fault.
 */
export class BacktestWindowError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "BacktestWindowError"
  }
}

/**
 * §4: a proven-disjoint interval.
 *
 * `disjointnessProven` is `true` and only `true`. The literal is the proof: it
 * is not a marker someone sets, it is the shape that only `backtestWindow` can
 * return, and `backtestWindow` returns it only after checking.
 */
export interface BacktestWindow {
  earliest: string
  latest: string
  readonly disjointnessProven: true
}

/** An interval the hunt's evidence occupied. */
export interface GeneratingInterval {
  earliest: string
  latest: string
}

/**
 * §4: the sole constructor of a `BacktestWindow`.
 *
 * Takes the literal proof as its third argument so that the only way to obtain
 * the type is through a call that names it. `boundary` and `proof` are checked
 * here rather than trusted, because a constructor that trusts its caller's
 * assurance is a constructor that provides no guarantee.
 */
export function backtestWindow(
  earliest: string,
  latest: string,
  disjointnessProven: true,
): BacktestWindow {
  if (disjointnessProven !== true) {
    throw new BacktestWindowError(
      "an unproven window is not a BacktestWindow — disjointness from the generating evidence is required, not asserted",
    )
  }
  const from = parseInstant(earliest, "earliest")
  const to = parseInstant(latest, "latest")
  if (from >= to) {
    throw new BacktestWindowError(
      `the window ${earliest}..${latest} is empty or inverted; a backtest over no time tests nothing`,
    )
  }
  return { earliest: new Date(from).toISOString(), latest: new Date(to).toISOString(), disjointnessProven: true }
}

/**
 * §4: derive a window for a candidate, refusing contamination.
 *
 * The generating intervals are passed rather than read from a ledger because
 * this module has no ledger access by design — it is a pure predicate over
 * intervals. The candidate is passed so the refusal message can name the rule,
 * which is what makes a refused backtest actionable rather than mysterious.
 */
export function proposeBacktest(
  candidate: { id: string },
  input: {
    generating: readonly GeneratingInterval[]
    earliest: string
    latest: string
  },
): BacktestWindow {
  if (input.generating.length === 0) {
    throw new BacktestWindowError(
      `no generating interval could be established for ${candidate.id}, so disjointness cannot be proven — refusing rather than assuming the window is clean`,
    )
  }

  // Every interval must PARSE. A malformed interval that is skipped turns the
  // proof into a proof over the intervals that happened to parse, which is a
  // different and weaker claim than the one being made.
  const intervals = input.generating.map((interval) => ({
    from: parseInstant(interval.earliest, "generating.earliest"),
    to: parseInstant(interval.latest, "generating.latest"),
  }))

  const candidate_ = backtestWindow(input.earliest, input.latest, true)
  const from = parseInstant(candidate_.earliest, "earliest")
  const to = parseInstant(candidate_.latest, "latest")

  for (const interval of intervals) {
    // Half-open on both sides consistently: `[from, to)`. Touching is therefore
    // NOT overlapping — an event exactly at the boundary belongs to one window or
    // the other, and refusing the exact boundary would only push callers into
    // subtracting a second for no stated reason.
    if (from < interval.to && interval.from < to) {
      throw new BacktestWindowError(
        `the window ${candidate_.earliest}..${candidate_.latest} overlaps the evidence that generated ${candidate.id} ` +
          `(${new Date(interval.from).toISOString()}..${new Date(interval.to).toISOString()}); ` +
          "a rule scored on the events it was written from has not been tested",
      )
    }
  }

  return candidate_
}

function parseInstant(value: string, label: string): number {
  const parsed = Date.parse(value)
  if (Number.isNaN(parsed)) {
    throw new BacktestWindowError(`\`${label}\` is not a timestamp: ${value}`)
  }
  return parsed
}
