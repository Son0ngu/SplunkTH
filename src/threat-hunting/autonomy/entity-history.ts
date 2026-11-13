/**
 * What earlier hunts know about an entity: the answers analysts gave to
 * findings on it, and the other hunts that met it. Shown to the planner as a
 * label beside the entity, like known benign: context, never a verdict. The
 * hunt still has to measure what it concludes.
 */

export interface AnalystVerdictRecall {
  readonly decision: "confirmed" | "rejected"
  /** The conclusion the finding proposed. */
  readonly conclusion: string
  readonly huntTitle: string
  readonly decidedBy: string
  readonly decidedAt: string
  readonly note?: string
}

export interface HuntRecall {
  readonly title: string
  readonly verdict?: string
  readonly startedAt: string
  /** How the hunt met it: drilled, outlier, supporting, refuting, seen. */
  readonly state: string
}

export interface EntityRecall {
  readonly verdicts: readonly AnalystVerdictRecall[]
  /** The latest few other hunts that met it, newest first. */
  readonly hunts: readonly HuntRecall[]
  /** How many other hunts met it in all. */
  readonly huntCount: number
}

/** Looks up entity ids (`field:value`); an entity with nothing recalled is absent from the answer. */
export interface EntityHistory {
  history(entityIds: readonly string[]): Promise<ReadonlyMap<string, EntityRecall>>
}

const SHOWN_VERDICTS = 2
const SHOWN_HUNTS = 3
const MAX_NOTE = 120

/** One line a planner or a reader can take as it is. */
export function recallLabel(recall: EntityRecall): string {
  const parts: string[] = []
  for (const verdict of recall.verdicts.slice(0, SHOWN_VERDICTS)) {
    const note = verdict.note === undefined || verdict.note === "" ? "" : `: ${verdict.note.slice(0, MAX_NOTE)}`
    parts.push(
      `an analyst ${verdict.decision === "confirmed" ? "confirmed" : "rejected"} a "${verdict.conclusion}" finding on it in "${verdict.huntTitle}" ` +
        `(${verdict.decidedBy}, ${verdict.decidedAt.slice(0, 10)}${note})`,
    )
  }
  if (recall.huntCount > 0) {
    const shown = recall.hunts
      .slice(0, SHOWN_HUNTS)
      .map((hunt) => `"${hunt.title}" (${hunt.state}, ${hunt.verdict ?? "no verdict"}, ${hunt.startedAt.slice(0, 10)})`)
    parts.push(`met in ${recall.huntCount} other hunt(s): ${shown.join(", ")}${recall.huntCount > shown.length ? ", …" : ""}`)
  }
  return parts.join("; ")
}
