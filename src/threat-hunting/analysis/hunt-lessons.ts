/**
 * Lessons: what earlier hunts of the same kind of brief did to reach a finding
 * an analyst confirmed.
 *
 * A lesson records HOW, never WHO: the measurements that led to the confirmed
 * entity (their source, and what each asked with every value left out) and the
 * field the entity was in. It names no entity value, so it cannot point the
 * next hunt at an answer, and a value an attacker wrote into a log cannot ride
 * a lesson into a later planner. Two briefs are of the same kind when they are
 * read to the same concepts, dimensions and side.
 *
 * A lesson is a hint shown to the planner and the analyst. It is written only
 * from a person's confirmation, never from a hunt's own verdict. Pure: no I/O.
 */

import type { HuntFinding } from "../autonomy/hunt-summary.ts"
import type { BriefReading } from "../planning/brief-reading.ts"

/** How many lessons one hunt is shown, newest first. */
export const MAX_LESSONS = 2
/** How many measurements one lesson keeps. */
export const MAX_LESSON_STEPS = 8

export interface HuntLesson {
  /** The hunt the lesson comes from, and its title. */
  readonly runId: string
  readonly title: string
  /** The field the confirmed entity was in. */
  readonly entityField: string
  /** The measurements that led to it, in the order the hunt made them: each a search's value-free shape. */
  readonly steps: readonly { readonly source: string; readonly question: string }[]
  readonly decidedBy: string
  readonly at: string
}

/**
 * What makes two briefs the same kind: the concepts, the dimensions and the
 * side they were read to. A brief read to no concept and no dimension has no
 * kind: unrelated hunts would otherwise share its lessons.
 */
export function lessonSignature(reading: Pick<BriefReading, "concepts" | "dimensions" | "scope">): string | undefined {
  if (reading.concepts.length === 0 && reading.dimensions.length === 0) return undefined
  const values = (items: readonly { readonly value: string }[]): string => [...new Set(items.map((item) => item.value))].sort().join(",")
  return `${values(reading.concepts)}|${values(reading.dimensions)}|${reading.scope?.value ?? ""}`
}

/**
 * The steps of a lesson, from the measurements a confirmed `supported` finding
 * cites; undefined when it teaches none. A step is a search's value-free
 * shape, so a measurement recorded without one gives no step.
 */
export function lessonSteps(finding: Pick<HuntFinding, "measurements" | "conclusion">): HuntLesson["steps"] | undefined {
  if (finding.conclusion !== "supported") return undefined
  const steps: { source: string; question: string }[] = []
  for (const measurement of finding.measurements) {
    if (measurement.shape === undefined) continue
    if (steps.some((step) => step.source === measurement.source && step.question === measurement.shape)) continue
    steps.push({ source: measurement.source, question: measurement.shape })
  }
  return steps.length === 0 ? undefined : steps.slice(0, MAX_LESSON_STEPS)
}

/** A lesson as the planner reads it: one line per earlier hunt. The hunt's title is a person's free text and stays with the analyst. */
export function lessonLine(lesson: HuntLesson): string {
  return `an analyst confirmed a finding on a ${lesson.entityField} after: ${lesson.steps.map((step) => `${step.question} (${step.source})`).join("; ")}`
}
