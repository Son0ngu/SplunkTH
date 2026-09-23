/**
 * Existing-detection analysis — brief §24.
 *
 * §24's requirement is a testable one: "Test the harness doesn't blindly
 * generate an identical rule." The way that failure happens in practice is not
 * malice, it is that the hunt ends with a query that worked, and the shortest
 * path to a detection is to save that query. Nobody checks whether the
 * enterprise already had it, because checking is a separate step and the query
 * is right there.
 *
 * So the check is a required field on the candidate (`existingDetection`) rather
 * than a step a caller may skip, and the judgement is made against the
 * knowledge plane's own detections WITH the live provider able to confirm them.
 *
 * THE FOUR RELATIONSHIPS
 *
 *   covered           — an existing rule already detects exactly this
 *   partially-covered — an existing rule covers part of it
 *   duplicate-risk    — a near-identical rule exists and the new one adds nothing
 *   gap               — nothing detects this
 *
 * `covered` and `duplicate-risk` both mean "do not generate" — but for different
 * reasons, and the recommendation differs: the first is "extend the existing
 * rule's documentation", the second is "the new rule would be a maintenance
 * liability". Collapsing them would lose that.
 */

import type {
  ExistingDetectionCheck,
  ExistingDetectionRelationship,
} from "../types/detection.ts"
import type { ExistingDetection } from "../types/telemetry.ts"
import type { HuntingHypothesis } from "../types/hypothesis.ts"
import type { TelemetryMapping } from "../types/telemetry.ts"

export interface OverlapInput {
  hypothesis: HuntingHypothesis
  /** The mapping the detection would be built on. */
  mapping: TelemetryMapping
  /** Existing detections, as returned by the knowledge plane and confirmed live. */
  existing: readonly ExistingDetection[]
}

export class DetectionOverlapAnalyzer {
  /**
   * §24: classify the candidate's relationship to what already exists.
   *
   * Overlap is judged on TELEMETRY CONCEPTS and on the index/subject pair,
   * deliberately NOT on SPL text similarity. Two rules can share 90% of their
   * text and detect different things (a different index), and two rules with no
   * shared text can detect the same behaviour. Concept overlap is the property
   * that actually determines whether the enterprise is already covered.
   */
  analyze(input: OverlapInput): ExistingDetectionCheck {
    const { hypothesis, mapping, existing } = input
    const required = new Set(hypothesis.requiredTelemetry)

    if (existing.length === 0) {
      return {
        relationship: "gap",
        considered: [],
        recommendation:
          "No existing detection matches this behaviour's telemetry concepts, so a new rule addresses a genuine gap.",
      }
    }

    let best: ExistingDetectionCheck["closest"]
    let bestOverlap = 0

    for (const detection of existing) {
      const overlapping = detection.coversTelemetryConcepts.filter((concept) =>
        required.has(concept),
      )
      const overlapRatio =
        required.size === 0 ? 0 : overlapping.length / required.size

      // Same index AND full concept overlap is the strongest signal available
      // without reading the rule's semantics, so it is scored above pure
      // concept overlap rather than treated as equal.
      const sameIndex = detection.indexes.includes(mapping.index)
      const score = overlapRatio + (sameIndex ? 0.25 : 0)

      if (score > bestOverlap) {
        bestOverlap = score
        best = {
          id: detection.id,
          name: detection.name,
          overlappingConcepts: overlapping,
          distinctness: sameIndex
            ? `reads the same index (${mapping.index}) and covers ${overlapping.length} of ${required.size} required concepts`
            : `covers ${overlapping.length} of ${required.size} required concepts but reads ${detection.indexes.join(", ") || "no index"}, not ${mapping.index}`,
        }
      }
    }

    const relationship = classify(
      bestOverlap,
      required.size,
      best?.overlappingConcepts.length ?? 0,
      existing,
      hypothesis,
    )

    return {
      relationship,
      considered: existing.map((detection) => detection.id),
      ...(best !== undefined ? { closest: best } : {}),
      recommendation: recommend(relationship, best?.name),
    }
  }
}

/**
 * The classification thresholds.
 *
 * Expressed as a function so the boundary between `covered` and
 * `partially-covered` is one place rather than a comparison repeated at call
 * sites — and so a test can pin the exact case where the decision flips.
 */
function classify(
  score: number,
  requiredCount: number,
  overlappingCount: number,
  existing: readonly ExistingDetection[],
  hypothesis: HuntingHypothesis,
): ExistingDetectionRelationship {
  if (requiredCount === 0) {
    // No required concepts means the hypothesis has no telemetry surface, so no
    // existing rule can be said to cover it. Reported as a gap with the
    // recommendation carrying the real problem.
    return "gap"
  }

  // Every required concept covered, and the matching rule reads the same ground.
  if (overlappingCount === requiredCount && score >= 1.25) {
    // A rule that covers everything AND has documented false positives that
    // overlap this hypothesis's own alternatives is a duplicate, not a cover:
    // the enterprise already knew about this shape of behaviour.
    const duplicateEvidence = existing.some(
      (detection) =>
        detection.falsePositiveNotes !== undefined &&
        hypothesis.alternativeExplanations.some((alternative) =>
          sharesSignificantWords(alternative, detection.falsePositiveNotes ?? ""),
        ),
    )
    return duplicateEvidence && score >= 1.25 ? "duplicate-risk" : "covered"
  }

  if (overlappingCount >= requiredCount) return "covered"
  if (overlappingCount > 0) return "partially-covered"
  return "gap"
}

function recommend(
  relationship: ExistingDetectionRelationship,
  closestName: string | undefined,
): string {
  switch (relationship) {
    case "covered":
      return `An existing detection ("${closestName}") already covers this behaviour. Do not generate a new rule; instead verify the existing rule's data quality and false-positive documentation.`
    case "duplicate-risk":
      return `A near-identical rule ("${closestName}") already exists with documented false positives matching this hypothesis's own alternatives. A new rule would add maintenance cost without adding coverage.`
    case "partially-covered":
      return `An existing detection ("${closestName}") covers part of this behaviour. A new candidate should scope itself to the uncovered concepts and cross-reference the existing rule rather than restating it.`
    case "gap":
      return "No existing detection covers this behaviour. A new candidate is justified; record which concepts were considered and found uncovered."
  }
}

/** Crude but deterministic word-overlap, used only to compare two doc strings. */
function sharesSignificantWords(a: string, b: string): boolean {
  const words = (text: string): Set<string> =>
    new Set(
      text
        .toLowerCase()
        .split(/[^a-z0-9]+/)
        .filter((word) => word.length > 5),
    )
  const left = words(a)
  const right = words(b)
  if (left.size === 0 || right.size === 0) return false
  const shared = [...left].filter((word) => right.has(word)).length
  return shared >= 2
}
