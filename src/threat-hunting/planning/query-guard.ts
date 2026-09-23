/**
 * `QueryGuard` — brief §15 and §16.
 *
 * §16: "The guard must exist OUTSIDE the LLM. Do not rely on the prompt saying
 * 'please write efficient SPL'."
 *
 * That sentence is the reason this is a pure function with no model anywhere
 * near it. A prompt instruction is a suggestion that a model may weigh against
 * other considerations — including its own judgement that this particular search
 * is important enough to be an exception. A guard is not able to be persuaded.
 *
 * WHAT IT CHECKS, AND WHY EACH ONE IS A DENY RATHER THAN A WARNING
 *
 *   index=*                     — reads every index the account can see. There
 *                                 is no reading of "this is fine sometimes".
 *   no time bound               — an unbounded scan over production data.
 *   time range beyond budget    — the budget is the enterprise's statement about
 *                                 what is affordable, made in advance and off
 *                                 the clock. Re-deriving it under time pressure
 *                                 is exactly the failure the budget exists to
 *                                 prevent.
 *   rows / raw events over cap  — the caps are what keep a result reducible.
 *   expensive commands          — `transaction`, `join`, `map` are flagged. They
 *                                 are not all equally bad: `transaction` in
 *                                 particular buffers events and is banned in most
 *                                 enterprises, so it is a REWRITE by default and
 *                                 the reason string says what to use instead.
 *
 * THE THREE OUTCOMES ARE NOT INTERCHANGEABLE
 *
 * ALLOW is a runnable query. REWRITE_REQUIRED is a query that is asking a
 * reasonable question and is too broad — the guard supplies the narrower form
 * itself, so the fix does not depend on anyone re-deriving it. DENY is a query
 * that is not permitted, and no rewrite is offered because the correct action is
 * to not ask it that way at all.
 *
 * The guard NEVER executes anything and never sees live data: it takes the
 * candidate, the intent, the budget and the environment profile, and returns a
 * decision. That is what makes it testable without Splunk (§1, §28).
 */

import type { SPLCandidate, GuardDecision, GuardReason, QueryBudget, QueryIntent } from "../types/query.ts"
import type { SplunkEnvironmentProfile } from "../types/telemetry.ts"
import { analyseSpl } from "../../permissions/spl-risk.ts"

/** Commands the guard treats as expensive, with the severity of each. */
const EXPENSIVE_COMMANDS: Readonly<Record<string, GuardReason["severity"]>> = {
  // Buffers events across a window and is banned outright in most houses.
  transaction: "rewrite",
  // Unbounded cross-product risk; legitimate but needs justification.
  join: "flag",
  // Runs a subsearch per input row; the classic accidental cost bomb.
  map: "flag",
}

export class QueryGuard {
  /**
   * §16's signature, plus the intent — which the guard needs in order to rewrite
   * TOWARD something. Rewriting without the intent would mean guessing what the
   * query was for, and a guard that guesses is a guard that can silently change
   * the question.
   */
  evaluate(
    candidate: SPLCandidate,
    intent: QueryIntent,
    budget: QueryBudget,
    environment: SplunkEnvironmentProfile,
  ): GuardDecision {
    const reasons: GuardReason[] = []
    const analysis = analyseSpl(candidate.spl, intent.stage === "EVIDENCE" ? "evidence" : "aggregate")

    // ── index scope ─────────────────────────────────────────────────────────
    const indexTerm = extractTerm(candidate.spl, "index")
    const usesWildcardIndex = analysis.usesAllIndexes || indexTerm === "*"

    if (usesWildcardIndex) {
      if (!budget.allowAllIndexes) {
        reasons.push({
          code: "index-wildcard",
          message:
            "query selects index=* while this budget does not allow all-index searches",
          severity: "deny",
          remedy: "name the specific index the intent selected",
        })
      } else {
        // Even where permitted, it is worth flagging: an all-index search is
        // almost never what the intent meant.
        reasons.push({
          code: "index-wildcard",
          message: "query selects index=*; permitted by budget but not scoped to the intent's index",
          severity: "flag",
        })
      }
    }

    if (indexTerm === undefined && !candidate.usesDataModel) {
      reasons.push({
        code: "all-indexes-not-allowed",
        message: "query names no index at all, which searches every readable index",
        severity: "deny",
        remedy: "add an explicit index term",
      })
    }

    // ── time bound ──────────────────────────────────────────────────────────
    const lookback = extractLookbackSeconds(candidate.spl)
    if (lookback === undefined) {
      reasons.push({
        code: "missing-time-bound",
        message: "query has no earliest/latest bound",
        severity: "deny",
        remedy: `bound the search, e.g. earliest=-${budget.maxLookbackSeconds}s`,
      })
    } else if (lookback > budget.maxLookbackSeconds) {
      reasons.push({
        code: "time-range-exceeds-budget",
        message: `query lookback ${lookback}s exceeds the budget of ${budget.maxLookbackSeconds}s`,
        severity: "deny",
        remedy: `reduce the lookback to at most ${budget.maxLookbackSeconds}s, or raise the budget deliberately`,
      })
    }

    // ── result volume ───────────────────────────────────────────────────────
    const intentRows = intent.stage === "EVIDENCE" ? 0 : inferRowRequest(candidate.spl)
    if (intentRows !== undefined && intentRows > budget.maxResultRows) {
      reasons.push({
        code: "too-many-result-rows",
        message: `query requests ${intentRows} rows, above the budget of ${budget.maxResultRows}`,
        severity: "deny",
        remedy: `lower the row count to ${budget.maxResultRows} or narrow the query`,
      })
    }

    // ── raw evidence ────────────────────────────────────────────────────────
    const rawRequest = rawEventRequest(candidate.spl, intent)
    if (rawRequest !== undefined) {
      if (!budget.allowRawEvidence) {
        reasons.push({
          code: "raw-evidence-not-allowed",
          message: "query retrieves raw events while this budget forbids raw evidence",
          severity: "deny",
          remedy: "use an aggregation stage, or raise the budget deliberately",
        })
      } else if (rawRequest > budget.maxRawEvents) {
        reasons.push({
          code: "too-many-raw-events",
          message: `query retrieves ${rawRequest} raw events, above the budget of ${budget.maxRawEvents}`,
          severity: "deny",
          remedy: `bound the raw retrieval to ${budget.maxRawEvents} events`,
        })
      } else if (rawRequest > budget.maxEvidenceSamples) {
        reasons.push({
          code: "too-many-raw-events",
          message: `query retrieves ${rawRequest} raw events, above the evidence sample cap of ${budget.maxEvidenceSamples}`,
          severity: "rewrite",
          remedy: `reduce to ${budget.maxEvidenceSamples} samples; the reducer would otherwise drop the excess without saying so`,
        })
      }
    }

    // ── expensive commands ──────────────────────────────────────────────────
    for (const [command, severity] of Object.entries(EXPENSIVE_COMMANDS)) {
      const present =
        (command === "transaction" && analysis.usesTransaction) ||
        (command === "join" && analysis.usesJoin) ||
        (command === "map" && analysis.usesMap)
      if (!present) continue
      reasons.push({
        code: "expensive-command",
        message: `query uses \`${command}\`${
          environment.guidelines.some((guideline) =>
            guideline.kind === "avoid-transaction" && command === "transaction",
          )
            ? ", which this enterprise's guidelines advise against"
            : ""
        }`,
        severity,
        remedy:
          command === "transaction"
            ? "replace transaction with stats over a bounded span"
            : `justify \`${command}\` explicitly or use an alternative`,
      })
    }

    // ── concurrency ─────────────────────────────────────────────────────────
    if (budget.maxConcurrentSearches < 1) {
      reasons.push({
        code: "concurrency-exceeds-budget",
        message: "budget allows no concurrent searches",
        severity: "deny",
      })
    }

    const status = determineStatus(reasons)
    const rewritten = status === "REWRITE_REQUIRED" ? rewrite(candidate.spl, reasons, budget) : undefined

    return {
      status,
      reasons,
      ...(rewritten !== undefined ? { rewrittenSpl: rewritten } : {}),
    }
  }
}

// ── decision ────────────────────────────────────────────────────────────────

/**
 * DENY beats REWRITE beats ALLOW.
 *
 * A flag is NOT a reason to rewrite: it is a record that the query uses
 * something worth a reviewer's attention. Making flags rewrite automatically
 * would mean `join` could never be used at all, which is a policy decision the
 * budget should make explicitly rather than the severity ladder making by
 * accident.
 */
function determineStatus(reasons: readonly GuardReason[]): GuardDecision["status"] {
  if (reasons.some((reason) => reason.severity === "deny")) return "DENY"
  if (reasons.some((reason) => reason.severity === "rewrite")) return "REWRITE_REQUIRED"
  return "ALLOW"
}

/**
 * Apply the mechanical fixes the guard itself proposed.
 *
 * Only two are mechanical: clamping the lookback to the budget, and replacing
 * `transaction` with `stats`. Everything else is a DENY with a remedy, because a
 * guard that rewrote an index scope or an entity filter would be inventing a
 * question rather than fixing a phrasing.
 */
function rewrite(
  spl: string,
  reasons: readonly GuardReason[],
  budget: QueryBudget,
): string {
  let out = spl

  if (reasons.some((reason) => reason.code === "time-range-exceeds-budget")) {
    out = out.replace(
      /earliest\s*=\s*"?-\d+[smhdw]/,
      `earliest=-${budget.maxLookbackSeconds}s`,
    )
  }

  if (reasons.some((reason) => reason.severity === "rewrite" && reason.code === "expensive-command")) {
    out = out.replace(/\|\s*transaction\b[^|]*/i, "| stats count by host_name user_name")
  }

  if (reasons.some((reason) => reason.code === "too-many-raw-events" && reason.severity === "rewrite")) {
    out = out.replace(/\|\s*head\s+\d+/i, `| head ${budget.maxEvidenceSamples}`)
  }

  return out
}

// ── minimal extraction (same discipline as the fake provider) ───────────────

export { extractLookbackSeconds }

function extractLookbackSeconds(spl: string): number | undefined {
  const match = /(?:earliest|earliest_time)\s*=\s*"?-(\d+)([smhdw])/.exec(spl)
  if (match === null) return undefined
  const amount = Number(match[1])
  const unit = match[2]
  const scale: Record<string, number> = { s: 1, m: 60, h: 3600, d: 86400, w: 604800 }
  const factor = unit === undefined ? undefined : scale[unit]
  if (factor === undefined || Number.isNaN(amount)) return undefined
  return amount * factor
}

function extractTerm(spl: string, key: string): string | undefined {
  const pattern = new RegExp(
    `(?:^|[\\s|(\\[])${key}\\s*=\\s*("([^"]*)"|'([^']*)'|([^\\s|)\\]"]+))`,
  )
  const match = pattern.exec(spl)
  if (match === null) return undefined
  return match[2] ?? match[3] ?? match[4]
}

/** `| head 5000` or `| stats count ... | head N` — an explicit row request. */
function inferRowRequest(spl: string): number | undefined {
  const match = /\|\s*head\s+(\d+)/i.exec(spl)
  if (match === null) return undefined
  const value = Number(match[1])
  return Number.isNaN(value) ? undefined : value
}

/**
 * A raw-event request, or `undefined` when the query is an aggregation.
 *
 * Two ways to be raw: the intent says so, or the query projects events instead
 * of counting them. Deriving it from the QUERY as well as the intent matters,
 * because a query that looks like an aggregation in its intent but has a `head`
 * instead of a `stats` is a raw request wearing the wrong label.
 */
function rawEventRequest(spl: string, intent: QueryIntent): number | undefined {
  const explicit = intent.stage === "EVIDENCE" || intent.stage === "VALIDATION"
  const looksRaw = !/\|\s*stats\b|\|\s*tstats\b|\|\s*timechart\b|\|\s*top\b/i.test(spl)
  if (!explicit && !looksRaw) return undefined

  const head = inferRowRequest(spl)
  if (head !== undefined) return head
  // A raw request with no explicit bound is unbounded — reported at the
  // budget's raw-event cap plus one so it is refused rather than silently clamped.
  return explicit ? Number.POSITIVE_INFINITY : undefined
}
