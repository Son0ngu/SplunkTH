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
import { MAX_SEARCH_WINDOW_SECONDS } from "../types/query.ts"
import { analyseSpl } from "../../permissions/spl-risk.ts"
import { isBareFieldIdentifier, isSafeIndexOrSourcetype } from "./spl-text.ts"
import {
  effectiveMaxSeconds,
  estateAnchor,
  isRefusal,
  parseWindow,
  renderWindow,
  resolveWindow,
  sameWindow,
  trySearchWindow,
  windowContains,
  windowFromLookback,
} from "./search-window.ts"
import type { ParsedWindow, SearchWindow, WindowRefusal } from "./search-window.ts"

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

    // ── identifiers that will be INTERPOLATED ───────────────────────────────
    //
    // The guard is the second layer, not the first: the model-facing tools and
    // the action validator check the same strings. It is repeated here because
    // intent fields are composed into SPL by more than one writer, and a value
    // containing a pipe or whitespace turns a field name into a command. These
    // run after the wildcard checks so `index=*` keeps its own code.
    for (const index of intent.indexes) {
      // `*` is the all-index token, and it has its own check above; treating it
      // as an invalid identifier would deny a budget that explicitly allows it.
      if (index === "*") continue
      if (!isSafeIndexOrSourcetype(index)) {
        reasons.push({
          code: "invalid-identifier",
          message: `intent names index "${index}", which cannot be interpolated into SPL safely`,
          severity: "deny",
        })
      }
    }
    for (const sourcetype of intent.sourcetypes ?? []) {
      if (sourcetype === "*") continue
      if (!isSafeIndexOrSourcetype(sourcetype)) {
        reasons.push({
          code: "invalid-identifier",
          message: `intent names sourcetype "${sourcetype}", which cannot be interpolated into SPL safely`,
          severity: "deny",
        })
      }
    }
    for (const field of intent.groupBy) {
      if (!isBareFieldIdentifier(field)) {
        reasons.push({
          code: "invalid-identifier",
          message: `intent groups by "${field}", which is not a bare field identifier`,
          severity: "deny",
        })
      }
    }
    const shape = intent.aggregate
    const measured =
      shape === undefined ? [] : shape.kind === "profile" ? shape.fields : shape.kind === "distinct" || shape.kind === "max-length" ? [shape.field] : []
    for (const field of measured) {
      if (!isBareFieldIdentifier(field)) {
        reasons.push({
          code: "invalid-identifier",
          message: `intent measures "${field}", which is not a bare field identifier`,
          severity: "deny",
        })
      }
    }
    for (const field of intent.requiredFields) {
      if (!isBareFieldIdentifier(field)) {
        reasons.push({
          code: "invalid-identifier",
          message: `intent names required field "${field}", which is not a bare field identifier`,
          severity: "deny",
        })
      }
    }
    for (const entity of [...(intent.entities ?? []), ...(intent.exclude ?? [])]) {
      if (!isBareFieldIdentifier(entity.field)) {
        reasons.push({
          code: "invalid-identifier",
          message: `intent narrows on entity field "${entity.field}", which is not a bare field identifier`,
          severity: "deny",
        })
      }
    }

    // ── the time contract (TW-01) ───────────────────────────────────────────
    //
    // THE TYPED WINDOW IS THE SOURCE OF TRUTH, and the SPL's own terms are read
    // back only to VERIFY. That inversion is the whole of this block. Before it,
    // a regex over the SPL text was the mechanism: it scanned the raw string, so a
    // time-looking term inside a quoted value or a subsearch was read as the
    // query's bound, and it read `earliest=-30d latest=-29d` as thirty days when
    // the query means one day, twenty-nine days ago. The search ran either way and
    // the recorded window looked reasonable.
    //
    // Now the interval arrives as data, and the text has to AGREE with it. Because
    // every composer renders an absolute epoch pair, agreement is EQUALITY of two
    // integers rather than a re-resolution of a relative form.
    //
    // FOUR DISTINCT FAILURES, and they are kept apart because their remedies are:
    //
    //   no bound in the text            DENY  — the executed query would fall back
    //                                          to the server's own default window
    //   a bound that cannot be trusted  DENY  — the text contradicts itself
    //   a bound that is not the intent's DENY — the query is not the question
    //   a window past the ceiling       DENY  — never narrowed, never split
    const typed = intent.window
    const parsed = parseWindow(candidate.spl)
    const estateDomain = estateDomainOf(environment)

    let effective: SearchWindow | undefined

    if (typed !== undefined) {
      // The SPL must render EXACTLY this interval. A relative term cannot: it is
      // read against Splunk's clock, and this pipeline renders absolute pairs
      // precisely so that "the executed window is the recorded window" is a
      // checkable equality rather than a hope that two clocks agree.
      if (parsed.kind === "invalid") {
        reasons.push({
          code: "invalid-time-bound",
          message: `the query's time bound cannot be trusted: ${parsed.reason}`,
          severity: "deny",
          remedy: `render the window as an absolute epoch pair: ${renderWindow(typed)}`,
        })
      } else if (parsed.kind === "none") {
        // The dangerous one, and the reason it is checked at all: an intent that
        // states a window but a query that names none would be executed by Splunk
        // over its OWN default range. The recorded interval and the executed one
        // would differ, and both would look fine.
        reasons.push({
          code: "missing-time-bound",
          message:
            `the intent states the window ${typed.earliest}..${typed.latest}, but the query names ` +
            `no bound at all, so Splunk would run it over its own default range instead`,
          severity: "deny",
          remedy: `append \`${renderWindow(typed)}\``,
        })
      } else if (parsed.kind === "relative") {
        // A relative term can never equal an absolute window, and it is worth its
        // own message because the two readings differ by however much the estate's
        // present differs from the wall clock — which for this repository's corpus
        // is about ten years.
        reasons.push({
          code: "window-not-consistent",
          message:
            `the query bounds itself relatively (\`earliest=-${parsed.reachSeconds}s\`), which ` +
            `Splunk resolves against its own clock, while the intent states the absolute window ` +
            `${typed.earliest}..${typed.latest}`,
          severity: "deny",
          remedy: `render the intent's window with \`${renderWindow(typed)}\``,
        })
      } else {
        const rendered = trySearchWindow(parsed.earliest, parsed.latest)
        if (isRefusal(rendered)) {
          reasons.push({
            code: "invalid-time-bound",
            message: `the query's time bound cannot be trusted: ${rendered.refusal}`,
            severity: "deny",
          })
        } else if (!sameWindow(rendered, typed)) {
          reasons.push({
            code: "window-not-consistent",
            message:
              `the query runs over ${rendered.earliest}..${rendered.latest} ` +
              `(${rendered.widthSeconds}s), but the intent states ` +
              `${typed.earliest}..${typed.latest} (${typed.widthSeconds}s)`,
            severity: "deny",
            remedy: `render the intent's window with \`${renderWindow(typed)}\``,
          })
        }
      }
      effective = typed
    } else {
      // No typed window: this is foreign SPL — a caller's `BoundedQuery` — and the
      // only thing left is to read its bound. A relative form resolves against the
      // estate anchor; when the estate has its own present, that is refused rather
      // than resolved against a clock Splunk will not use.
      const resolved = resolveWindow(parsed, estateAnchor(environment))
      if (isRefusal(resolved)) {
        // A bound that is MISSING and a bound that was stated but cannot be used
        // are different instructions to whoever has to fix this. A relative term
        // against an anchored estate is the second kind: it named a bound, and the
        // bound is unusable here rather than absent.
        reasons.push({
          code: parsed.kind === "none" ? "missing-time-bound" : "invalid-time-bound",
          message: resolved.refusal,
          severity: "deny",
          remedy: missingBoundRemedy(parsed, environment, budget),
        })
      } else {
        effective = resolved
      }
    }

    if (effective !== undefined) {
      // ── the ceiling, and the budget beneath it ────────────────────────────
      //
      // BOTH are pushed when both are exceeded, and they are not the same claim.
      // The ceiling is policy no caller may pass; the budget is the operator's
      // statement of what they will pay. A window can be under one and over the
      // other, and a reader needs to know which.
      //
      // NEITHER IS REWRITTEN. The time budget used to carry a `rewrite()` branch
      // that was unreachable — the reason is pushed as a DENY, and DENY wins — so
      // no over-budget window has ever been narrowed and executed here. Narrowing
      // one silently would be the exact substitution the ceiling exists to forbid:
      // the hunt would report a smaller period than it was asked about, and a
      // miss would read as "no evidence" rather than "we searched less".
      const ceiling = effectiveMaxSeconds(budget)
      if (effective.widthSeconds > MAX_SEARCH_WINDOW_SECONDS) {
        reasons.push({
          code: "window-exceeds-hard-limit",
          message:
            `the window spans ${effective.widthSeconds}s, past the hard limit of ` +
            `${MAX_SEARCH_WINDOW_SECONDS}s (7 days)`,
          severity: "deny",
          remedy:
            `ask for at most ${MAX_SEARCH_WINDOW_SECONDS}s. This limit is not a budget and no ` +
            `budget, caller or configuration may raise it; the window is not shortened for you, ` +
            `because silently searching less than asked is a miss that looks like a negative`,
        })
      }

      if (effective.widthSeconds > budget.maxLookbackSeconds) {
        reasons.push({
          code: "time-range-exceeds-budget",
          message:
            `the window spans ${effective.widthSeconds}s, past the budget of ` +
            `${budget.maxLookbackSeconds}s (${ceiling}s with the hard limit applied)`,
          severity: "deny",
          remedy: `reduce the window to at most ${budget.maxLookbackSeconds}s, or raise the budget deliberately`,
        })
      }

      // ── and the estate's own domain ───────────────────────────────────────
      if (estateDomain !== undefined) {
        if (isRefusal(estateDomain)) {
          reasons.push({
            code: "window-outside-estate",
            message:
              `the configured estate domain is not a readable interval (${estateDomain.refusal}), ` +
              `so no window can be shown to lie inside it`,
            severity: "deny",
            remedy: "correct `estateWindow` in the environment profile",
          })
        } else if (!windowContains(estateDomain, effective)) {
          reasons.push({
            code: "window-outside-estate",
            message:
              `the window ${effective.earliest}..${effective.latest} is not inside the estate's ` +
              `domain ${estateDomain.earliest}..${estateDomain.latest}`,
            severity: "deny",
            remedy:
              `anchor the window inside the domain. A window outside it searches a period this ` +
              `estate does not occupy, which returns no rows for a reason that has nothing to ` +
              `do with the hunt`,
          })
        }
      }
    }

    // The RESOLVED window may be narrower than the reach the intent asked for:
    // `windowForIntent` clamps a reach to the budget before a window exists. The
    // clamped query would search less than the caller asked about, and a miss
    // inside the unsearched part would read as a negative — so the REQUEST is
    // refused here even though the window itself is now within the budget.
    if (
      intent.timeRangeSeconds !== undefined &&
      intent.timeRangeSeconds > budget.maxLookbackSeconds &&
      !reasons.some((reason) => reason.code === "time-range-exceeds-budget")
    ) {
      reasons.push({
        code: "time-range-exceeds-budget",
        message:
          `the intent asks for ${intent.timeRangeSeconds}s, past the budget of ` +
          `${budget.maxLookbackSeconds}s; the window was clamped before the query was built, ` +
          `which would search less than it was asked about`,
        severity: "deny",
        remedy: `reduce the request to at most ${budget.maxLookbackSeconds}s, or raise the budget deliberately`,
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

    // ── commands that write, exfiltrate, or execute ────────────────────────
    //
    // A composer in this repository emits none of these, so their presence
    // means the SPL arrived by a path the pipeline does not own. `stripLiterals`
    // has already removed quoted values, so `status="delete"` is data, not a
    // command.
    for (const command of analysis.forbiddenCommands) {
      reasons.push({
        code: "forbidden-command",
        message:
          `query uses \`${command}\`, which writes, exfiltrates, or executes on the backend; ` +
          `no pipeline-generated query uses it`,
        severity: "deny",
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

  if (reasons.some((reason) => reason.severity === "rewrite" && reason.code === "expensive-command")) {
    out = out.replace(/\|\s*transaction\b[^|]*/i, "| stats count by host_name user_name")
  }

  if (reasons.some((reason) => reason.code === "too-many-raw-events" && reason.severity === "rewrite")) {
    out = out.replace(/\|\s*head\s+\d+/i, `| head ${budget.maxEvidenceSamples}`)
  }

  return out
}

/**
 * The estate's configured domain, as an interval — or `undefined` when none is
 * configured, or a refusal when the configured one is not a readable interval.
 *
 * Absent means "the present is the wall clock" and nothing is checked, which is
 * the honest reading for an estate being searched as it is lived in. A domain that
 * is PRESENT but unreadable is the opposite case and is not treated as absent:
 * silently ignoring a typo in configuration would search a different period than
 * the one recorded, which is the failure this whole contract exists to remove.
 */
function estateDomainOf(
  environment: SplunkEnvironmentProfile,
): SearchWindow | WindowRefusal | undefined {
  const configured = environment.estateWindow
  if (configured === undefined) return undefined
  return trySearchWindow(configured.earliest, configured.latest)
}

/**
 * What to tell a caller whose query names no usable bound.
 *
 * Two cases, because they are two problems. `invalid` means the query DID name a
 * bound and it cannot be trusted, so telling its author to "add a bound" would
 * send them to fix something that is not wrong. The other case gets a concrete
 * example, anchored to this estate and clamped to the ceiling, because a remedy
 * that says "bound the search" and no more invites the reader to reach for
 * `earliest=-30d` — which is over the ceiling and would be refused again.
 */
function missingBoundRemedy(
  parsed: ParsedWindow,
  environment: SplunkEnvironmentProfile,
  budget: QueryBudget,
): string {
  if (parsed.kind === "invalid") {
    return (
      "correct the bound rather than adding one: the query names a time term that cannot be " +
      "resolved, so the interval it would run over is not knowable from the text"
    )
  }

  const widest = effectiveMaxSeconds(budget)
  const example = windowFromLookback(widest, environment, budget)
  if (isRefusal(example)) {
    return `bound the search over at most ${widest}s, rendered as an absolute epoch pair`
  }
  return (
    `bound the search, e.g. \`${renderWindow(example)}\` — the widest allowed window, ` +
    `anchored to this estate's own present`
  )
}

// ── minimal extraction (same discipline as the fake provider) ───────────────
/**
 * `extractLookbackSeconds` used to be defined here AND in
 * `fake-splunk-provider.ts`, as two byte-identical regexes with two separate
 * `scale` tables. It now comes from `search-window.ts`, so the two callers cannot
 * drift apart about what the same query's time term means.
 *
 * The guard itself no longer calls it — the time block above reads `parseWindow`
 * directly, because it needs the difference between "did not say" and "said
 * something contradictory", which a reach-only reader flattens away.
 */
export { extractLookbackSeconds } from "./search-window.ts"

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
  const looksRaw = !/\|\s*stats\b|\|\s*tstats\b|\|\s*timechart\b|\|\s*top\b|\|\s*fieldsummary\b/i.test(spl)
  if (!explicit && !looksRaw) return undefined

  const head = inferRowRequest(spl)
  if (head !== undefined) return head
  // A raw request with no explicit bound is unbounded — reported at the
  // budget's raw-event cap plus one so it is refused rather than silently clamped.
  return explicit ? Number.POSITIVE_INFINITY : undefined
}
