/**
 * `BacktestQueryAdapter` — the seam between a plan and the thing that executes.
 *
 * DET-01 Phase C, and the review's Finding 2. The seam exists because of one
 * asymmetry that is easy to get backwards:
 *
 *   the `DetectionIR`  is authoritative about the rule's TEXT
 *   the plan           is authoritative about the rule's NAMES on this estate
 *
 * Neither alone can produce a backtest query. The plan deliberately has nowhere
 * to put a query — that is what makes it inert — so the rule string must come
 * from the IR, which carries `sourceSpl` verbatim. But the IR is a reading of
 * the rule as WRITTEN, in documentation-era field names, and on an estate where
 * a field was renamed those names do not exist. The plan is what knows that.
 *
 * So this adapter takes both and does the one thing that needs both: it takes
 * the rule text from the IR, re-binds the window, and swaps the field names the
 * estate disagreed with.
 *
 * WHY NOT LET `BacktestEngine` CONSUME THE PLAN DIRECTLY
 *
 * Because the engine would then have to REGENERATE the rule string from the
 * plan's structured fields — `filters` joined into clauses, `grouping.by` turned
 * into a `stats` phrase. That is SPL generation, and it would live in a second
 * component after `SplOptimizer`, bypassing the escaping and admission gates
 * there. Phase A §13 names that failure: two things that generate SPL disagree
 * eventually, on the rule nobody tested. The adapter keeps generation where it
 * belongs and confines itself to substitution over text that already parses.
 *
 * WHAT THIS MODULE IS NOT ALLOWED TO DO
 *
 *   It does not generate new SPL grammar — no clause is constructed, no command
 *   is chosen, no stage is added. Every token it emits came from `sourceSpl`.
 *   It does not replace `SplOptimizer`; the string it returns is a CANDIDATE and
 *   still travels through the guard like any other.
 *   It does not choose a provider, open a connection, or execute anything. It is
 *   a pure function of three arguments and holds no field.
 *
 * A RENAMED FIELD IT CANNOT SUBSTITUTE IS A REFUSAL, NOT A GUESS
 *
 * `apply` returns `undefined` for a plan that cannot be expressed — a field the
 * estate renamed to something the rule text does not contain, a non-executable
 * datasource, no derivable time bound. The engine turns that into
 * `evaluable: false`. Substituting a plausible name would produce a query that
 * runs, returns rows, and answers a question about a different field: the
 * reassuring outcome this codebase refuses everywhere else.
 */

import type { QueryIntent, SPLCandidate } from "../types/query.ts"
import type { DetectionIR } from "./detection-ir.ts"
import type { DetectionQueryPlan } from "./detection-query-plan.ts"
import type { BacktestWindow } from "./backtest-window.ts"
import { termsOutsideQuotes } from "../planning/spl-text.ts"
import {
  isRefusal,
  renderWindow,
  trySearchWindow,
  type SearchWindow,
} from "../planning/search-window.ts"

/** Why a plan could not be turned into a runnable backtest. */
export interface BacktestQueryRefusal {
  /** A stable code, so a caller can branch on the reason rather than on prose. */
  code:
    | "plan-not-expressible"
    | "no-time-bound"
    | "field-name-unsubstitutable"
    | "no-projection"
  detail: string
}

/**
 * The result of a successful adaptation.
 *
 * `substitutions` is the audit trail: which documentation-era name became which
 * estate name, and where. It is returned rather than logged so a reviewer
 * reading a backtest result can see what the query was actually asked about —
 * and a test can assert that a plan naming `host` never reaches the SPL.
 */
export interface BacktestQueryAdaptation {
  candidate: SPLCandidate
  intent: QueryIntent
  substitutions: readonly FieldSubstitution[]
}

/** One name the estate disagreed with, and the replacement that was applied. */
export interface FieldSubstitution {
  /** The name the rule text uses — the documentation-era spelling. */
  from: string
  /** The name execution must use — the estate's physical spelling. */
  to: string
  /** How many occurrences in the rule text were replaced. */
  occurrences: number
}

/**
 * Ask the plan what the estate calls each field the rule reads.
 *
 * A field whose `state` is `renamed` has a `resolvedName` and the rule text must
 * use it. Every other state either keeps the requested name (`available`),
 * names nothing (`missing`, `conflicted` — the plan is not expressible and the
 * caller has already been refused), or says the reading is unknown
 * (`insufficient-coverage`, `unverified`) — in which case the requested name is
 * kept, because substituting a name nobody verified would be a guess wearing a
 * resolution's clothes.
 */
function substitutionsFor(ir: DetectionIR, plan: DetectionQueryPlan): readonly FieldSubstitution[] {
  const wanted = new Set([...ir.fieldsRead, ...ir.fieldsProjected])
  const substitutions: FieldSubstitution[] = []
  for (const requirement of plan.telemetry) {
    if (requirement.state !== "renamed") continue
    if (requirement.resolvedName === undefined) continue
    if (requirement.resolvedName === requirement.requested) continue
    // Only fields the rule text actually mentions can be substituted. A plan
    // carrying a requirement for a field the IR never names is describing
    // something this rule does not do, and rewriting a name that is not there
    // would be an invention.
    if (!wanted.has(requirement.requested)) continue
    substitutions.push({
      from: requirement.requested,
      to: requirement.resolvedName,
      occurrences: 0,
    })
  }
  return substitutions
}

/**
 * Replace whole-word occurrences of `from` with `to`, and count them.
 *
 * The boundary matters: a naive `replaceAll` turns `host` into `host_name`
 * inside `host_name` too, producing `host_name_name`, and inside the quoted
 * value `"host"` — where it is DATA the rule is matching, not a field name. The
 * lookarounds keep the substitution to identifier-shaped tokens that stand on
 * their own, and the quote pass below keeps it out of string literals.
 */
function substituteIdentifiers(spl: string, from: string, to: string): { spl: string; occurrences: number } {
  let occurrences = 0
  const pattern = new RegExp(`(?<![A-Za-z0-9_.])${escapeRegExp(from)}(?![A-Za-z0-9_])`, "g")
  const replaced = mapOutsideQuotes(spl, (segment) =>
    segment.replace(pattern, () => {
      occurrences += 1
      return to
    }),
  )
  return { spl: replaced, occurrences }
}

/**
 * Apply `change` to the parts of `text` that are not inside a quoted literal.
 *
 * The rule's quoted values are the rule's DATA — `process_name="host"` matches
 * an executable literally called `host`. Rewriting a name there would change
 * what the rule detects while leaving it looking intact, which is the worst
 * available outcome: a rule that runs, fires, and means something else.
 */
function mapOutsideQuotes(text: string, change: (segment: string) => string): string {
  let out = ""
  let segment = ""
  let quote: string | undefined
  for (const character of text) {
    if (quote !== undefined) {
      out += character
      if (character === quote) {
        quote = undefined
        out += change(segment)
        segment = ""
      }
      continue
    }
    if (character === '"' || character === "'") {
      out += change(segment)
      segment = ""
      out += character
      quote = character
      continue
    }
    segment += character
  }
  out += change(segment)
  return out
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
}

/**
 * The adapter. A pure function, deliberately not a class.
 *
 * It has no constructor and holds nothing between calls, so it cannot acquire a
 * provider, a budget or a cache by later refactor without the compiler noticing
 * that its shape changed. `BacktestEngine` orchestrates; this module decides the
 * two things the engine has no basis to decide — which text is the rule, and
 * which names the estate agreed to.
 */
export const backtestQueryAdapter = {
  /**
   * Turn an IR, a plan and a window into the query to run, or refuse.
   */
  apply(
    ir: DetectionIR,
    plan: DetectionQueryPlan,
    window: BacktestWindow,
  ): BacktestQueryAdaptation | BacktestQueryRefusal {
    if (!plan.datasource.expressible) {
      return {
        code: "plan-not-expressible",
        detail:
          plan.datasource.refusalReason ??
          "the plan found no executable datasource on this estate, so no query may be built",
      }
    }

    // TW-01: the WINDOW is the bound, and it is resolved to two instants before
    // any SPL exists. `plan.time.lookbackSeconds` used to be consulted first and
    // won when present — a reach taken from the plan, anchored to whatever the
    // server's clock said at execution time. The plan's time statement is still
    // checked, but as a CONSISTENCY question rather than as the bound: when it
    // names a lookback that disagrees with the interval the disjointness proof
    // covered, one of the two is wrong and this refuses rather than picking.
    const resolved = trySearchWindow(window.earliest, window.latest)
    if (isRefusal(resolved)) {
      return {
        code: "no-time-bound",
        detail:
          plan.time.refusalReason ??
          `the backtest window is not a usable interval (${resolved.refusal}), so the guard would refuse this query as unbounded`,
      }
    }
    const lookbackSeconds = resolved.widthSeconds
    if (
      plan.time.lookbackSeconds !== undefined &&
      plan.time.lookbackSeconds !== lookbackSeconds
    ) {
      return {
        code: "no-time-bound",
        detail:
          `the plan states a ${plan.time.lookbackSeconds}s bound but the proven backtest window ` +
          `spans ${lookbackSeconds}s; a backtest that runs over an interval other than the one its ` +
          `disjointness proof covered establishes nothing, so neither is used`,
      }
    }

    // ── the rule text, from the IR ──────────────────────────────────────────
    // The IR is authoritative about TEXT. `sourceSpl` is the rule verbatim, so
    // nothing here re-derives a clause: the only operation is the removal of the
    // time terms, which the window replaces.
    let spl = rebindWindow(ir.sourceSpl, resolved)
    spl = boundRawStage(spl, plan)

    // ── the estate's names, from the plan ───────────────────────────────────
    const applied: FieldSubstitution[] = []
    for (const substitution of substitutionsFor(ir, plan)) {
      const { spl: next, occurrences } = substituteIdentifiers(spl, substitution.from, substitution.to)
      if (occurrences === 0) {
        // The plan says this field is renamed on the estate, but the rule text
        // does not name it. Substituting nothing and continuing would ship a
        // query using a name the estate does not have; inventing a position for
        // it would be worse. Refuse, and say which field.
        return {
          code: "field-name-unsubstitutable",
          detail: `the plan resolved \`${substitution.from}\` to \`${substitution.to}\` on this estate, but the rule text does not name \`${substitution.from}\` outside a quoted literal, so the substitution cannot be applied`,
        }
      }
      spl = next
      applied.push({ ...substitution, occurrences })
    }

    const projection = projectionFor(ir, plan)
    if (projection.length === 0) {
      return {
        code: "no-projection",
        detail:
          "neither the rule nor the plan names a field the result is expected to carry, so the rows would describe nothing",
      }
    }

    const candidate: SPLCandidate = {
      id: `${ir.id}-backtest`,
      intentId: `${ir.id}-backtest-intent`,
      spl,
      window: resolved,
      appliedGuidelines: [],
      usesDataModel: false,
      rationale: [
        `re-bounded to the proven backtest window [${resolved.earliest} , ${resolved.latest}) as an absolute epoch pair, so the executed interval is the interval the disjointness proof covered`,
        ...applied.map(
          (substitution) =>
            `the estate calls \`${substitution.from}\` \`${substitution.to}\`; ${substitution.occurrences} occurrence(s) in the rule text were rewritten`,
        ),
      ],
    }

    const intent: QueryIntent = {
      id: `${ir.id}-backtest-intent`,
      hypothesisId: ir.candidateId,
      purpose: `backtest ${ir.candidateId} over a window disjoint from its generating evidence`,
      // §1.1: the concept is a NAME the plan carries, not a decision this
      // adapter makes. The plan's own field usage is the reason it is on the
      // intent at all — the analyser needs it to know what question the rows
      // are an answer to.
      concept: conceptFor(plan),
      stage: plan.evidence.stage,
      indexes: plan.datasource.index === undefined ? [] : [plan.datasource.index],
      ...(plan.datasource.sourcetype === undefined ? {} : { sourcetypes: [plan.datasource.sourcetype] }),
      timeRangeSeconds: lookbackSeconds,
      window: resolved,
      // PHYSICAL names only, already translated by the plan. This is the one
      // place the group-by trap is live: an intent carrying `host` here would
      // make the optimizer emit `stats count by host` on an estate that only
      // has `host_name`.
      groupBy: plan.grouping.mode === "count-by" ? plan.grouping.by : [],
      requiredFields: projection,
      provenance: { source: "derived", sourceId: "backtest-query-adapter", confidence: 0.6 },
    }

    return { candidate, intent, substitutions: applied }
  },
}

/**
 * Re-bind the rule to the window, surgically.
 *
 * Only the time terms are removed; every other clause survives verbatim. It
 * deliberately does NOT round-trip the SPL through a whitespace split-and-rejoin:
 * that mangles quoted values and separates a parenthesis from the term it
 * groups, producing a query that is not the rule.
 *
 * THE ABSOLUTE PAIR, AND WHY THE OLD FORM WAS A REAL DEFECT (D7)
 *
 * This emitted `earliest=-<width>s` and nothing else, on the reasoning that the
 * guard accepted only a relative form. The reasoning was wrong twice over.
 *
 * It was wrong about the guard: an absolute EPOCH bound was always accepted —
 * what `extractLookbackSeconds` cannot read is ISO 8601, which Splunk itself
 * rejects as a time term. And it was wrong about the arithmetic: with no
 * `latest`, the executed interval is `[anchor - width, anchor)`, which is NOT
 * the `[earliest, latest)` this function was handed. A backtest of 30 days
 * ending last March therefore searched the last 30 days ending NOW, and every
 * report said it had searched March. The window was "recorded on the result"
 * and never executed, which is exactly the divergence TW-01 exists to prevent.
 *
 * Now both bounds are rendered from the resolved window, so the interval that
 * runs and the interval the disjointness proof covered are the same two
 * instants by construction.
 *
 * The rule's own hunt-time bound is REMOVED rather than narrowed: keeping it
 * would re-contaminate the very window the disjointness proof established.
 */
function rebindWindow(sourceSpl: string, window: SearchWindow): string {
  const source = sourceSpl.replace(/^\s*search\s+/, "")
  const kept = termsOutsideQuotes(source)
    .filter((term) => !/^(earliest|latest)=/.test(term))
    .join(" ")
  return `search ${renderWindow(window)} ${kept}`.trim()
}

/**
 * Bound a raw-stage query, because the guard refuses an unbounded one.
 *
 * A rule that filters and PROJECTS is a raw-event query — `rawEventRequest` in
 * `query-guard.ts` reads `stage: "EVIDENCE"` as explicit, and with no `head` in
 * the text the request is `Infinity` and DENIED. That refusal is correct: an
 * unbounded backtest would pull every matching event out of the window.
 *
 * WHAT THIS IS AND IS NOT
 *
 * It appends `| head <n>` to a query that has no `stats`/`tstats`/`timechart`/
 * `top` and no `head` already. It is NOT a new stage, NOT a rewritten rule and
 * NOT a decision about the estate: it is the bound the guard's own remedy asks
 * for ("bound the raw retrieval to N events"), taken from the plan rather than
 * invented here.
 *
 * The engine's predecessor avoided this by declaring every backtest an
 * `AGGREGATION` regardless of what the rule did. That answered the guard with a
 * label the rule did not earn — a projection reported as an aggregation — and it
 * is why `stage` now comes from the plan's `evidence.stage`. A bounds truthfully
 * labelled beats a bound obtained by mislabelling.
 */
function boundRawStage(spl: string, plan: DetectionQueryPlan): string {
  if (plan.evidence.stage !== "EVIDENCE") return spl
  if (/\|\s*(stats|tstats|timechart|top|head)\b/i.test(spl)) return spl
  const limit = plan.evidence.projectionLimit
  if (limit === undefined) return spl
  return `${spl} | head ${limit}`
}

/**
 * `termsOutsideQuotes` now lives in `planning/spl-text.ts` and is imported above.
 *
 * It moved because `QueryGuard` needs the same reading and a second copy would
 * drift: the property that makes rebinding safe — `process_command_line="*IEX*"`
 * comes back whole, so removing a time term cannot cut a predicate in half — is
 * the same property that stops the guard reading a time term out of a quoted
 * value. One function, so the guard and the adapter cannot disagree about where
 * a term ends.
 */

/**
 * The window as a lookback, or `undefined` for an interval that is not usable.
 *
 * `Math.max(1, …)` is deliberately NOT applied here: a window whose bounds are
 * unparseable would silently become a one-second search, which runs, returns no
 * rows, and reads as "the rule is quiet". Absence is reported instead.
 */
function windowLookbackSeconds(window: BacktestWindow): number | undefined {
  const earliest = Date.parse(window.earliest)
  const latest = Date.parse(window.latest)
  if (Number.isNaN(earliest) || Number.isNaN(latest)) return undefined
  const seconds = Math.round((latest - earliest) / 1000)
  return seconds > 0 ? seconds : undefined
}

/** The fields the result is expected to carry — the rule's, or the plan's. */
function projectionFor(ir: DetectionIR, plan: DetectionQueryPlan): readonly string[] {
  if (ir.fieldsProjected.length > 0) return ir.fieldsProjected
  return plan.projection
}

/**
 * The concept the intent declares.
 *
 * The plan carries no `concept` field of its own — deliberately, because the
 * plan's business is names and bounds, not the semantic question the rows answer.
 * The one thing the plan DOES know that bears on it is the stage: an aggregation
 * plan is a volume question, an evidence plan is a behaviour question. So the
 * label is derived from the stage in one line rather than being a fourth
 * vocabulary this module invents.
 */
function conceptFor(plan: DetectionQueryPlan): string {
  return plan.evidence.stage === "AGGREGATION" ? "aggregate volume" : "process creation"
}
