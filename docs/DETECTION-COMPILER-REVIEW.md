# DET-01 Phase C — design review

> **Design review only.** No source file is changed, no test is added and no
> commit is made. This document reviews
> [DETECTION-COMPILER-DESIGN.md](DETECTION-COMPILER-DESIGN.md) before any of it
> is implemented.

Three questions were asked. Each is answered against the code rather than
against the design document's own claims, because the design document is the
thing under review and cannot be its own witness.

**Summary of findings:**

| # | Question | Verdict |
|---|---|---|
| 1 | Should `DetectionCompiler` receive `QueryBudget`? | **No — it should not.** The design document is wrong. Recommend removing `budget` from `CompileInput` and from `DetectionValidationContext`. |
| 2 | Backtest seam: direct consumption or adapter? | **Adapter, and not the one the design proposes.** The design's proposed seam would move SPL generation into the compiler. |
| 3 | Is `DetectionQueryPlan` complete? | **Nearly — it cannot represent coverage drift as a *plan-level* fact, and `PlanGrouping` is undefined.** One required addition, one required definition. |

---

## 1. Should `DetectionCompiler` receive `QueryBudget`?

### 1.1 The design's answer, and why it is wrong

`DETECTION-COMPILER-DESIGN.md` §2.2 lists among the compiler's allowed
dependencies:

> - `QueryBudget` (read-only; the bound the plan must respect)

and §4's `CompileInput` carries `budget: QueryBudget`.

That phrasing — *"the bound the plan must respect"* — is the tell. A bound a
plan must **respect** is a ceiling a *later* component adjudicates against. A
bound a plan must **be derived from** is a different thing. The design blurred
the two, and the blur is what admits the budget into the compiler.

Reading the code settles it.

### 1.2 What `QueryBudget` is in this codebase: a ceiling, not an input

Every one of the eight fields is consumed by `QueryGuard` as a **threshold that
produces a violation**, never as a value a planner derives a query from. From
[query-guard.ts:112-186](../src/threat-hunting/planning/query-guard.ts#L112-L186):

| Line | Reading | Direction |
|---|---|---|
| 77 | `if (!budget.allowAllIndexes)` | refusal |
| 114 | `else if (lookback > budget.maxLookbackSeconds)` | **DENY**, not a clamp |
| 125 | `if (intentRows !== undefined && intentRows > budget.maxResultRows)` | **DENY** |
| 137 | `if (!budget.allowRawEvidence)` | refusal |
| 144, 151 | `rawRequest > budget.maxRawEvents` / `> budget.maxEvidenceSamples` | **DENY** |
| 186 | `if (budget.maxConcurrentSearches < 1)` | refusal |

Note line 114 specifically. A query whose lookback exceeds the budget is
**refused**, with the remedy text *"reduce the lookback to at most N s, or raise
the budget deliberately"*. The guard does not silently clamp it. That is the
behaviour of an adjudicator, not of a bound that shapes a plan.

The one place the budget *does* act as an input is
[hunt-controller.ts:1575](../src/threat-hunting/autonomy/hunt-controller.ts#L1575):

```ts
#clampTimeRange(requested: number, reconciled: ReconciledEnvironment): number {
  const bounds = [requested, this.#queryBudget.maxLookbackSeconds, this.#defaultLookbackSeconds]
  ...
}
```

and this confirms the model rather than contradicting it — the comment above it
reads: *"The planner's number is an **INPUT** to this function, never its
result."* The planner chooses; the budget caps the choice; the guard refuses if
the cap is still exceeded. Three roles, three components, no overlap.

### 1.3 The decisive evidence: no planning stage takes a budget

`QueryPlanner` **does not take a `QueryBudget`.** Neither does `SplOptimizer`.
Verified:

```
grep -n "budget\|QueryBudget" src/threat-hunting/planning/query-planner.ts
  → (no matches)
```

`SplOptimizer` mentions a budget only in prose, and the prose says the opposite
of what the design assumes
([spl-optimizer.ts:55-58](../src/threat-hunting/planning/spl-optimizer.ts#L55-L58)):

> *"Passed in from the RUNNING BUDGET rather than fixed here, because the
> optimizer does not own the limit... The default is a preview-only figure for
> callers with **no budget in hand**; the guard still enforces the real cap."*

So the two components that actually shape a query — the planner and the
optimizer — are constructed without a budget. The budget arrives only at the
guard and at the controller's clamping helper. A `DetectionCompiler` holding one
would be the **first planning-stage component in this codebase to do so**, and
the reason none of the others do is not accident.

And the bound the design says the compiler needs is not on the budget anyway.
`spl-optimizer.ts:98`:

```ts
const lookback = intent.timeRangeSeconds
```

The lookback comes from the **intent**, whose field is documented as
*"`undefined` means UNBOUNDED... It is deliberately not defaulted here — a
default would hide the fact that nobody chose"*
([types/query.ts](../src/threat-hunting/types/query.ts)). The compiler does not
need the budget to know the bound; the bound is a thing a plan *states* and the
guard *adjudicates*.

### 1.4 A second reason, which is stronger

The design's §7.2 says, correctly:

> The compiler does not own a guard, does not evaluate one, and does not see a
> `GuardDecision`. If it did, it would hold the policy that §5 of Phase A
> assigns to one component.

Handing the compiler the budget **partially defeats that separation without
defeating the letter of it.** A compiler holding `QueryBudget.maxLookbackSeconds`
can pre-satisfy the guard: it can derive a lookback that will pass, and thereby
never see a `DENY`. The compiler would not *hold* the policy, but it would hold
the policy's **only numeric input**, which is enough to make the guard's refusal
path unreachable from the compiler's plans.

Phase A's §5 assigns the guard the policy for a reason stated in QUERY-PIPELINE:
*"A guard is not a suggestion"* and *"Do not rely on the prompt saying 'please
write efficient SPL'"*. The analogous failure here is a compiler that never
produces a plan the guard would refuse — which is not safety, it is the absence
of evidence that the guard works.

### 1.5 Recommendation

**Remove `budget` from `CompileInput`.** The compiler needs a bound, and it
should obtain it from the place the planner obtains it:

| The compiler needs | Where it comes from | Whose decision it is |
|---|---|---|
| the retention bound | `ReconciledEnvironment.retention[].selectedPlanningBoundSeconds` | the reconciler's |
| the environment's planning bound | `ReconciledEnvironment.planningBoundSeconds` | the reconciler's |
| the backtest window | the `BacktestWindow` argument | `proposeBacktest`'s |

`PlanTimeConstraint.source` should therefore lose `"budget-ceiling"` as an
admissible value for a *compiler-produced* plan, or keep it and mark such a plan
`openQuestions`. The design's §3.3 lists three sources; only two belong to the
compiler.

**Also remove `queryBudget` from `DetectionValidationContext`.** This is
pre-existing, not introduced by Phase C, but it is the same mistake and it is
already in shipped code
([detection-validator.ts:99](../src/threat-hunting/detection/detection-validator.ts#L99)):

```
grep -c "queryBudget" src/threat-hunting/detection/detection-validator.ts
  → 1
```

The single occurrence is the declaration. **The validator never reads it.** It
was inherited from Phase A's proposed shape (§3 of DETECTION-ARCHITECTURE.md),
and it has been dead since it was written. Phase C is the right time to remove
it, and doing so is a strictly smaller change than adding a second copy of it to
the compiler.

### 1.6 A test that would have caught this

The design should carry an assertion in the shape Phase B already uses for the
validator/guard agreement: a plan produced from a compiler *without* a budget
must pass `QueryGuard.evaluate` under a budget the compiler never saw, or be
refused by it. If the compiler is pre-satisfying the guard, the refusal case
becomes unreachable and the test fails.

---

## 2. The `BacktestEngine` integration seam

### 2.1 The two candidates, stated precisely

**Current** ([backtest-engine.ts:178-232](../src/threat-hunting/detection/backtest-engine.ts#L178-L232)):
`BacktestEngine.#build(ir, window, coverage)` mints `SPLCandidate` + `QueryIntent`
directly, by rebound-string surgery on `ir.sourceSpl`.

**Proposed** (design §7.3): `BacktestEngine` takes a `DetectionQueryPlan` and
builds the candidate *"from the plan's resolved names"*.

### 2.2 The design's proposal is right about the problem

The problem it identifies is real and I verified it. `BacktestEngine.#build`
builds its `QueryIntent` from two IR fields
([backtest-engine.ts:208-229](../src/threat-hunting/detection/backtest-engine.ts#L208-L229)):

```ts
indexes: ir.search.indexes,
sourcetypes: ir.search.sourcetypes,
```

`ir.search.indexes` are the names the **rule text** spells — the documentation-era
names. If the reconciler marked that name `schema-drift`, the plan's resolved
name is different, and the backtest executes against a name the estate does not
have. The result is `firings: 0, evaluable: true`, which reads as *"the rule did
not fire"* — and the design is right that this is a latent defect worth fixing.

### 2.3 But the design's seam is the wrong one, for a reason it already knows

§1.1 of the design argues, correctly, that **SPL is born in
`SplOptimizer.optimize`** and that this is the boundary the design must respect.
Now look at what replacing `ir` with a plan in `#build` actually changes.

The current code rebinds SPL by string surgery:

```ts
const source = ir.sourceSpl.replace(/^\s*search\s+/, "")
const kept = termsOutsideQuotes(source)
  .filter((term) => !/^(earliest|latest)=/.test(term))
  .join(" ")
const spl = `search earliest=-${lookbackSeconds}s ${kept}`.trim()
```

It can do this **because `DetectionIR` carries `sourceSpl`** — the rule text,
verbatim. A `DetectionQueryPlan` deliberately does **not** carry the rule text
(§3: *"the type has nowhere to put a query"*). So a `BacktestEngine` that
consumed a plan directly would have to **rebuild the rule string from the
plan's `filters`, `exclusions`, `grouping` and `projection`** — which is
string-generation of a query, i.e. SPL generation, inside `BacktestEngine`.

That is a strictly worse outcome than the defect being fixed:

- It puts SPL generation in a **second** component, after §1.1 of the design
  argued there is exactly one place for it.
- It bypasses `SplOptimizer`'s own guarantees — *"the optimizer never invents an
  index or a field"*, entity escaping via `escapeSplValue`, the `tstats`
  admission gates.
- It would be a second implementation of the grammar, which Phase A §13
  (`"it must be the only parser"`) names as the failure mode.

The design's §7.3 says the engine *"keeps everything else: the lookback-as-relative
expression, the quote-aware rebinding"*. That sentence is the admission: **the
quote-aware rebinding only exists because there is a string to rebind.** Keep
the rebinding and you must keep `sourceSpl`; drop `sourceSpl` and you must
generate SPL. The design cannot have both, and it currently claims both.

### 2.4 Recommendation: an adapter, and the plan's job is *names*, not *text*

The seam should be split by what each side is actually authoritative about:

```
DetectionIR  ────────────────► carries sourceSpl (the rule text)
     │
     ├── DetectionCompiler ──► DetectionQueryPlan (resolved NAMES, no text)
     │                                    │
     └────────────────────────────────────┤
                                          ▼
                            BacktestQueryAdapter
                            · takes (ir, plan, window)
                            · rebinds ir.sourceSpl's time terms   ← text surgery stays here
                            · substitutes plan's resolved names   ← names come from the plan
                            · emits (SPLCandidate, QueryIntent)
                                          │
                                          ▼
                                   QueryGuard → execute
```

The adapter is the answer to *"directly or through an adapter?"*: **through an
adapter**, because the two inputs are authoritative about different things and
neither alone is sufficient.

- The **IR** is authoritative about the rule's **text** — it is the only thing
  that has it, and the rebinding needs it.
- The **plan** is authoritative about the rule's **names on this estate** —
  index, sourcetype, field spellings — which is exactly what the IR's
  documentation-era names cannot be trusted for.

`BacktestEngine.#build` shrinks to a call to the adapter plus the intent
construction. The adapter is where the name substitution happens, and it is a
small, testable, pure function whose input is `(ir, plan, window)`.

**Note that the design already contains this insight without drawing the
conclusion.** §8's table says the compiler's job is to answer *"how can this
detection be represented as a bounded query plan?"* and that the two components
*"share inputs (`DetectionIR`, `ReconciledEnvironment`)"*. The adapter is the
thing that holds both at once. What the design lacks is the statement that
**nothing consumes the plan alone** — the plan is a companion to the IR, not a
replacement for it.

### 2.5 The one thing that must not happen

The adapter must not become a second `SplOptimizer`. Its scope is exactly:
**substitute names, rebind time, emit.** It must not decide stages, choose
commands, add projections, or consult a data model. If it starts making
decisions, two components are minting queries and the design's own §1.1 argument
is undone.

A source-scan test in the style Phase B already uses (asserting `BacktestEngine`
never mints a `GuardedSearch`) can assert the adapter imports no data-model
consumer and emits no command beyond `fields`.

---

## 3. Is `DetectionQueryPlan` complete?

The design's §10 claims the criteria are met. Checked field by field against
§3's proposed shape.

| Required by the question | Representable? | Where | Verdict |
|---|---|---|---|
| schema drift | yes | `PlanSubjectReading.state = "schema-drift"` + `PlanFieldRequirement.resolvedName` vs `requested` | **complete** |
| coverage drift | **partially** | `PlanFieldRequirement.coverage` + `state = "insufficient-coverage"` | **gap — see 3.1** |
| missing telemetry | yes | `PlanFieldState = "missing"`, distinct from `"unverified"` | **complete** |
| reconciliation state | yes | `ReconciliationState` reused verbatim | **complete** |
| grouping requirements | **no** | `grouping: PlanGrouping` | **undefined — see 3.2** |
| evidence expectations | yes | `PlanEvidenceRequirement` incl. `zeroRowsMeans` | **complete** |
| no SPL | yes | no string field could be a query | **complete** |
| no provider dependency | yes | §2.3 forbidden list | **complete** |
| no execution capability | yes | §6 four impossibilities | **complete** |

Two gaps. Neither is fatal; both are fixable in the design document before
implementation.

### 3.1 Coverage drift is representable per field but not per subject

`PlanFieldRequirement.coverage?: number` carries the number, and
`state = "insufficient-coverage"` carries the verdict. That covers the
per-field case, which is the one that gates a query.

What it does not cover is that **coverage drift is a plan-level fact with a
plan-level consequence.** The reconciler's whole finding in the `coverage-drift`
case is that the *estate* is sparser than the *documentation* — and that has a
consequence the plan needs to state, because it changes what a zero-row result
means. A rule that fires zero times on a field present on 3% of events has
**not** been refuted; the estate could not have shown it.

The design already has the right home for this and does not use it.
`PlanEvidenceRequirement.zeroRowsMeans` is computed *"from coverage"* per §3.4 —
but a single plan-wide `"refuted" | "inconclusive"` cannot be computed from a
per-field array without the compiler collapsing them, and the collapse would be
exactly the `#coverageInsufficient` defect SAFETY.md records (`""` reading as
"coverage was fine").

**Recommendation:** add the drift reading as a first-class plan field, sourced
from the existing vocabulary rather than a new one:

```ts
export interface PlanCoverageReading {
  /** The reconciler's finding, not a re-derivation. */
  state: ReconciliationState          // "coverage-drift" | "aligned" | ...
  /** The coverage the planner must assume — the LOWER of the two planes. */
  assumedCoverage?: number
  /** What the documentation claimed, retained so a reader sees the gap. */
  documentedCoverage?: number
  /** Observed live, when observed. */
  liveCoverage?: number
  recordId?: string
}
```

on `DetectionQueryPlan`, and require `zeroRowsMeans` to be derived from it. The
`RetentionDecision` pattern at
[reconciliation/types.ts:154-171](../src/threat-hunting/reconciliation/types.ts#L154-L171)
is the precedent: three numbers kept apart (*"what knowledge claimed, what live
demonstrated, and the bound the planner must respect... a reader can see the
document said 90 days while the index only holds 30"*). Coverage needs the same
three-part treatment and currently has one part.

Note also the trap the design's §5.3 flags but does not resolve:
`ReconciledField.coverage` is optional, and `mismatch` conflates *below floor*
with *present but no samples*. A coverage reading that is `undefined` because it
was never measured is **not** zero coverage. The plan must preserve
`undefined ≠ 0` here as it does for `planningBoundSeconds`.

### 3.2 `PlanGrouping` is referenced and never defined

`DetectionQueryPlan.grouping` is typed `PlanGrouping`, and the design never
defines it. This is the same class of omission the Phase A review found in
`FalsePositiveSummary` and `ExistingEvaluation` — a type named in a position of
structural importance with no shape.

It matters more than a missing definition usually would, because grouping is
where the **group-by translation** trap lives, and the design's §3.1 claims to
have handled mapping but grouping is where a mapping mistake actually reaches
the query.

From the TH7 work, the trap: a planner's *concept* name (`host`) must be
translated to the estate's *physical* name (`host_name`) before it reaches
`stats count by`. `QueryIntent.groupBy` carries the **translated** field for
this reason. A plan that carried the concept name would reintroduce the defect
at a new layer.

**Recommendation — define it in the translated vocabulary, with the usage
distinction the validator already makes:**

```ts
export interface PlanGrouping {
  /** Whether the plan aggregates at all. `"none"` is a real answer, not an omission. */
  mode: "none" | "count-by"
  /**
   * The estate's PHYSICAL field names, already translated. Never a concept name:
   * a concept name here is the group-by defect the TH7 work removed.
   */
  by: readonly string[]
  /** The coverage floor each grouped field must clear. Grouping is stricter than filtering. */
  floor: number                              // MIN_GROUPBY_COVERAGE = 0.5
  /** Fields that clear the filter floor but not the grouping floor, recorded rather than dropped. */
  belowGroupingFloor: readonly string[]
}
```

`belowGroupingFloor` is the part worth arguing for. `DetectionValidator` already
gates grouping at `MIN_GROUPBY_COVERAGE` and filtering at a lower bar
([detection-validator.ts:219-228](../src/threat-hunting/detection/detection-validator.ts#L219-L228)),
so a field can legitimately be usable for a filter and not for a group-by. A
plan that silently dropped such a field would understate what the rule does; a
plan that *recorded* it gives the reviewer the reason the grouping is narrower
than the rule.

### 3.3 Two smaller notes

**`PlanFilter` is also undefined.** Same issue, lower stakes — but `exclusions`
being typed `readonly PlanFilter[]` before `PlanFilter` exists means the shape
that carries the rule's *discriminating* content is unspecified. It should at
minimum carry `field`, `operator` and `value` in the vocabulary `IRPredicate`
already uses, so that a filter in a plan and a predicate in an IR can be
compared rather than merely coexisting.

**`PlanEvidenceRequirement.stage` is `"AGGREGATION" | "EVIDENCE"` but
`SearchStage` has four members** (`DISCOVERY | AGGREGATION | CANDIDATE |
EVIDENCE`). Narrowing is probably right for a *backtest* — but it should be
stated as a deliberate narrowing rather than a re-declaration of the type, or a
later reader will assume `SearchStage` and be wrong. Using
`Extract<SearchStage, "AGGREGATION" | "EVIDENCE">` would say it in the type.

---

## 4. What the review changes, and what it does not

| Finding | Effect on the design |
|---|---|
| Drop `budget` from `CompileInput` (§1) | **Design change required.** Removes the compiler's ability to pre-satisfy the guard. |
| Drop `queryBudget` from `DetectionValidationContext` (§1.5) | **Pre-existing dead field.** Separate small change; Phase C is the right moment. |
| Backtest seam is an adapter, not direct consumption (§2) | **Design change required.** The design's §7.3 as written would move SPL generation into `BacktestEngine`. |
| Add `PlanCoverageReading` (§3.1) | **Addition required** for the design's own `zeroRowsMeans` claim to hold. |
| Define `PlanGrouping` (§3.2) | **Definition required**; the design's §3.1 mapping claim is incomplete without it. |
| Define `PlanFilter` (§3.3) | **Definition required**; lower stakes. |
| `stage` narrowed from `SearchStage` (§3.3) | Clarification only. |

**What the review does not change:** the design's two refusals in §0. Invariant
I1 holds — no model authors a rule — and the `DetectionIR` the compiler consumes
is the parser-produced one that exists. Both were verified independently here:
`DetectionBuilder.#detectionSpl` at
[detection-builder.ts:158](../src/threat-hunting/detection/detection-builder.ts#L158)
is the single mint, and `parseDetection` is the single parser. Nothing in this
review reopens either.

**And one thing worth stating plainly:** none of these findings is a reason to
reconsider the shape of Phase C. The compiler as a pure, model-free,
non-executing leaf that reuses `ReconciliationState` rather than inventing a
parallel vocabulary is right, and §5 of the design is the strongest part of it.
The findings are all about *what the compiler is handed* and *what its plan must
be able to say* — the boundary and the payload, not the component.

---

## 5. Implementation outcome (Phase C, as built)

All seven findings were actioned. What was built, and the two places the code
departed from both this review and the design.

### Files

| File | What it is |
|---|---|
| `src/threat-hunting/detection/detection-query-plan.ts` | the inert plan — §3.1/§3.2/§3.3 satisfied |
| `src/threat-hunting/detection/detection-compiler.ts` | `DetectionCompiler.compile(CompileInput)` — Finding 1 applied |
| `src/threat-hunting/detection/backtest-query-adapter.ts` | `BacktestQueryAdapter` — Finding 2 applied |
| `src/threat-hunting/detection/backtest-engine.ts` | `#build` deleted; `run(ir, window, plan)` orchestrates the adapter |
| `src/threat-hunting/detection/detection-validator.ts` | dead `queryBudget` field removed |

`QueryBudget` appears in none of the three new modules, and a source-scan test
asserts that — including its field names, so a later author cannot reintroduce
the ceiling sideways. `CompileInput` also drops the design's separate
`environment: SplunkEnvironmentProfile`, because it is reachable as
`reconciled.profile`; passing both invited the two to disagree about one estate.

### The departure this review did not foresee: the raw-stage bound

`rawEventRequest` in `query-guard.ts` treats `stage: "EVIDENCE"` as an explicit
raw request, and with no `head` in the text the request is `Infinity` — DENY.
A rule that filters and projects is exactly that shape, so the honest stage the
plan now computes produced a query the guard refused.

The old `#build` had been avoiding this by declaring every backtest
`AGGREGATION`. That was not a policy, it was a label chosen to get past the
guard — the query projected raw events and called itself an aggregation.

The fix is in the adapter: for a raw stage it appends `| head <n>`, where `n` is
`plan.evidence.projectionLimit` — the bound the guard's own remedy asks for. The
guard then adjudicates a truthfully labelled query; on the phase-B estate it
returns `REWRITE_REQUIRED` with its own rewritten SPL. `projectionLimit` is NOT
a budget: the compiler never sees `maxRawEvents`, so it cannot choose a number
the guard would accept, only offer one the guard may refuse. A test asserts a
tight budget still produces a refusal, which is the assertion Finding 1 exists
to make possible.

### Definition of done

- `npm run typecheck` — exit 0
- `npm test` — **591/591**, 0 fail (581 baseline + 10 new Phase C tests)
- Guard still the only execution gate: the adapter mints no `GuardedSearch`,
  holds no provider, and the engine's one `guard.evaluate` call is unchanged.

---

## 6. Phase D — what a backtest MEANS, as built

Phase C closed the seam between plan and execution. Phase D closes the last
edge: the pipeline could produce a `BacktestResult` and a `CostEstimate`, but
nothing in the repository read either one. Two new modules and one changed
boundary.

### `backtest-outcome.ts` — the four-way separation

`BacktestResult.firings` is `0` in three unrelated situations: the rule was
tested and stayed quiet, it was tested on telemetry too thin to have shown it,
and it was never tested at all (the engine's `refused` path sets the count to
`0` deliberately). A reader handed only the count reports the first, every time.
That is the `#coverageInsufficient` defect SAFETY.md records as shipped.

So the count is never read alone. `classifyBacktest(result, plan?)` returns a
closed union — `matched | no-firing | inconclusive | not-run` — and the branch
ORDER is the safety property: `evaluable` is read before `firings`, which is
what makes "the rule did not fire" unreachable for a rule that never ran. This
was verified by injecting the opposite order and confirming three tests fail.

Two design decisions worth naming:

**Adequacy comes from the plan, not from `BacktestResult.coverage`.** The
engine's `coverageFrom` marks every field `available: true` with a fixed
sentence describing the RULE, not the estate. Reading adequacy out of it would
make every backtest adequate by construction and `inconclusive` unreachable — a
comfortable bug, where the union looks complete and one member can never be
produced. The plan is where the estate reading lives (`PlanCoverageReading`,
`PlanEvidenceRequirement.zeroRowsMeans` computed before execution).

**A missing plan is `unknown`, not `adequate`.** With no plan the estate
coverage is unmeasured, and unmeasured is not adequate. The default points at
the unsafe direction being impossible rather than convenient.

### `cost-reading.ts` — "unknown cost != zero cost", without making cost a gate

§7 of DETECTION-ARCHITECTURE.md is explicit that cost is **not** a gate:
*"an expensive rule is not an invalid rule… making cost a validator refusal
would mean the validator is quietly a policy about budgets."* So `readCost`
contains no threshold, no budget, and no comparison of a figure against
anything. It refuses exactly two inputs, both of which are the estimate
disagreeing with itself:

- `unreliable: false` with no measurements — a claim of reliability for a figure
  that does not exist;
- `measured` windows that all carry no figure — a measurement record that
  overstates what the estimate rests on.

An `unreliable: true` estimate carrying measurements is **coherent** and is
accepted: that is the provider saying "here is a figure, do not trust it", which
is the flag's whole purpose. Refusing it would be this module inventing a policy
about how much confidence is enough.

The negative control is a test asserting an absurd figure (`10^15` bytes)
builds a proposal. Injecting a cost ceiling made exactly that test fail.

### `detection-proposal.ts` — the changed boundary

Two additions, both **computed rather than accepted**, so a caller cannot attach
a flattering reading to an unflattering result:

- `outcome: ProposalBacktestOutcome` on the proposal, from
  `classifyBacktest(input.backtest, input.plan)`, with a backstop refusing an
  outcome whose `candidateId` disagrees with the candidate;
- `plan?: DetectionQueryPlan` on the proposal, optional because a backtest can
  predate its plan and the absence is itself a reading.

The new open questions (`inconclusive` backtest, unreliable cost) follow §9's
"populated from concrete sources" — they are sentences, not severity, and the
human decides. The overlap behaviour is untouched (brief constraint 4).

### What the change surfaced in the existing fixtures

Making both checks real exposed two fixtures that were internally inconsistent,
in exactly the ways Phase D forbids:

- `SAMPLE_BACKTEST` named `candidateId: "detection-synthetic"` while the hunt's
  real candidate is `detection-hypothesis-behavior-threat-det-01`. The old
  `buildProposal` never looked at `backtest.candidateId`, so nothing caught it.
- `SAMPLE_COST` was `{ measured: [], unreliable: false }` — an estimate claiming
  reliable cost while measuring nothing. The canonical sample in the suite was
  the "unknown cost read as zero cost" mistake itself.

Both fixtures were corrected rather than the checks weakened. These are the same
class of finding as Phase C's `AGGREGATION` label: a fixture describing a state
the pipeline should not be able to produce.

### Definition of done

- `npm run typecheck` — exit 0
- `npm test` — **620/620**, 0 fail (596 baseline + 24 new Phase D tests)
- No publishing capability added; the proposal still carries no destination,
  approver, severity or schedule. No SPL generation added — neither new module
  emits a token of query text.
