# DET-01 Phase C — the Detection Compiler

> **Design only.** No source file is changed by this document, no test is added
> and no code was written to produce it. Where a name appears in a `ts` block it
> is a proposed shape, not a reference to a real module.

This document designs the stage that turns an inert `DetectionIR` into an inert
`DetectionQueryPlan`, and the way a backtest consumes that plan. It is the
sequel to [DETECTION-ARCHITECTURE.md](DETECTION-ARCHITECTURE.md) (Phase A) and to
the Phase B implementation that lives in `src/threat-hunting/detection/`.

Its governing constraint is Phase A's, unchanged:

> **No autonomous publish.** The model may reach `DetectionProposal`. Only a
> human crosses the last edge.

---

## 0. Two premises in the Phase C brief that repository reality contradicts

The brief that commissioned this document said, explicitly:

> **"Do not assume architecture from this prompt. Verify against repository
> reality."**

Doing that turned up two places where the brief describes a system that is not
this one. Recording them first is not pedantry — a design that quietly assumes
either premise would produce a component that contradicts a shipped invariant,
and the contradiction would not surface until someone implemented it.

### 0.1 `DetectionIR` already exists, and it is not what the brief describes

The brief proposes:

```
DetectionIR = { behavior, conditions: [{ field, operator, value }], entity }
```

and states that it is what "the model may produce", that it carries "no SPL
string", and that a `DetectionCompiler` turns it into a `DetectionQueryPlan`.

The `DetectionIR` that exists —
[detection-ir.ts](../src/threat-hunting/detection/detection-ir.ts) — is a
different artifact with a different producer:

| | Brief's premise | Repository reality |
|---|---|---|
| Producer | the model | `parseDetection(candidate)`, a deterministic parser |
| Input | a behaviour description | `DetectionCandidate.spl`, a rule string |
| Contains SPL | "no SPL string" | `sourceSpl: string`, retained verbatim |
| Field names | abstract (`field`) | SPL field names, as the rule spells them |
| Purpose | a plan input | the single parse every downstream gate reads |

The shipped `DetectionIR` **carries the rule text it came from** and is
deliberately shaped to describe an existing rule — its `predicates`,
`exclusions`, `commands` and `fieldsRead` are all readings *of* that string.

This is not a naming collision to be waved away. The two are semantically
opposed: one is a *description of a rule that exists*, the other is a *request
for a rule that does not*. A compiler cannot take both as input without being
two different components.

### 0.2 Invariant I1 forbids the model from authoring rule text at all

Phase A's §12 states, as a testable invariant:

> **I1 | The LLM never emits executable SPL** | No component in this pipeline
> calls a model. The rule text originates in `DetectionBuilder`, which is
> deterministic and model-free.
> — [DETECTION-ARCHITECTURE.md:831](DETECTION-ARCHITECTURE.md#L831)

Verified against the code: `DetectionBuilder.#detectionSpl` at
[detection-builder.ts:158](../src/threat-hunting/detection/detection-builder.ts#L158)
builds the rule by string concatenation from a `TelemetryMapping` and the
hypothesis's own alternatives. It is the one place the text is born.

So the brief's "the model may produce behavior-level DetectionIR" does not
describe an extension of this repository. It describes a **new model-facing
surface**, and I1 is precisely the invariant that says this pipeline has none.

### 0.3 What this document therefore designs

Both premises are declined, and the declines are the design:

- **The compiler's input is the parser-produced `DetectionIR` that exists.** It
  is already inert, already the single parse, and already has a producer. No new
  parser is introduced — §13 of Phase A says a second parser is the failure mode
  (`"it must be the only parser"`).
- **No model enters this stage.** The compiler is deterministic and model-free,
  like the validator and the guard. I1 is preserved rather than reinterpreted.

The brief's *goals* are all satisfied by this reading; only its stated input
changes. Goal 1's demand — "the LLM never generates SPL" — is met more strongly
than the brief asked, because under this design no model produces the IR either.

What genuinely does not exist, and what this document designs, is **goal 2's
missing stage**: there is no component today that takes an inert description of
a rule and says *how that rule would be represented as a bounded query against
this estate*, before anything is executed. Phase A's pipeline diagram
([:791-820](DETECTION-ARCHITECTURE.md#L791-L820)) goes straight from
`DetectionValidator` to `BacktestEngine`, and `BacktestEngine.#build` today
re-derives its query ad hoc, with a hardcoded `concept: "process creation"`
([backtest-engine.ts:221](../src/threat-hunting/detection/backtest-engine.ts#L221)).

That gap is real, and closing it is the whole of Phase C.

---

## 1. Where the compiler sits, and what already occupies each side

The brief's proposed chain is:

```
DetectionIR → DetectionCompiler → DetectionQueryPlan → QueryPlanner
            → BoundedQuery → QueryGuard → SplunkProvider
```

Three names in that chain already exist and mean something specific, so the
diagram has to be drawn against them rather than over them:

| Name | Exists? | What it actually is |
|---|---|---|
| `DetectionIR` | **yes** | the parser's inert reading of a rule (Phase B) |
| `DetectionCompiler` | no | — this document |
| `DetectionQueryPlan` | no | — this document |
| `QueryPlanner` | **yes** | takes a `HuntingHypothesis` + `TelemetryMapping`, produces `QueryIntent[]` |
| `BoundedQuery` | **yes** | the MCP transport's argument type, minted only by `boundedQuery()` |
| `QueryGuard` | **yes** | the sole execution gate |
| `SplunkProvider` | **yes** | read-only by contract |

Two facts about these existing pieces decide the whole design.

### 1.1 SPL is born in `SplOptimizer.optimize`, not in `QueryPlanner`

The brief calls the chain's fourth link `QueryPlanner` and implies it produces
the query. It does not. `QueryPlanner`'s own header states that it
"Produces `QueryIntent`s. It does NOT produce SPL", and the string is
concatenated one stage later in `SplOptimizer.optimize`. There is no documented
rule anywhere that SPL may only be born at the planner boundary.

The boundary that *is* exclusive is one stage further down, and it is a type
rather than a convention:

- `HuntOrchestrator.execute(candidate, decision, intent)` is the only
  constructor of a `GuardedSearch` in the offline layer, and it re-checks
  `decision.status` rather than trusting a caller
  ([hunt-orchestrator.ts:837](../src/threat-hunting/hunt-orchestrator.ts#L837)).
- `boundedQuery(...)` is the only constructor of a `BoundedQuery`, and it throws
  on `DENY` ([mcp/transport.ts:107](../src/threat-hunting/splunk/mcp/transport.ts#L107)).

So the review criterion *"No SPL string exists before the QueryPlanner boundary"*
cannot be satisfied as written — SPL does not exist at the planner boundary at
all, on either side of it. The criterion this design does satisfy, and states
instead, is:

> **No SPL string exists before the `SplOptimizer` boundary, and no executable
> query exists before the guard has decided.** The compiler emits no SPL, and
> the plan it emits is not executable.

### 1.2 The compiler's output does not feed `QueryPlanner` directly

`QueryPlanner.plan()` takes `(hypothesis, mapping, environment, reconciled?)`
and returns `{ intents, rationale }`
([query-planner.ts:56-90](../src/threat-hunting/planning/query-planner.ts#L56-L90)).
It already owns the non-executable gate: `#executable`
([:182](../src/threat-hunting/planning/query-planner.ts#L182)) refuses any
mapping whose index or field the reconciler marked `executionAllowed: false`.

A compiler that "called" the planner would therefore have to synthesise a
`HuntingHypothesis` and a `TelemetryMapping` — inventing exactly the abstract
inputs the planner exists to receive. That is the wrong seam. The compiler sits
*alongside* the planner, not upstream of it, and emits a plan the planner's
output is later checked against.

---

## 2. The layering, stated as dependencies rather than as a diagram

The brief asks for ownership, allowed dependencies and forbidden dependencies.
Those are the load-bearing part, so they are stated first and the diagram second.

### 2.1 Ownership

| Artifact | Owner | Meaning of ownership |
|---|---|---|
| `DetectionIR` | `parseDetection` | sole producer; nothing else parses a rule |
| `DetectionQueryPlan` | `DetectionCompiler` | sole producer; inert |
| `QueryIntent` / `SPLCandidate` | `QueryPlanner` / `SplOptimizer` | unchanged; the compiler names neither |
| `GuardedSearch` | `guardedSearch()` | sole constructor; unchanged *(was recorded as `HuntOrchestrator.execute` — see the note below)* |
| `BoundedQuery` | `boundedQuery()` | sole constructor; unchanged |
| `GuardDecision` | `QueryGuard.evaluate` | sole producer; unchanged |
| `BacktestWindow` | `proposeBacktest` | sole constructor; unchanged |

The rule this table encodes: **this document adds producers for exactly two
types, and both are inert.** Everything downstream keeps its existing sole
constructor, so no new path to execution is opened.

**One row was wrong when this was written, and the error is worth recording.** The
`GuardedSearch` row named `HuntOrchestrator.execute` as the sole constructor. The
sole constructor is the function `guardedSearch(spl, budget, guardStatus)` — a plain
record-builder that checks nothing — and `execute` is one of **five** call sites of
it, not the only one. It was four of five at the time; the fifth,
`tools/register-threat-hunting-tools.ts`, passed the literal `"ALLOW"` without
calling `QueryGuard.evaluate` at all. That site has since been fixed by **GUARD-01**,
so all five now evaluate the guard. The compiler design's own conclusion is
unaffected — it adds no `GuardedSearch` producer, which is the claim this table
exists to make — but the reason it gave was not the reason that holds. See
[docs/BACKLOG.md](BACKLOG.md).

### 2.2 Allowed dependencies for `DetectionCompiler`

- `DetectionIR` (its subject, by value)
- `ReconciledEnvironment` (the mapping authority — §5 below)
- `SplunkEnvironmentProfile` (retention and capability readings)
- `QueryBudget` (read-only; the bound the plan must respect)
- `TelemetryMapping` (to *read* index/sourcetype/field names it already verified)
- pure helpers that import nothing from a provider

### 2.3 Forbidden dependencies for `DetectionCompiler`

Stated as a list a source-scan test can enforce, in the style of the existing
`deepseek-provider.test.ts` invariant-I1 scan:

| Forbidden | Why |
|---|---|
| `SplunkProvider` / any provider | execution is not this stage's business |
| `mcp/transport.ts` | no MCP wire type may reach the compiler |
| `QueryGuard` | the guard decides; the compiler does not pre-empt it |
| `HuntOrchestrator` | the orchestrator mints `GuardedSearch`; the compiler must not be able to |
| any `fetch` / network client | same as the provider row |
| any credential or config reader | §9 of the brief: no API keys, no transport info |
| any model client | I1 |
| `SplOptimizer` | SPL generation is one stage below and must stay there |

The compiler is a **leaf**, in the sense `design/ARCHITECTURE.md` gives the
term: it depends on data and produces data. That document's only two precedents
for a pure decider are `PermissionEngine` (fail-closed) and `ContextAssembler`
(pure, stateless) — and the compiler is deliberately built like the second.

---

## 3. `DetectionQueryPlan` — the inert description of a bounded query

Goal 3 asks for a type that cannot execute, cannot import a provider, and cannot
carry raw SPL, credentials or transport information. The way to get that is not
to list forbidden fields but to make the type **carry no string that could be a
query**, which is a stronger property: a plan whose every field is a name, a
number or an enum has nowhere to put a query even if someone wanted to.

```ts
/**
 * §Phase C: what the compiler produces.
 *
 * Every field is a NAME, a COUNT, an enum or a reference. There is deliberately
 * no `spl`, no `query`, no `search`, no `command` and no `pipeline` field: the
 * type has nowhere to put a query, so "the plan is inert" is a property of the
 * shape rather than a rule someone must remember.
 */
export interface DetectionQueryPlan {
  /** `plan-<candidate.id>`, so a plan is attributable to the rule it plans for. */
  id: string
  candidateId: string
  /** The IR this was compiled from, and the parse it rests on. */
  irId: string

  /**
   * The estate subjects the plan requires, each resolved against the
   * reconciler rather than assumed. Non-empty, or the plan is refused.
   */
  datasource: PlanDatasource

  /**
   * What the rule needs to be true of the telemetry, per field, in the
   * reconciler's vocabulary. This is where "missing becomes uncertainty".
   */
  telemetry: readonly PlanFieldRequirement[]

  /** The discriminating conditions, as structured comparisons. */
  filters: readonly PlanFilter[]

  /** What the rule suppresses, carried so a reviewer sees the exclusions. */
  exclusions: readonly PlanFilter[]

  /** Whether and how the query aggregates. `"none"` is a first-class value. */
  grouping: PlanGrouping

  /** What the query is expected to return, so a caller knows what it asked for. */
  projection: readonly string[]

  /** The bound, and where it came from. Never a default. */
  time: PlanTimeConstraint

  /** What evidence the plan is expected to yield, for the backtest to check. */
  evidence: PlanEvidenceRequirement

  /** Unresolved items. Required and may be empty — see §8. */
  openQuestions: readonly string[]
  compiledAt: string
}
```

### 3.1 `datasource` — the index/sourcetype decision, with its authority recorded

```ts
export interface PlanDatasource {
  /** The index, or absent when no executable index exists. */
  index?: string
  sourcetype?: string
  /**
   * §6 of Phase A / §18 of TH6C: what the reconciler said about each subject.
   *
   * Recorded rather than merely consumed, so a plan that named a
   * documented-but-unobserved index is visible as such instead of looking
   * ordinary. A plan with `expressible: false` is not executable and says why.
   */
  readings: readonly PlanSubjectReading[]
  expressible: boolean
  /** Present only when `expressible` is false. */
  refusalReason?: string
}

export interface PlanSubjectReading {
  kind: "index" | "sourcetype" | "field"
  subject: string
  state: ReconciliationState
  executionAllowed: boolean
  recordId: string
  /** The source's own prose. Never a judgement authored here. */
  resolutionReason: string
}
```

`ReconciliationState` is reused verbatim from
[reconciliation/types.ts:55](../src/threat-hunting/reconciliation/types.ts#L55)
— `aligned | knowledge-only | live-only | knowledge-stale | schema-drift |
coverage-drift | conflict | unresolved`. This is goal 5's "not hard-coded
mappings" satisfied by *reusing an existing vocabulary* rather than inventing a
parallel one; §5 below is the argument for why that matters.

### 3.2 `telemetry` — where "missing" becomes uncertainty

```ts
export type PlanFieldState =
  /** Present, executable, coverage read. */
  | "available"
  /** Present under a different name; the selected name is `resolvedName`. */
  | "renamed"
  /** Absent from any plane that answered. A finding about the estate. */
  | "missing"
  /** Present but below the floor for the way the plan uses it. */
  | "insufficient-coverage"
  /** The planes contradict, so no name may be selected. */
  | "conflicted"
  /** A plane that would have answered did not. NOT a finding about the estate. */
  | "unverified"

export interface PlanFieldRequirement {
  /** The field as the IR names it — the knowledge/documentation spelling. */
  requested: string
  /** The name execution must use, when one was selected. */
  resolvedName?: string
  state: PlanFieldState
  /** How the plan uses it. Coverage floors differ between the two. */
  usage: "filter" | "group" | "project"
  coverage?: number
  recordId?: string
  detail: string
}
```

The distinction that makes this shape worth having is between `missing` and
`unverified`. `missing` is *both planes answered and neither has this field* —
a fact about the estate. `unverified` is *a plane that would have answered
could not be reached* — a fact about the run. Collapsing them is the single
mistake this codebase warns about most often, in four separate wordings:

- SAFETY.md: *"We looked and it was not there" and "we could not look" both
  produce an empty result set, and an assessment that conflates them reports a
  negative finding it has not earned.*
- RECONCILIATION.md §21: *"An empty profile is not an environment with nothing
  in it."*
- EVIDENCE-PLANE.md: *"An unavailable plane is not an empty one."*
- KNOWLEDGE-PLANE.md: *"A knowledge outage is not a knowledge gap."*

`unverified` is already modelled upstream: `certifiedFields: undefined` is the
outage case in `DetectionValidationContext`
([detection-validator.ts:95-103](../src/threat-hunting/detection/detection-validator.ts#L95-L103)),
and `planningBoundSeconds` is `undefined` — never `0` — when no window is known
([reconciliation/types.ts:161-168](../src/threat-hunting/reconciliation/types.ts#L161-L168)).
The plan carries the same distinction rather than re-deriving it.

### 3.3 `time` — the constraint that must not be defaulted

```ts
export interface PlanTimeConstraint {
  /**
   * The bound in seconds.
   *
   * Absent when no bound could be DERIVED. Absence is not zero (§28): a planner
   * told `0` would search nothing and report it as an empty environment. A plan
   * with no derivable bound is refused rather than defaulted.
   */
  lookbackSeconds?: number
  /** Where the number came from. Required when `lookbackSeconds` is present. */
  source?: "retention" | "planning-bound" | "generating-window"
  refusalReason?: string
}
```

Three sources are admissible and each says something different. `retention` is
the estate's declared retention, which is what a *rule* must be bounded by
(Phase B's `unbounded-time` check already enforces that a rule's bound must
equal the declared retention rather than undercut it). `planning-bound` is the
reconciler's `planningBoundSeconds` — a fact about how deep the estate can be
read. `generating-window` is a backtest's window.

> **Corrected in Phase C — see `DETECTION-COMPILER-REVIEW.md` Finding 1.**
> The original list included `budget-ceiling` (`QueryBudget.maxLookbackSeconds`)
> as a source. It is removed. Every field of a `QueryBudget` is a violation
> threshold `QueryGuard` adjudicates, never a value a planner derives a query
> from; a compiler holding one could plan a bound *under* the ceiling and then
> never see a refusal, which would make the guard's refusal path unreachable from
> exactly the plans this compiler produces. The same reasoning removes `budget`
> from `CompileInput` below.

### 3.4 `evidence` — what the plan expects to get back

```ts
export interface PlanEvidenceRequirement {
  /** The stage the plan expects the query to run at. */
  stage: "AGGREGATION" | "EVIDENCE"
  /** Entities the plan expects firings to name — drives the host floor. */
  entityFields: readonly string[]
  /**
   * Whether a zero-row result would REFUTE the hypothesis or leave it
   * inconclusive. Computed here, from coverage, exactly as SAFETY.md §3's
   * branch does — so the plan cannot be read as a finding before it has run.
   */
  zeroRowsMeans: "refuted" | "inconclusive"
}
```

`zeroRowsMeans` is on the plan deliberately. SAFETY.md calls the null-result
branch *"the most important branch in the codebase"* and records a real shipped
defect in it — `#coverageInsufficient` returned `""`, and `if ("")` is falsy, so
every hunt where nothing mapped reported **refuted** instead of
**inconclusive** (SAFETY.md §3). Encoding the branch in the plan means the
decision is made once, from coverage, before any result exists — rather than by
a caller reading an empty array.

---

## 4. `DetectionCompiler` — the pure function and its refusals

```ts
export interface CompileInput {
  ir: DetectionIR
  /**
   * The estate, as the reconciler resolved it.
   *
   * Optional, and absent means UNCHECKED rather than empty: a compiler handed no
   * reconciliation compiles a plan whose every reading is `unverified` and whose
   * datasource is not expressible. "We never checked" must not authorize a query.
   */
  reconciled?: ReconciledEnvironment
  /** The window the plan is for, when it is being compiled for a backtest. */
  window?: BacktestWindow
  /** Injectable so a plan's timestamp is assertable. */
  compiledAt: string
}

export class DetectionCompiler {
  /**
   * Compile an IR against an estate. Pure: no provider, no execution, no
   * budget, no clock. Deterministic: the same input produces a deeply equal plan.
   */
  compile(input: CompileInput): DetectionQueryPlan
}
```

> **Corrected in Phase C — `budget: QueryBudget` is REMOVED.** The review's
> Finding 1: a compiler that holds the budget can pre-satisfy the guard, and the
> refusal path is the whole of what a guard is for. `QueryBudget` appears
> nowhere in `detection-compiler.ts`, `detection-query-plan.ts` or
> `backtest-query-adapter.ts`, and a source-scan test asserts that. The estate's
> `SplunkEnvironmentProfile` is not a separate field either — it is reachable
> through `reconciled.profile`, which is the same object the hunt profiled, so
> passing both invited them to disagree.

`compile` is synchronous and pure for the same reason `DetectionValidator.validate`
and `QueryGuard.evaluate` are: the environment arrives as data, which is what
lets every case be asserted without Splunk. There is no `async` here, and that
is a design statement — a compiler that could await could call a provider.

### 4.1 The refusals, and why each is a refusal

| Condition | Result |
|---|---|
| `ir.unparsed` non-empty | refuse — the plan would describe a different rule |
| no executable index | refuse with `datasource.refusalReason` |
| any *used* field non-executable | refuse; `telemetry` records which |
| no derivable time bound | refuse; `time.refusalReason` |
| `ir.timeSemantics === "bounded"` not equal to declared retention | refuse — Phase B's rule, unchanged |
| a conflicting mapping that no plane resolves | refuse, and record `conflicted` |

Every one of these is a **refusal, not a warning**, matching Phase A §2's rule
that "a non-empty `unparsed` is a refusal". The reason is the same in each case:
a plan built over an unresolved subject is a plan whose executions would answer
a question about a different estate, while reporting on this one.

### 4.2 What the compiler may NOT do

Even with a permitted dependency set, three temptations have to be named:

- **It may not choose a field name the reconciler did not select.** Where a
  rename exists, the selected name comes from `ReconciledField.name`
  ([reconciliation/types.ts:217-232](../src/threat-hunting/reconciliation/types.ts#L217-L232)).
  Inferring a relation from the shape of the data is what §8 of the
  reconciliation design explicitly refuses (*"rather than inferring a relation
  from the shape of the live data (§16)"*).
- **It may not invent an index or a field.** `SplOptimizer` already has this
  rule — *"never invents an index or a field, because both are enterprise facts
  that only the mapper has verified"* — and the compiler inherits it.
- **It may not soften a `coverage-drift`.** A field that is present but sparsely
  populated is `mismatch` for grouping and usable for filtering, and the
  mapper's floor is `MIN_GROUPBY_COVERAGE = 0.5`. The compiler reports which
  usage it needs; it does not round a reading up to make a plan possible.

---

## 5. Mappings come from `ReconciledEnvironment`, and the vocabulary is reused

Goal 5 asks the compiler to map behaviour through TH6C reconciliation rather
than hard-coded mappings, and to distinguish *exists / renamed / missing /
coverage insufficient / ambiguous*. All five of those already have a home, and
the design's job is to *reuse* them.

### 5.1 The existing representations

| Goal 5's category | Existing representation |
|---|---|
| exists | `ReconciliationState = "aligned"`, `executionAllowed: true` |
| renamed | `ReconciliationState = "schema-drift"` + `ReconciledField.name` vs `knowledgeName` |
| missing | `"knowledge-only"` (documented, not observed) or `"live-only"` (observed, undocumented) |
| coverage insufficient | `"coverage-drift"` + `ReconciledField.coverage` |
| ambiguous | `"conflict"` / `"unresolved"`, both `executionAllowed: false` |

Crucially, **`executionAllowed: false` is the gate**, and `selectedValue` is
*absent* rather than empty when a subject is not executable — "an empty string
is a value a query could be built on, and §6 forbids exactly that"
([reconciliation/types.ts:127-134](../src/threat-hunting/reconciliation/types.ts#L127-L134)).

### 5.2 Why "no guessing" is already structural

The compiler cannot guess a rename because there is no field for it to guess
into. `ReconciledField` carries `name` (the selected name) and `knowledgeName`
(the documented one) as separate fields, and the reconciliation engine reads a
**declared** rename — `FieldKnowledge.renamedTo` — rather than inferring one.
A compiler that wanted to "figure out" which live field corresponds to a
documented one would have to construct that correspondence itself, and there is
no input to do it from.

Likewise `live-only` is not an error and stays executable, because *"live
observation is the authority for what exists"*; `knowledge-only` is not
executable, because documentation is a claim about what *should* be there.

### 5.3 A trap this design must not step in

There are **two overlapping state vocabularies** and they must not be collapsed:

- `VerificationStatus` — `verified | mismatch | unverified | absent` — per fact,
  produced by the mapper ([telemetry.ts](../src/threat-hunting/types/telemetry.ts)).
- `ReconciliationState` — the eight states above — per subject, produced by the
  reconciler.

The listed four correctness traps in `VerificationStatus` are recorded in the
existing notes; the one that matters here is that `mismatch` conflates *below
coverage floor* with *present but no sample values*, and only the coverage
reading survives onto the mapping. The compiler therefore reads `coverage`
from `ReconciledField.coverage` — the reconciler's number — rather than
inferring a cause from a `mismatch` label.

---

## 6. The execution boundary, stated as four impossibilities

Goal 6 asks that the compiler be unable to reach execution. Stating it as a
permission list would be weaker than stating it as a typing property, so:

| Impossibility | What makes it impossible |
|---|---|
| compiler → SPL | `DetectionQueryPlan` has no string field that could be a query, and `DetectionCompiler` has no SPL-producing dependency |
| compiler → `SplunkProvider` | the provider is not in the compiler's dependency set, and is not in `CompileInput` |
| compiler → MCP | `mcp/transport.ts` is not imported; `BoundedQuery` appears in no compiler type |
| compiler → execution | there is no `execute`, `run`, `search` or `send` method on the compiler, and it holds no provider |

And positively, the only route that exists is unchanged:

```
DetectionQueryPlan  (inert)
        │  a caller that wants a query
        ▼
QueryPlanner.plan / intentForConcept   →  QueryIntent
        ▼
SplOptimizer.optimize                  →  SPLCandidate  (SPL is born here)
        ▼
QueryGuard.evaluate(candidate, intent, budget, environment)   →  GuardDecision
        ▼
HuntOrchestrator.execute(candidate, decision, intent)          →  GuardedSearch
        ▼
SplunkProvider.runAggregateSearch / runEvidenceSearch
```

The compiler's plan is **consumed** by the caller that builds the intent; it is
never converted into one by the compiler. This keeps
`HuntOrchestrator.execute`'s exclusivity intact and adds no second path.

### 6.1 Security invariants, as a checklist a test can fail

Goal 9's list, each with the mechanism rather than the intention:

| # | Invariant | Mechanism |
|---|---|---|
| C1 | No raw SPL from the model | I1 holds; `DetectionBuilder` is the only mint, and there is no model in the pipeline |
| C2 | No compiler execution capability | dependency scan: no provider, no transport, no `fetch` |
| C3 | No `QueryGuard` bypass **by the compiler** | compiler cannot import the guard's consumers, and it mints no `GuardedSearch` of its own. *(This row previously added "`execute` remains the sole `GuardedSearch` constructor" — it is not; see the note above. The compiler's own containment is unaffected, which is what C3 is about.)* |
| C4 | No unbounded search | `PlanTimeConstraint.lookbackSeconds` is derived or the plan is refused; absent is never `0` |
| C5 | No `index=*` generation | `PlanDatasource.index` is a resolved name or the plan is refused; `unscopedIndex` is already a validator refusal |
| C6 | No fabricated telemetry fields | every field in `filters`/`grouping`/`projection` appears in `telemetry` with a resolved name |
| C7 | No confidence arithmetic | the plan carries no confidence field; reconciliation's rule ("numeric confidence rides along as metadata and is never read to make a decision") applies |
| C8 | No autonomous publishing | no publish-shaped surface is added; the plan has no destination, owner or schedule |
| C9 | No model-authored input | `CompileInput.ir` comes from `parseDetection`, whose only input is a `DetectionCandidate` |

C5 and C6 are the two the brief singles out, and both are structural: the
compiler cannot emit `index=*` because it emits no SPL at all, and it cannot
fabricate a field because every name it emits must resolve to a
`ReconciledField` it recorded.

---

## 7. Backtest integration

Goal 7 asks who creates the `BacktestWindow`, who owns the guard, how the
ledgers update, and how a refusal differs from zero findings.

### 7.1 Who creates the window: nobody new

`proposeBacktest(candidate, input)` already exists and is already the sole
constructor ([backtest-window.ts:103](../src/threat-hunting/detection/backtest-window.ts#L103)).
It refuses when no generating interval can be established, refuses a malformed
interval rather than skipping it, and refuses overlap using half-open
`[from, to)` semantics so that touching is not overlapping.

Phase C adds nothing here, and that is deliberate: Phase A's invariant I6 says
the generating window must be *unrepresentable* as a backtest window, and any
new constructor would be a second way to represent it.

### 7.2 Who owns the guard: `BacktestEngine`, as today, and only for evaluation

`BacktestEngine` instantiates a `QueryGuard` and calls
`guard.evaluate(candidate, intent, budget, environment)`, then hands the
decision to `hunt.execute(...)`
([backtest-engine.ts:142-146](../src/threat-hunting/detection/backtest-engine.ts#L142-L146)).
It never mints a `GuardedSearch`, and a `DENY` becomes `evaluable: false`
rather than being widened.

The compiler does not own a guard, does not evaluate one, and does not see a
`GuardDecision`. If it did, it would hold the policy that §5 of Phase A assigns
to one component, and the second copy would eventually disagree with the first.

### 7.3 What the compiler adds to the backtest: the plan, through an adapter

Today `BacktestEngine.#build` re-derives its query from the IR with a hardcoded
`concept: "process creation"`
([backtest-engine.ts:221](../src/threat-hunting/detection/backtest-engine.ts#L221)).
After Phase C the engine takes a `DetectionQueryPlan`, and builds the candidate
*from the plan's resolved names* — the same names the compiler recorded from the
reconciler — instead of from the IR's documentation-era spellings.

This is the substantive integration, and it fixes a real latent defect: an IR's
field names are the ones the *rule* was written with, which may be exactly the
names the reconciler marked `schema-drift`. A backtest built from the IR alone
can therefore execute against a name the estate does not have, and the result
reads as "the rule did not fire".

> **Corrected in Phase C — the seam is an ADAPTER. See `DETECTION-COMPILER-REVIEW.md`
> Finding 2.** This section originally said the engine would build the candidate
> *from the plan*, which cannot work: the plan deliberately has nowhere to put a
> query, so building one from it means regenerating the rule string from
> `filters` and `grouping.by` — SPL generation in a second component after
> `SplOptimizer`, bypassing its escaping and admission gates. That is the
> second-parser failure Phase A §13 names.
>
> The seam is now `BacktestQueryAdapter.apply(ir, plan, window)`, and the
> asymmetry it rests on is: **the IR is authoritative about the rule's TEXT; the
> plan is authoritative about the rule's NAMES on this estate.** Neither alone
> can produce a query. The adapter takes the rule text from `ir.sourceSpl`,
> re-binds the window quote-aware, and substitutes the plan's resolved names —
> outside quoted literals only, because a value inside quotes is the rule's DATA.
> `#build` is deleted; the engine calls the adapter and turns a refusal into
> `evaluable: false`.

One consequence the design did not anticipate, found by running it: a rule that
filters and projects is a RAW-EVENT query, and `rawEventRequest` reads
`stage: "EVIDENCE"` as explicit — with no `head` in the text the request is
`Infinity` and the guard DENIES. The old engine avoided this by declaring every
backtest an `AGGREGATION` regardless of what the rule did, which answered the
guard with a label the rule had not earned. The plan now computes the honest
stage from the IR's commands, and the adapter appends `| head <n>` for a raw
stage — the bound the guard's own remedy asks for ("bound the raw retrieval to N
events"), with `n` from `plan.evidence.projectionLimit`. A bounded query
truthfully labelled is what the guard then adjudicates; on this estate it
returns `REWRITE_REQUIRED` and its own rewritten SPL, which is the outcome the
design wanted reachable rather than prevented.

The engine keeps everything else: the lookback-as-relative expression, the
`evaluable` flag, and the one guard evaluation.

### 7.4 Ledger updates, and the two hazards already found

The backtest writes through the existing `QueryLedger`:

- `append(record)` with `executionStatus: "pending"` when the guard decides,
  and `complete(queryId, patch)` after execution
  ([types/query.ts:248-269](../src/threat-hunting/types/query.ts#L248-L269)).

`executionStatus` has exactly six values — `not-run | pending | ok | error |
rewritten | cancelled` — and the two that matter here are:

- **`not-run` is the guard-refused case.** Nothing was attempted. It is not a
  failure and must not be read as one.
- **`cancelled` is distinct from `error`** because "a cancelled hunt must not
  leave a record claiming a successful query, and must not be counted as a
  failure either".

Two hazards, both already visible in the controller and both inherited here:

1. A record left `pending` because a cancellation skipped `complete()` is a
   record claiming an in-flight query forever. Any backtest that can be
   cancelled must complete or explicitly mark its own record.
2. A `catch` that classifies every throw as `provider-error` will record an
   `AbortError` as a provider outage. Cancellation is not an outage.

### 7.5 Refusal is not zero, and the type already says so

This is Phase B's `evaluable` flag, and the design keeps it exactly:

| Situation | `firings` | `evaluable` | Reads as |
|---|---|---|---|
| query ran, matched nothing | 0 | `true` | "the rule did not fire in this window" |
| guard refused | 0 | `false` | "this rule was not tested" |
| provider failed | 0 | `false` | "this rule was not tested" |
| window not derivable | — | — | no `BacktestWindow` exists at all |

And the proposal cannot be built from the third and fourth rows:
`DetectionProposal.backtest` is an `EvaluableBacktest`
([detection-proposal.ts:60](../src/threat-hunting/detection/detection-proposal.ts#L60)),
and `buildProposal` throws when `evaluable !== true`. So *"the rule did not
fire"* — described earlier as the most reassuring sentence in the pipeline —
is unavailable for a backtest that never ran.

**Failure is not negative evidence**, and the plan records it in the same shape:
`PlanEvidenceRequirement.zeroRowsMeans` is computed from coverage *before*
execution, so a zero-row result on an unverified estate reads `inconclusive`
rather than `refuted`.

---

## 8. Validator and compiler: two questions, not two halves of one

Goal 8 asks that the responsibilities not be merged. The separation is already
clean in Phase B, and this design preserves it by keeping the two components
non-communicating:

| | `DetectionValidator` | `DetectionCompiler` |
|---|---|---|
| Question | *Is this detection acceptable?* | *How can this detection be represented as a bounded query plan?* |
| Subject | the rule, against the estate | the rule, as a query shape |
| Judgement | admissible / not | expressible / not |
| Output | `ValidationResult` | `DetectionQueryPlan` |
| Refusal vocabulary | `ValidationFailureCode` (9 codes) | `PlanDatasource.refusalReason`, `PlanTimeConstraint.refusalReason` |
| Availability case | `unavailableReason` (checks not performed) | `PlanFieldState = "unverified"` (a field not confirmed) |

The two share inputs (`DetectionIR`, `ReconciledEnvironment`) and share nothing
else. In particular the compiler does **not** call the validator and the
validator does not call the compiler:

- A rule can be **admissible and inexpressible** — valid, but no executable
  index exists, so no query can be planned. The validator's job ends in a
  verdict; it is not its business whether a query is constructible.
- A rule can be **expressible and inadmissible** — a plan can be drawn, but the
  rule fails a check (no exclusions, say). Refusing to compile it would mean the
  compiler enforcing validation policy, which is exactly the merge goal 8
  forbids.

The caller runs both and holds both results. Where they disagree, the
disagreement is *information*: it tells the reviewer that the rule is
structurally fine but the estate cannot express it, or the reverse.

### 8.1 The one place they must agree

Phase B already asserts that the validator's command classifications agree with
the guard's `EXPENSIVE_COMMANDS` table by driving one string through both. The
compiler inherits the analogous obligation: any command the *plan* would need
must be one the guard would allow, and the test for that is the same
one-string-through-both test rather than a second copy of the command table.

### 8.2 `openQuestions` is required and may be empty

`DetectionQueryPlan.openQuestions` mirrors
`DetectionProposal.openQuestions`
([detection-proposal.ts:98](../src/threat-hunting/detection/detection-proposal.ts#L98)),
which is *required and may be empty* rather than optional. The compiler
populates it whenever a plan is expressible **but rests on something
unresolved** — a field read at `mismatch`, a bound derived from a
`planning-bound` rather than `retention`, a `live-only` index with no
documentation. Those are the items a human needs, and a plan that carried them
as warnings in log output is a plan whose caveats nobody reads.

---

## 9. Decisions intentionally deferred

Recorded explicitly, in Phase A §13's spirit, because a design that implies
decisions it did not make is how a later implementer inherits a policy nobody
agreed to. None of these is invented here.

- **SPL generation strategy.** The compiler emits no SPL; generation stays in
  `SplOptimizer`, unchanged. Whether it ever should move is not decided.
- **Query optimization.** The `tstats` / data-model path and its four admission
  gates are untouched. The compiler does not choose a stage beyond recording
  the one it expects.
- **Aggregation strategy.** `PlanGrouping` records *whether* the plan groups and
  *by what*, in the vocabulary the mapper already uses. It does not choose the
  aggregation command.
- **Scheduling.** Nothing here assumes a trigger. Phase A left this open
  (*"nothing in it assumes a trigger"*) and Phase C does not close it.
- **Alert publishing.** The brief lists it as deferred and it is deferred:
  there is no destination type, no saved-search name, no app, no owner.
- **Production deployment.** Out of scope. §22 of SAFETY.md applies — the type
  says `candidate`; nothing deploys it anywhere.
- **Where the compiler module lives.** A module boundary, not an architectural
  one, exactly as Phase A said of the parser.
- **Whether the IR should ever become model-authored.** Declined in §0, not
  decided for all time. Reopening it means reopening I1 first, in a document
  someone can read, rather than by adding a field.

---

## 10. The claims a reviewer should check this design against

The acceptance criteria the brief listed, each resolved:

| Criterion | Status |
|---|---|
| DetectionIR remains provider independent | **yes** — unchanged; the compiler takes it by value and adds nothing to it |
| DetectionCompiler remains pure | **yes** — synchronous, no provider, no model, no clock beyond an injectable `now` |
| QueryGuard remains the only execution gate | **yes** — unchanged; the compiler cannot import it or its consumers |
| Backtest cannot execute unguarded queries | **yes** — every `GuardedSearch` in the repository takes its status from a `QueryGuard.evaluate` call. `HuntOrchestrator.execute` is no longer the sole constructor (GUARD-01 fixed the last site that asserted `"ALLOW"`), so this holds of the five call sites collectively rather than of `execute` alone |
| Missing telemetry becomes uncertainty, not false negative | **yes** — `PlanFieldState = "unverified"` is distinct from `"missing"`, and `zeroRowsMeans` is computed from coverage |
| No SPL string exists before QueryPlanner boundary | **corrected** — SPL is born in `SplOptimizer.optimize`, one stage *after* `QueryPlanner`. The criterion this design meets is *no SPL before the `SplOptimizer` boundary, and no executable query before the guard decides*. |

And the two brief premises this document declined, restated so no reader has to
find them:

| Brief premise | Repository reality | Resolution |
|---|---|---|
| "the model may produce behavior-level `DetectionIR`" | I1: no model in this pipeline; `DetectionBuilder` is the only mint | declined — no model enters the compiler |
| "`DetectionIR` must NOT contain raw SPL" | the shipped IR carries `sourceSpl` verbatim, by design | declined — the compiler's input is the shipped IR, and `sourceSpl` is data it reads and never executes |

Nothing in this document weakens an existing guarantee. Two things in it change
existing behaviour, and both are named as such: `BacktestEngine` takes a plan
*through `BacktestQueryAdapter`* instead of re-deriving its query, and the
compiler exists as a new leaf module. Both are now implemented — see
`DETECTION-COMPILER-REVIEW.md` for the corrections made during implementation.
