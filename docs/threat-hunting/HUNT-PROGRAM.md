# The hunt program (PEAK-01)

SplunkTH has had a complete **hunt execution engine** since TH6C: it can
interpret a threat, form a hypothesis, map telemetry, plan a query, guard it, run
it, reduce it, assess it, reconcile the result against documentation, and build a
detection candidate — with four ledgers recording every step.

PEAK ("Prepare, Execute, Act with Knowledge", Bianco / SURGe, 2023) describes a
complete **hunting program**. The gap between the two was never inside the hunt.
It was around it: knowing what to hunt, and knowing what to do with what a hunt
taught you. This document describes the layer that closes that loop.

The pipeline itself is described in [QUERY-PIPELINE.md](QUERY-PIPELINE.md),
[EVIDENCE-PLANE.md](EVIDENCE-PLANE.md) and [KNOWLEDGE-PLANE.md](KNOWLEDGE-PLANE.md).
The autonomous loop above it is in [AUTONOMOUS-HUNTING.md](AUTONOMOUS-HUNTING.md),
and the register this layer derives is in [GAP-REGISTER.md](GAP-REGISTER.md).

## The structural cause, verified in source rather than assumed

Every ledger in the repository is constructed **inside** the runner and dies with
it:

```
HuntOrchestrator   #evidenceLedger  #queryLedger  #knowledgeLedger
                   #reconciliationLedger  #snapshots  #plannerLedger
HuntController     reconciliationLedger  snapshots  plannerLedger
```

`HuntOrchestrator.run()` returns a `HuntResult`. `HuntController.run()` returns a
`HuntOutcome`. Nothing retains either. `DetectionProposal` ends at
`status: "awaiting-human"` and nothing holds it.

The consequence is precise and is the whole reason this layer exists:

> **The code can detect a gap. It can never say a gap recurred.**

`ReconciliationEngine` already emits an `EnvironmentDriftReport` with seven named
categories. `TelemetryMappingResult` already carries
`unmappedConcepts: {concept, reason, knowledgeClaimsCoverage}[]` and
`disagreements`. `ExistingDetectionRelationship` already has a `"gap"` member.
`ReductionWarning` already reports truncation. All of it is computed per hunt,
consumed by that hunt, and discarded.

A gap seen in five hunts is the most actionable finding a hunting program can
produce, and today it is indistinguishable from a gap seen once.

**So the gap register is an accumulation problem, not a detection problem.** That
sentence is the design brief for everything below.

## The architecture

```
  PEAK: PREPARE ──┐
                  │   ┌───────────────────────────────────────────────────┐
                  └──▶│  HuntProgram            (src/…/program/)           │
                      │   backlog · gap register · metrics · report        │
                      │                                                    │
                      │   reads ONLY: HuntResult / HuntOutcome, the public  │
                      │   ledgers, DetectionProposal, ReviewDecision        │
                      └───────┬──────────────────────────────▲─────────────┘
                              │ HuntBacklogItem              │ HuntExecution
                              │ + ThreatInput                │ (folded in)
                              ▼                              │
  PEAK: EXECUTE ──────────────┴──────────────────────────────┴─────────────
                      │  HuntOrchestrator / HuntController                  │
                      │  UNCHANGED — frozen TH6C / TH7                      │
                      └───────┬──────────────────────────────▲─────────────
                              │                              │
  PEAK: ACT ──────────────────┴──────────────────────────────┴─────────────
                         DetectionProposal → ReviewDecision
                         UNCHANGED — frozen DET-01
```

The loop closes because a gap becomes a backlog item, and it is available on day
one because **the register is derived, not authored**.

## The boundary, as a checked fact

The layer above the pipeline may only call the pipeline, through the contract.
It never builds SPL, never constructs a `GuardedSearch`, never writes to a
ledger, and never reads a pipeline internal.

`tests/threat-hunting/program/program-boundary.test.ts` enforces that by
source-scanning `src/threat-hunting/program/**` against an allowlist of
importable modules. The mechanism is the §34 / invariant-I1 scan from
`tests/deepseek-provider.test.ts`, reused rather than reinvented.

Three of its assertions carry the weight:

- **Everything resolves to an allowlist.** A deny list would only catch the
  modules someone thought of; an allowlist fails on the one they did not.
- **The runners are imported as TYPES ONLY.** `HuntResult` and `HuntOutcome` are
  contracts, and importing them as types means the program layer cannot construct
  a runner, cannot hold one in a field, and cannot call one except through an
  object the caller passed in. Erasure does the enforcement, not a convention.
- **Nothing reaches a guard, a budget, a ledger writer or the tool registry.**
  Belt and braces over the allowlist, naming the specific things the brief says
  must not move.

The boundary is also stated as a **type**, not only as a comment:

```ts
export interface OrchestratorRunner {
  run(input: ThreatInput, options?: { maxRounds?: number }): Promise<HuntResult>
  readonly reconciliationLedger: ReconciliationLedger
  readonly snapshots: SnapshotLookup
}
```

`HuntOrchestrator` has a dozen more public members — the guard, the optimizer,
four ledgers. None of them is in that interface, and `HuntOrchestrator` satisfies
it structurally without being named. That is the boundary written so the compiler
holds it too.

## What is added

All new code lives under `src/threat-hunting/program/`. Nothing outside it is
edited except this document, `GAP-REGISTER.md`, and the status rows in
`BACKLOG.md`, `IMPLEMENTATION.md` and `README.md`.

| Module | What it is |
|---|---|
| `types/program.ts` | The vocabulary: `HuntBacklogItem`, `HuntExecution`, `GapRecord`, `HuntMetrics`, `HuntReport`, `DetectionOutputLevel` |
| `program/store.ts` | `HuntProgramStore` + `InMemoryHuntProgramStore` + `JsonFileHuntProgramStore` |
| `program/gap-register.ts` | The Act-phase deliverable — see [GAP-REGISTER.md](GAP-REGISTER.md) |
| `program/metrics.ts` | Derived counts, nothing entered by hand |
| `program/hunt-program.ts` | The facade, plus the two runner adapters |
| `program/hunt-report.ts` | The stakeholder artifact |

### The store holds raw material, not the register

The store persists backlog items, executions and proposal summaries, plus a set
of gap **dispositions**. It does **not** persist the register.

The register is a pure function of the executions plus the dispositions, so
storing it would be storing a cache: a second copy of a derived value that can
disagree with the thing it was derived from. Every ledger in this repository is
append-only precisely so a derived reading cannot overwrite the record it came
from, and a persisted register would be the one place that rule broke.

So: **executions are facts, the register is a reading of them, and the only
hand-authored state is the disposition** — whether a human considers a gap open
or closed. That is a decision, not a finding, which is exactly why it cannot be
derived and must be stored.

Backlog items are mutable in exactly one field — `status` — because a status
describes intent rather than history. Executions are never edited, because
editing one would change what the register derives and therefore rewrite history.

`JsonFileHuntProgramStore` writes the whole state to a temporary file and renames
it over the target, which is atomic on POSIX. A crash mid-write therefore leaves
the previous state intact rather than a half-written file. It refuses to start on
a file that is not a program state: starting from empty would silently discard
whatever the file held, and a store that quietly forgets a program's history
cannot be distinguished from one that never had any.

No new runtime dependency. The repository has zero, and a few hundred hunts is a
few megabytes — not a reason to acquire the first one.

## The runner asymmetry, stated honestly

The two runners are not interchangeable, and pretending otherwise would be the
first lie this layer told:

| | `HuntOrchestrator.run()` | `HuntController.run()` |
|---|---|---|
| Returns | `HuntResult` | `HuntOutcome` |
| Mapping | `TelemetryMappingResult` — `unmappedConcepts` + `disagreements` | **none computed** |
| `finalStatus` | derived from `AssessmentVerdict` (four values) | five values, directly |
| Termination | **not carried** | `termination` + detail |
| Evidence availability | on the snapshot | on the outcome |
| Reduction warnings | **not carried** | **not carried** |

So each adapter fills what its runner actually has and **records what it does
not**, in `GapSourceAvailability`. The bundle never claims a source it was not
given. That is what keeps "we could not look" from arriving as "we looked and saw
nothing" — the rule this repository is organised around.

### The one derivation that is a judgement

`HuntOrchestrator` has no `insufficient-environment` verdict. `AssessmentVerdict`
offers four values and none of them means "we could not look", so a hunt whose
mapper could not assemble enough telemetry to plan a query arrives as
`inconclusive` — indistinguishable from a hunt that looked and found the evidence
ambiguous.

Those want opposite remedies. So the adapter splits them: a non-committal verdict
on a mapping that is not `sufficientForQueryPlanning` is
`insufficient-environment`, because that is what the mapper actually established.
A `supported` or `refuted` verdict is never re-read this way — a hunt that
reached a conclusion plainly did look.

**This is a judgement**, stated in the source so a reader can disagree with it
explicitly rather than discovering it by surprise.

### The honest gap: neither runner exposes reduction warnings

`sources.reduction` is `false` on **both** paths today, and that is a finding
rather than an oversight. `ReducedEvidence.warnings` is computed inside each
runner and then discarded: `HuntResult` carries no warnings, `HuntOutcome`
carries none, and the controller keeps only the message strings in a private
field it feeds to the planner. `EvidenceLedgerEntry` — the one public artifact
that survives — is a finding with a stance and deliberately has no warnings on it.

So the program cannot currently say whether any hunt's result was truncated.
Rather than defaulting that to "not truncated" — which would be the exact
collapse this layer exists to prevent — the adapter records
`sources.reduction: false` and the register reports it as
`bounding-gap:record-source:reduction`. The day a runner exposes its warnings,
that flag flips and the gap closes by itself, with no change to the register.

A missing snapshot is **refused** rather than filled in. Both the evidence
availability and the completeness of the reconciliation reading come from it, and
"available" is the default that reads as a clean result — the one wrong answer
this repository will not ship.

One consequence is worth stating plainly: a hunt **cancelled before its first
turn** cannot be folded in. `HuntController` mints `snap-cancelled-<huntId>` for
that outcome and records no snapshot behind it, deliberately, so the outcome
keeps one shape. The adapter therefore refuses it rather than inventing an
availability for a hunt that never observed anything — which is the right
outcome, but it is a limitation a caller will meet rather than a case that was
overlooked.

## PEAK's hierarchy of detection outputs

`DetectionOutputLevel` names PEAK's four output forms, ascending automation, and
the report states one per finding. It is **computed** from what the hunt actually
produced:

| Level | Reachable here? | How |
|---|---|---|
| `report` | yes — the default | a hunt that built no candidate has a finding served by the report and nothing more |
| `dashboard` | **never** | nothing in this repository produces a dashboard, saved search or visualization, and no field pretends otherwise |
| `analytics-in-code` | yes | `DetectionBuilder` produced a `DetectionCandidate` |
| `signature` | **only from a human decision** | counted from `recordDecision`, never from a hunt |

`recordDecision` refuses any reviewer not marked `kind: "human"`, so the top of
the hierarchy is unreachable from this layer **by construction**. The program
records proposals and decisions; it produces neither. There is no destination
field and no publish method anywhere in it.

## The report

`HuntReport` has seven sections, and the shape of the artifact is the design:

1. **what we set out to test** — the backlog items actually run
2. **what we found** — a finding about the **threat**
3. **what we could not see** — a finding about the **enterprise**
4. **what we propose** — recorded, never approved, by this layer
5. **what is unresolved**
6. **derived counts**
7. **what we did NOT hunt**

Sections (2) and (3) are **separate fields and nothing ever concatenates them**.
They are findings about different subjects, and a report that interleaved them
would let "we could not look" read as "we looked and saw nothing" — at the exact
moment a human is deciding where to spend money. A test freezes the report's key
list so that a later author adding a merged field breaks it.

Section (7) exists because a report of what a program found is misleading without
what it did not look for, and the backlog is the only place that knows.

The standing caveats travel **with** the report rather than living in a document
the reader has not opened. They are written as limits rather than disclaimers:
each names something a reader might otherwise reasonably assume and says what is
actually true instead.

The report does not rank, score, summarise or recommend. Every sentence in it is
either the pipeline's own prose carried verbatim or a standing caveat written
once. A report that re-worded a finding would be interpreting, and the layer
below is where interpretation is supposed to have happened.

## The loop, closed

```ts
program.proposeFromGap(gapId, author): HuntBacklogItem
```

This is the arrow that makes the layer a program rather than a pile of reports.
A gap says what the enterprise cannot see, and this turns it into a question
someone can go and answer.

The hypothesis it writes is deliberately about the **enterprise** rather than
about a threat — "this concept is observable here" — because that is the claim a
gap actually puts in doubt. A hunt that establishes it can then be followed by a
hunt for the behaviour, and the two are different questions that a single backlog
item would have conflated.

Priority comes from the recurrence count, which is the one thing no single hunt
could have told us: a gap seen once is worth a look, a gap seen five times is why
this method exists.

## What must not change

- `hunt-orchestrator.ts`, `autonomy/hunt-controller.ts`, `autonomy/actions.ts`,
  `allowed-actions.ts`, `budget.ts`, `planning/query-guard.ts`, and the frozen
  `types/{threat,hypothesis,query,evidence,detection,telemetry,provenance}.ts` —
  **untouched**. The layer sits above them.
- `detection/{detection-proposal,review-decision}.ts` — untouched. The program
  records proposals and decisions; it never approves one.
- `tools/register-threat-hunting-tools.ts` — untouched. **No new model surface**;
  the model surface stays at eight tools.
- `docs/milestones/TH6C-RECONCILIATION.md` — untouched.
- No new runtime dependencies. No live Splunk / NotebookLM / MCP.

## Verification

```sh
npm run typecheck
npm test
node --test tests/threat-hunting/program/
```

plus the end-to-end loop assertion on the **real** controller, offline against
`FakeSplunkProvider` + `FakeKnowledgeProvider`:

```
HuntBacklogItem
  → HuntController.run()          → HuntOutcome
  → HuntExecution                 → GapRecord[]      (register populated)
  → HuntMetrics                                      (counts derived)
  → HuntReport                                       (found vs could-not-see separated)
  → proposeFromGap()              → HuntBacklogItem  (loop closed)
```

and the claim the layer exists for: run the same hunt twice and assert the
register reports **one** record with **two** occurrences, not two records.

## PEAK-02 — baseline / EDA

> **DELIVERED.** PEAK's second hunt type now exists as its own engine in
> `src/threat-hunting/baseline/`, described in
> [BASELINE-HUNT.md](BASELINE-HUNT.md). This section is kept because the seam it
> predicted is the seam that was used, and because one claim in it did not hold.

PEAK's second hunt type has no hypothesis: it profiles the estate and ranks what
is unusual. It was deferred because it needs a **new engine**, and because PEAK's
own warning — "abnormal is not malicious" — collides with a rule SplunkTH already
learned the hard way ([AUTONOMOUS-HUNTING.md](AUTONOMOUS-HUNTING.md) §3, "high
volume is not suspicion"). The ranking is therefore entity-rarity and diversity
weighted, not volume weighted, and that definition got its own milestone.

**The seam held.** `HuntSource` had a `"baseline-outlier"` member, and
`HuntBacklogItem` already carried `requiredConcepts` + `hypothesisToTest`, so the
baseline engine emits backlog items with **no type change** — the promise the
union member was added to make.

**The reuse claim did not hold, and the correction is recorded rather than
quietly applied.** This section said PEAK-02 reuses "`SplOptimizer` + `QueryGuard`
+ `ResultReducer` + `SplunkProvider` unchanged". Two of the four do:
`QueryGuard` and `SplunkProvider` are untouched. `SplOptimizer` is reused only
through a `TelemetryMapping` the engine builds from live observation, because the
optimizer requires a mapping and the mapper that supplies one is hypothesis-bound.
`ResultReducer` is **not** reused at all — it flattens the per-entity cross-tab
the ranking needs, and lists `process_command_line` among its `NOISY_FIELDS`,
which is exactly the column a baseline profile is usually about. The full
accounting is in [BASELINE-HUNT.md](BASELINE-HUNT.md#what-the-engine-reuses-and-what-it-deliberately-does-not).
