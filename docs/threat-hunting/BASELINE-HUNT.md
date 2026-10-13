# Baseline / EDA hunting (PEAK-02)

PEAK describes **three** hunt types. SplunkTH had one of them.

| PEAK hunt type | SplunkTH before PEAK-02 | after |
|---|---|---|
| Hypothesis-driven | the whole pipeline: TH6C + TH7 | unchanged |
| **Baseline / EDA** | — | `src/threat-hunting/baseline/` |
| Model-Assisted Threat Hunts (M-ATH) | — | not covered, and not planned here |

A hypothesis hunt starts from a threat and asks *"is this behaviour here?"*. A
baseline hunt starts from **nothing** and asks *"what does normal look like, and
who departs from it?"*. The output is **leads**, not answers.

This document describes the second engine, why it is an engine rather than a
report, and the one rule that shaped all of it.

The layer *around* the pipeline is in [HUNT-PROGRAM.md](HUNT-PROGRAM.md). The
rule the ranking is written to obey is in
[AUTONOMOUS-HUNTING.md](AUTONOMOUS-HUNTING.md) §3.

## The rule that shaped the whole milestone

PEAK's own warning is *"abnormal is not malicious"*. SplunkTH had already learned
the same lesson the hard way, from a different direction —
[AUTONOMOUS-HUNTING.md](AUTONOMOUS-HUNTING.md) §3, *"high volume is not
suspicion"*:

> The busiest host in an estate is a domain controller, a build agent, a proxy or
> a backup server. It is benign and it is loud, and any ranking that treats volume
> as a signal will file a finding about it every time, on every threat.

A baseline ranker is the single most natural place to reintroduce that bug. The
counts are *right there* in the search result, and a host that does four hundred
unusual things genuinely does look more interesting than one that does three.

So the ranking is **entity-rarity and diversity weighted, and structurally cannot
read volume**:

```
exclusive(v)        ⇔  exactly one entity carries v
exclusiveShare(e)   =  |{v : v is exclusive to e}| / |{v : e carries v}|
rank                =  exclusiveShare desc
                       → distinctValues desc     (diversity, as a tie-break)
                       → entity name asc         (arbitrary, and RECORDED as such)
```

Two properties fall out, and both are tested:

- **Volume invariance.** Rewrite every count, or delete the count column
  entirely, and the ranking is byte-identical. This is §3 as an executable claim.
- **Scale invariance.** An entity with 3 values and 3 exclusive ones outranks one
  with 300 values and 3 exclusive ones, so "busiest" cannot win on diversity
  either.

`CrossTabPair` has **no `count` field**, and the per-entity totals arrive in a
*separate argument* to `rankOutliers` documented as report-only. That is not
style. A row type carrying a count is a standing invitation to sort by it, and
the failure that would cause is silent, plausible, and correct-looking. Split
into two arguments, a future author who wants to rank on volume has to reach for
a parameter that says what it is for.

## The architecture

```
  PEAK: PREPARE / EXECUTE / ACT      frozen — TH6C / TH7 / DET-01 / PEAK-01
  ─────────────────────────────────────────────────────────────────────────
  NEW, beside them — not above, not below:

    src/threat-hunting/baseline/
      types.ts             BaselineRequest · EntityProfile · BaselineOutlier
                           · BaselineRun · BaselineStatus · BaselineFieldCandidate
      outlier-ranker.ts    PURE. cross-tab → ranked outliers. No I/O, no model.
      estate-profiler.ts   the engine:
                             validate → intent + live-only mapping → optimizer
                             → QueryGuard → provider → cross-tab → ranker

  ─────────────────────────────────────────────────────────────────────────
  the one edge it crosses, and the only one:

    BaselineOutlier ──▶ HuntProgram.proposeFromOutlier() ──▶ HuntBacklogItem
                                                              source: "baseline-outlier"
```

### Why a peer layer and not a module under `program/`

`program-boundary.test.ts` **forbids** `src/threat-hunting/program/**` from
importing `query-guard`, `spl-optimizer`, `telemetry-mapper`, `result-reducer` or
`query-planner`. That is deliberate: the program layer must not be able to build
a query.

The baseline engine **must** build one. So it is a separate layer with its own
boundary test (`baseline-boundary.test.ts`) that points the other way — the
program layer's forbidden list is this layer's allowlist. The program learns only
`baseline/types.ts`, as a **type-only** import, so no runtime edge exists from the
layer that may not build a query to the layer that does.

### Why it needed a new engine at all

`HuntOrchestrator.run()` and `HuntController.run()` both begin with a
`ThreatInput` and drive interpreter → behaviours → hypotheses → mapping →
planning. There is no entry point that skips the threat, and there should not be
one: the point of those runners is that a hunt tests a stated claim. A baseline
run has no claim to test.

That is the backlog's original diagnosis, and it holds. What did **not** hold is
the reuse claim that came with it. See [the correction](#the-reuse-claim-corrected).

## What the engine reuses, and what it deliberately does not

| Component | Verdict | Why |
|---|---|---|
| `QueryGuard` | **unchanged** | The safety boundary. A second engine is exactly the thing that would otherwise grow a second, weaker one. It reads only `intent.stage`, never `hypothesisId` or `concept`. |
| `SplunkProvider` | **unchanged** | §8 already forbids a generic `search(spl)`; a profile is an ordinary guarded aggregate. |
| `SplOptimizer` | **reused**, through a mapping this engine builds | It requires a `TelemetryMapping`, and the mapper that normally supplies one is hypothesis-bound. |
| `MIN_GROUPBY_COVERAGE` | **reused — the load-bearing one** | See below. |
| `TelemetryMapper` | **not used** | It exists to resolve knowledge against live observation. A baseline run takes no knowledge-plane input, so there is no conflict to resolve. Calling it would mean inventing a hypothesis for it to work on. |
| `ResultReducer` | **not used** | It flattens the per-entity cross-tab into per-field distributions, and `process_command_line` is in its `NOISY_FIELDS` — precisely the column a baseline profile is usually about. Its `ReductionWarning` **type** is reused; its reduction is not. |

### The reuse claim, corrected

`docs/BACKLOG.md` said PEAK-02 "reuses `SplOptimizer` + `QueryGuard` +
`ResultReducer` + `SplunkProvider` unchanged". Two of the four hold.

- `QueryGuard`, `SplunkProvider` — **unchanged, yes.**
- `SplOptimizer` — reused, but only through a `TelemetryMapping` the engine
  constructs **from live observation only**, because the optimizer's contract
  requires a mapping and the mapper that would normally supply one is
  hypothesis-bound. `dataModel` is deliberately left unset, which keeps the
  optimizer on the raw-search path. That is the honest path as well as the
  working one: `tstats` reads only the fields a model exposes, and a profile
  groups by fields the **caller** chose, so a model rewrite would silently change
  the answer.
- `ResultReducer` — **not reused.** See the table above.

## The coverage floor, and why sharing it matters

`MIN_GROUPBY_COVERAGE = 0.5` is exported from `planning/telemetry-mapper.ts`.
It is the floor below which a field cannot support a statement about a
population.

The synthetic estate plants two fields to make the consequence concrete:

| field | live coverage | what a profiler without the floor would do |
|---|---|---|
| `parent_process_name` | **12%** | group by it, and return a confident, complete-looking profile of one eighth of the estate |
| `signature_status` | **0%** | documented, never observed — group by a column no event carries |
| `process_command_line` | 96% | proceed |
| `host_name` | 98% | proceed |

That is the exact §10 trap `TelemetryMapper`'s three-check verification exists to
catch, and a single missing comparison would reintroduce it here. So the engine
**imports the constant** rather than restating the number, and the default is
asserted against the export in `estate-profiler.test.ts`.

`EstateProfiler.candidates(environment, sourcetype)` exists so the floor is
**visible**: a caller choosing a value field can see that
`parent_process_name` was offered at 12% and excluded, instead of picking it and
profiling one eighth of the estate while the result looks complete.

## The `hypothesisId` wart, named rather than hidden

`QueryIntent.hypothesisId` is **required**, and a baseline run has no hypothesis.

Rather than widen a frozen type, the engine sets the field to the run's own id,
prefixed `baseline:`. The guard never reads it — it reads `intent.stage` and
nothing else — so nothing downstream is misled. But the field's **name** is wrong
for this use, and a reader of the audit trail should learn that from the code
rather than infer it. `BaselineRun.intentId` exposes the value so the prefix is
visible in the record.

The same applies to the mapping, whose `hypothesisId` is also required. Its
`verification` is `"verified"`, which in the mapper's own vocabulary means
*observed live, agrees with knowledge (or knowledge is silent)* — exactly this
case, since a baseline run never asks the knowledge plane anything. `reason`
states that on the record.

## The status vocabulary

Five members, and the ones that look similar are the ones worth keeping apart.
(**This table said "four" until TW-07 and was missing `unverified` entirely** —
the status TW-05 added and which, until then, only `src/` knew about.)

| status | meaning |
|---|---|
| `profiled` | the search ran and returned rows |
| `no-data` | the search ran and returned none. A genuine negative. |
| `unverified` | the search returned no rows and **did not report completing empty** — an unreadable response, a clipped set, an estate missing what the query needs. Nothing is claimed about the sourcetype. |
| `refused` | the guard denied the query, so **nothing ran** |
| `insufficient-environment` | we could not look. The estate may be loud; we are blind. |

`no-data` and `insufficient-environment` are separate for the same reason
`HuntFinalStatus` separates `inconclusive` from `insufficient-environment` (§28):
*"the search returned nothing"* and *"we could not search"* are opposite
findings, and a status vocabulary that merged them would make an outage look like
a quiet estate.

`refused` is distinct from both: the estate was never asked.

`unverified` is the third way of failing to produce a reading, and it is why the
profiler's *warning code* had to change with it. The status was already right;
the warning it pushed alongside was `no-rows`, the code whose entire meaning is
"the search ran and the estate was quiet" — so a reader who trusted the code over
the status got the opposite answer. It is `negative-unestablished` now, and the
rule behind the choice (`accountsForEmptyResult`, beside `SearchOutcome`) is
shared with the reducer, the analyzer and the evidence ledger rather than restated
here. **The rule takes the run *and* the shape** (TW-08): a `complete` outcome
accounts for an empty result only when a row arrived to report it, because a bare
`| stats count` over a quiet window is `complete` with `Results: 1` and zero
events matched. An outcome-only test calls that run's negative unearned.
`GuardedSearch.guardStatus` cannot even **express** `DENY`, so a denied request is
not merely unexecuted — it is unexecutable, which is the structural safety the
provider's constructor enforces. The test asserts
`provider.executedSearches.length === 0`.

The engine never throws for an environment or provider problem: those are
**results**, and a caller that received an exception could not tell an outage
from a quiet estate.

## The loop, closed

```ts
program.proposeFromOutlier(run: BaselineRun, entity: string, author: string): HuntBacklogItem
```

A baseline run produces **leads**. A lead is not a hunt, and the difference is
the hypothesis — which this writes and the ranker could not.

The hypothesis is deliberately the **expected-explanation** one:

> *the `process_command_line` values seen only on `host-014` are expected for its
> role in this estate, so a hunt over them finds no behaviour the estate does not
> already account for*

Not *"host-014 is compromised"*. An EDA ranker cannot tell benign from malicious
— on a real estate it will happily put a software-deployment host at the top — so
the claim it can honestly put in doubt is *"this is ordinary for its role"*. A
hunt that fails to establish that has learned something. A hunt handed *"this is
bad"* would be handed the answer it was supposed to test.

§3's rule is honoured **structurally**, not by convention: an outlier is context,
and the item carries a claim about it that a hunt could refute. Nothing in the
program layer treats an outlier as a finding.

Priority is `medium`, and it is **not** derived from the score.
`proposeFromGap` reads a recurrence count, which no single hunt could have
produced; a baseline run has no such history, and inventing a priority from
`exclusiveShare` would dress a lead up as a finding — the exact move §3 forbids.

The method refuses an entity that was not ranked, exactly as `proposeFromGap`
refuses a gap that is not in the register. A hunt proposed from an outlier nobody
ranked would name a finding nobody made.

## The honest expectation, locked by a test

On the synthetic estate, with `entityField: host_name` and
`valueField: process_command_line`, the top-ranked outlier is **not** the host
carrying the suspicious download.

| entity | distinct values | exclusive | `exclusiveShare` | volume |
|---|---|---|---|---|
| `host-001` | 3 | 2 | **0.667** | 559 |
| `host-014` | 3 | 2 | **0.667** | 483 |
| `host-022` | 3 | 1 | 0.333 | 282 |

`host-014` runs the `IEX (New-Object Net.WebClient).DownloadString(...)` command
line planted as the suspicious pattern — **and so does `host-022`**. Two hosts
running it makes it *shared behaviour*, which by this measure is not unusual at
all. `host-001` runs a software-deployment script no other host runs, and that
makes it the most unusual host in the estate.

**That is the correct output of an EDA ranker, not a defect.** It is PEAK's own
warning made executable. An EDA ranker that "fixed" this would be reading volume
or matching a signature, and it would stop being an EDA ranker.

`host-001` and `host-014` tie on the score and are separated by **name**, so
`BaselineRun.ambiguous` is `["host-001", "host-014"]` — a fallback that is not
recorded reads as a decision that was made. The same rule
`ConceptSelection.ambiguous` established, for the same reason.

`estate-profiler.test.ts` locks this ordering with a comment explaining why
nobody should "fix" it toward the fixture.

## What is added

- `src/threat-hunting/baseline/types.ts` — the vocabulary.
- `src/threat-hunting/baseline/outlier-ranker.ts` — the pure ranker.
- `src/threat-hunting/baseline/estate-profiler.ts` — the engine.
- `HuntProgram.proposeFromOutlier` — the arrow.
- `tests/threat-hunting/baseline/` — four files.
- `program-boundary.test.ts` — one allowlist line, one `TYPE_ONLY` line, and a
  **bug fix in the scanner itself**. The import-extracting regex was unanchored,
  so `matchAll` could start at the word "import" inside a *comment* and run on to
  the next real `from "…"` — reporting a genuine `import type` as a value import.
  The new doc comment on the `baseline/types.ts` import was enough to trigger it.
  Both boundary tests now anchor the pattern to the start of a line: a statement
  is at line start, prose is not. The test was wrong, not the source, and the
  failure was loud — which is the point of writing the boundary as a source scan.

## What must not change

- `hunt-orchestrator.ts`, `autonomy/**`, `planning/query-guard.ts`,
  `planning/spl-optimizer.ts`, `planning/telemetry-mapper.ts` (read only, for its
  exported `MIN_GROUPBY_COVERAGE`), `analysis/result-reducer.ts`, `splunk/**`,
  `detection/**`, `tools/register-threat-hunting-tools.ts`, `types/**` —
  **untouched. No new type, no new union member, no widened signature.**
  `HuntSource` already had `"baseline-outlier"`; PEAK-01 built the seam, and
  PEAK-02 is the first producer to cross it.
- `program/gap-register.ts`, `metrics.ts`, `hunt-report.ts`, `store.ts` —
  untouched. One added method and one allowlist line in `hunt-program.ts`.
- **No new model surface.** `tools/register-threat-hunting-tools.ts` stays at
  eight tools. The baseline engine is a library; nothing in it is reachable from
  the model.
- No new runtime dependencies. No live Splunk / NotebookLM / MCP.
- `docs/milestones/TH6C-RECONCILIATION.md` — untouched.

## Verification

```sh
npm run typecheck                       # exit 0 — npm test type-STRIPS, it does not type-check
npm test
node --test tests/threat-hunting/baseline/
```

Measured at implementation time, not predicted: **940 tests, 202 suites, 940
pass, 0 fail** (879 before PEAK-02 — 61 new), and `tsc --noEmit` exits 0 with no
diagnostics. The typecheck is run separately and deliberately: `npm test`
type-strips rather than type-checks, and four real type errors once survived a
green run of this repository. That number is PEAK-02's measurement, left as taken;
the suite stands at **953** after GUARD-01 added the model-facing tool module's
first thirteen tests.

Then the end-to-end loop, offline, on the synthetic estate:

```
BaselineRequest(concept: "process creation", index: "endpoint",
                sourcetype: "acme:process", entityField: "host_name",
                valueField: "process_command_line", lookbackSeconds: 30d)
  → EstateProfiler.profile()          → BaselineRun   (outliers ranked;
                                                       provider.executedSearches has 1)
  → HuntProgram.proposeFromOutlier()  → HuntBacklogItem (source: "baseline-outlier")
  → program.backlog()                 → the item appears as "proposed"
```

**The four load-bearing tests:**

- **volume invariance** (`outlier-ranker.test.ts`) — the same estate with every
  count rewritten, and with the count column absent entirely, ranks identically.
  This is the milestone's central claim, and the one a future author is most
  likely to "improve" by adding a frequency term.
- **the floor is shared** (`estate-profiler.test.ts`) — a profile on
  `parent_process_name` (12%) and on `signature_status` (0%) is refused with a
  stated reason; a profile on `process_command_line` (96%) proceeds. Importing
  the mapper's constant is what makes this true; the test is what keeps it true.
- **blindness ≠ emptiness** (`estate-profiler.test.ts`) — an unreachable
  provider yields `insufficient-environment`; a search that legitimately matches
  nothing yields `no-data`. Never collapsed.
- **the boundary** (`baseline-boundary.test.ts`) — `src/threat-hunting/baseline/**`
  imports nothing from `hunt-orchestrator.ts`, `autonomy/**`, `detection/**`,
  `tools/**`, `knowledge/**` or `program/**`, and imports the guard as a
  **value**, proving it is a genuinely separate engine and not a re-entry into
  the hypothesis pipeline.

## Deferred — seams this milestone designs but does not build

- **Baseline findings do not feed the gap register.** A truncated profile is
  arguably a `bounding-gap`, and a sourcetype with no field above the floor is
  arguably a `telemetry-gap`. Folding `BaselineRun` into `HuntExecution` would
  widen a PEAK-01 contract; it is a named seam, not done quietly.
- **No reconciliation.** A baseline run takes no knowledge-plane input, so there
  is nothing to reconcile. A profile may therefore name a subject the knowledge
  plane never documented — which `reconciliation/types.ts` already calls
  `live-only` and explicitly **not an error**. Same ruling PEAK-01 made for the
  gap register.
- **No `HuntReport` section.** Outliers that become backlog items appear in the
  report's existing "what we did *not* hunt" section, so nothing is needed yet.
- **No model surface.** See above.
- **M-ATH is not covered.** PEAK's third hunt type — Model-Assisted Threat Hunts
  — is not built here and is not planned in this document.
