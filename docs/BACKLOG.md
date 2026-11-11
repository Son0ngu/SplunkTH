# Backlog

Work that is **not** started. Every item here is a plan, not a claim.

Delivered items are **kept in place** rather than deleted, with a note above them
recording what changed. An entry below carrying no such note is genuinely
unstarted. The notes are the point: a backlog that quietly rewrites its own
predictions is a backlog nobody can check.

Checkpoints:

- [TH6C CLOSED](milestones/TH6C-RECONCILIATION.md) —
  `v0.3.0-threat-hunting-core`, no live verification.
- [DET-01 COMPLETE](milestones/DET-01-COMPLETION.md) — offline-tested,
  **committed and tagged `v0.4.0-det-01`**, no live verification. The completion
  record was written while the work was still untracked and states that; it was
  true at the time, and the record has been **amended rather than rewritten**.
  Its own backlog (DET-01-01 … DET-01-06) is in
  [DET-01-LIMITATIONS.md](DET-01-LIMITATIONS.md) rather than duplicated here —
  **DET-01-01 is now done**, and that file says so.
- [PEAK-01 DELIVERED](threat-hunting/HUNT-PROGRAM.md) — the hunt program layer,
  offline-tested, no live verification. See the entry below.
- [PEAK-02 DELIVERED](threat-hunting/BASELINE-HUNT.md) — the baseline / EDA
  engine, offline-tested, no live verification. See the entry below.

The items below are the cross-cutting ones.

Ordering note: **LIVE-01 and LIVE-02 are the only items left that are genuinely
not started** — both are verification work on adapters that already exist and
are offline-tested. TH7-01 and PEAK-01 were architecture that could be developed
against fake adapters, and were — both are delivered. What neither they nor
anything else here can do without a live environment is the enterprise testing
they were built for.

**GUARD-01 was found after that note was written and is the one exception to it** —
it was code work, not verification, found by reading source while checking a
documentation claim rather than by running anything. **It has since been fixed**
(see the entry below), so LIVE-01 and LIVE-02 are once again the only items that
are genuinely not started.

---

## GUARD-01 — The model-facing tools do not consult `QueryGuard`

**Status: FOUND AND FIXED.** The finding below is kept as it was written, because
the gap is the record — what it was, why it survived, and what closed it.

**What closed it.** All three search tools now hand their composed SPL to
`admitSearch()`, which calls `QueryGuard.evaluate` and throws `GuardedQueryRefused`
on `DENY` before a `GuardedSearch` exists; the guard's rewrite is executed when
there is one. `admitSearch` is the only place in the module that calls
`guardedSearch`. Two further holes on the same path were closed with it: an empty
`indexes` list now composes no query at all (it would have produced `search index=`,
which the guard's `all-indexes-not-allowed` check does **not** catch, because the
term is present and merely empty), and a raw-event request above `maxRawEvents` is
refused rather than silently clamped by the provider.

**The module has tests for the first time** —
`tests/threat-hunting/threat-hunting-tools.test.ts`, 13 of them. The load-bearing
ones: a recording guard proves the query the guard judged is the query that ran
(delete the `evaluate` call and this is the only test that fails); a refusal is
asserted as `executedSearches.length === 0` rather than as "it threw"; and a source
scan asserts `guardedSearch(` appears exactly once and only after an `evaluate`
call, so a future tool cannot reach for the literal `"ALLOW"` again.

*(Named `GUARD-01`, not `GAP-01`: [GAP-REGISTER.md](threat-hunting/GAP-REGISTER.md)
already uses "gap" for telemetry and bounding gaps in the hunt program, and this is
not one of those — it is a missing control, not an unobserved subject.)*

`src/threat-hunting/tools/register-threat-hunting-tools.ts` is the module
designated as the model surface (§17/§18) — it exports `createThreatHuntingTools`,
the eight typed tools. Three of them run searches:

| Tool | Line | What it does |
|---|---|---|
| `estimate_search` | 278 | `guardedSearch(spl, budget, "ALLOW")` |
| `run_aggregate_search` | 337 | `guardedSearch(spl, budget, "ALLOW")` |
| `run_evidence_search` | 395 | `guardedSearch(spl, budget, "ALLOW")` |

**`QueryGuard.evaluate` is never called in this file.** The `"ALLOW"` is a literal
argument. `SplunkMCPProvider` then passes `search.guardStatus` into `boundedQuery`
and on to `runBoundedQuery` without re-evaluating, so on that path no guard
evaluation happens anywhere between the tool input and the wire.

The repository's own comments assert the opposite, which is why this is worth an
entry rather than a shrug — each sits directly above the unguarded call:

- `:273` — *"there is no unguarded path even for costing"* (`estimate_search`)
- `:389` — *"so the GUARD can see it and refuse an over-budget request"*
  (`run_evidence_search` — but the guard cannot see it, because it is not called)
- `:18` (file header) — *"every query the hunt runs still passes the guard on the
  way out"*
- `splunk-provider.ts:44` — *"`guardedSearch` below is the sole constructor"*, and
  `hunt-controller.ts:1203` — *"this is its only call site"*. Both were true at
  TH6C. There are now five call sites and the comments were never updated.

### Why it is a real gap and not a total absence of control

- **It is not §17's forbidden tool.** The tools take typed inputs and have no
  field for arbitrary SPL, so this is not `splunk_search(spl)` by another name.
- **The permission layer does see the scope.** `deriveFacts` declares a
  `splunk-search` resource carrying the indexes the caller named, so policy is a
  control that remains on this path — and `indexes.length > 0 ? indexes : ["*"]`
  means an empty request is declared to policy as `*`, which is honest.
- **What is missing is the second, independent control.** `QueryGuard` exists
  precisely so that scope, time bound and cost are enforced by code that is not
  the permission layer and not the model. On this path a caller-supplied
  `index=*` reaches the provider without the guard refusing it.

### Why it survived

**The module has no tests.** `grep -rln "register-threat-hunting-tools" tests/`
returns nothing, and neither does a search for `createThreatHuntingTools`. Every
other guard-derived path in the repository has a test that would fail if the guard
call were removed; this one has none, so the literal `"ALLOW"` and the comment
promising the guard could drift apart unnoticed. It is also **not wired up in
`src/`** — nothing calls `createThreatHuntingTools` yet — so the gap is latent
today and becomes live the moment the tools are registered. *(**Superseded by
[TOOLS-01](#tools-01--the-model-surface-had-no-caller-in-src) below:** the
surface is now registered behind `--hunt`. The sentence is kept as written
because it is the diagnosis that made the latency visible.)*

### The fix, as taken

1. ~~Evaluate `QueryGuard` in `splunkTool`'s `execute`~~ — done, but **not** where
   this entry predicted. The SPL is composed inside each tool's `run`, so
   `splunkTool` never sees it; admission therefore lives in a helper each `run`
   calls. `admitSearch` takes the composed SPL, evaluates the guard, throws
   `GuardedQueryRefused` on `DENY`, and mints the `GuardedSearch` from the
   decision's rewrite — the same pattern `HuntOrchestrator.execute` uses.
2. Tests added — 13, including the source scan.
3. The comments corrected. The file header now states the rule and names GUARD-01
   rather than asserting a property the code did not have.
4. Two comments *outside* that module were stale for the same reason and are now
   corrected too — the finding above lists them, and neither was in the original
   scope: `splunk-provider.ts` claimed "unguarded SPL reached the provider is a
   COMPILE error" (it is not — a caller can assert `"ALLOW"`, which is what this
   gap was), and `hunt-controller.ts` claimed `guardedSearch` "is its only call
   site" (there are five). Both now state what is actually true: the property is
   per-site, enforced by test and review rather than by the type.

**Two holes on the same path were found while fixing it, and closed with it** —
neither was in the original finding:

- **An empty `indexes` list composed `search index=`.** `[].join(" OR index=")` is
  `""`, and the guard's `all-indexes-not-allowed` check does not fire, because the
  term is present and merely empty. `requireIndexes` now refuses before a query
  exists.
- **An over-budget raw-event request was clamped silently.** `run_evidence_search`
  passed `| head N` with the comment "so the GUARD can see it and refuse an
  over-budget request" — which was false, and is now true: above `maxRawEvents` it
  is refused, and between `maxEvidenceSamples` and `maxRawEvents` it is rewritten
  down to the cap.

---

## PERM-01 — The §18 operation → approval mapping was declared and unenforced

**Found while planning the wiring below, not from a failing test.** The
permission layer had no test that drove a Splunk tool through it, so nothing
disagreed out loud.

§18 maps the three search operations onto approval:

| operation | §18 says | what happened |
|---|---|---|
| `metadata` | ALLOW | ALLOW — correct, by accident |
| `aggregate` | ALLOW | ALLOW — correct, by accident |
| `evidence` | **ASK** | **ALLOW** — wrong |

Measured, not reasoned: `run_evidence_search` **and** `run_hunt` were allowed
under **all five** profiles, `plan` and `deny-prompts` included — profiles whose
entire catch-all is DENY.

### The chain

1. `splunkTool` declares a `splunk-search` resource; `canonicalizeResources`
   passes it through with `rawEventRequest: operation === "evidence"`.
2. `isMutating` returns true only for a **filesystem non-read** resource
   (`src/types/permission.ts`). A search is never a mutation — and
   `tests/splunk-resource-kind.test.ts` case C *pins* that, correctly, because a
   search cannot change the enterprise.
3. So `isReadOnlyFactSet` was true for every search.
4. So every profile's `readOnlyOnly` allow-rule (specificity 2) matched and
   outranked its empty-match ask/deny rule (specificity 0).

`run_hunt`'s `permissionHint({requiresPermission: true})` did not help. The
engine short-circuits only on `requiresPermission === false`
(`src/permissions/engine.ts`), so a `true` hint is inert — it reads as a control
and is not one.

### The fix, as taken

A **second predicate**, not a widening of the first:
`requiresApproval(access)` in `src/types/permission.ts`, true for
`kind === "splunk-search" && operation === "evidence"`. `isMutating` is
untouched, so case C still holds and the write boundary still cannot see a
search.

`matchesRule`'s `readOnlyOnly` gate is now `isUnattendedSafe(facts)` =
`isReadOnlyFactSet(facts) && !resources.some(requiresApproval)` — read-only AND
not an operation §18 gates. The name is the point: `readOnlyOnly` is used by
every profile to mean *"may run unattended"*, and an evidence retrieval is
read-only and must not.

Pinned by `tests/splunk-operation-approval.test.ts` (9 tests), which drives the
**real** tool adapters through the **real** coordinator against the **real**
compiled profiles — the defect was a disagreement between three modules that
each looked right alone. The two load-bearing cases are the P11 ones: a fact set
that lies `readOnly: true` over evidence still ASKS, and one that lies
`readOnly: false` over an aggregate still ALLOWS, so the decision provably comes
from `resources` and not from the hint. A third pins the over-correction:
metadata and aggregate stay ALLOWED under every profile, because "deny all
Splunk searches" would also have made the evidence case pass and would have been
wrong.

---

## TOOLS-01 — The model surface had no caller in `src/`

**This is the reason GUARD-01 and PERM-01 both survived.** The backlog said it
plainly in the GUARD-01 entry — *"not wired up in `src/` … so the gap is latent
today and becomes live the moment the tools are registered"* — and the same
sentence was true of the permission mapping.

`createThreatHuntingTools` was called **only from tests**. Eight tools, a query
guard and a permission mapping, all dead code in `src/`.

### The fix, as taken

`src/cli/threat-hunting-tools.ts` — `createHuntToolSurface()` composes the eight
tools over `FakeKnowledgeProvider` + `FakeSplunkProvider`, and `src/cli/main.ts`
registers them behind **`--hunt`**.

- **The fakes are the honest choice, not a placeholder.** The live Splunk path is
  LIVE-01/LIVE-02, which has never run. A CLI that reached a real Splunk would
  claim an integration this repository has not built.
- **`QueryGuard` is the real one.** It is not injected, so the tool module builds
  its own default. A fake guard here would make the wiring prove nothing, and
  `tests/cli-hunt-tools.test.ts` asserts the refusal (`index=*` →
  `GuardedQueryRefused`, and `executedSearches.length === 0`) rather than
  inspecting a type.
- **The environment profile is built by ASKING the providers**, not read from
  `synthetic-environment.ts`. The test asserts `parent_process_name`'s coverage
  is **0.12** — the live-observed value — so a profile that skipped
  `profileFields` cannot pass.
- **Off by default.** The built-in coding-agent surface does not grow eight tools
  for runs that never asked to hunt.
- **A second system block** under `--hunt` states the two things a model would
  otherwise get wrong: the tools take typed inputs and there is **no SPL field**
  (§17), and the estate is synthetic, so findings are observations about a
  fixture and not facts about a real environment.

`profileEnvironment` is **deliberately not shared** with
`HuntController.#profileEnvironment`. That one carries availability accounting
and cancellation semantics this caller has nowhere to put; extracting a common
core would either widen this caller with fields it ignores or narrow that one —
and narrowing is how a hunt silently loses its `insufficient-environment`
signal. Three call sites of ~20 lines is the cheaper side of that trade.

---

## LIVE-01 — Live Splunk MCP Verification

**Goal:** validate `SplunkMCPProvider` against a real, supported MCP server.

The adapter is implemented and offline-tested against a fake transport. It has
now spoken to a real server, but only along its **search** path:
`discoverIndexes`, `discoverSourcetypes`, `runAggregateSearch` and the time
contract are live-verified against BOTSv1 (`scripts/live-splunk-smoke.ts`, six
checks green). Its remaining wire assumptions — `profileFields`,
`estimateSearch`, `runEvidenceSearch`, `lookupDetection` — are still unverified,
and so is every assumption about any estate other than BOTSv1.

### Required verification

- actual MCP tool schemas
- index discovery
- sourcetype discovery
- field profiling
- guarded aggregate search
- execution metadata
- cancellation
- `QueryLedger` correctness
- **no `QueryGuard` bypass**

### Restrictions

- metadata first
- no `index=*`
- no broad raw-event search
- no production changes

### Why it matters

Three unverified assumptions are load-bearing for TH6C's §10 gate. Until a live
probe exists, `dataModelCapabilities` stays empty and the `tstats` gate refuses
every acceleration claim — correctly, but unverified. LIVE-01 is what makes that
gate reachable.

---

## LIVE-02 — Live NotebookLM Verification

**Goal:** validate `NotebookLMKnowledgeProvider` against a real NotebookLM / MCP
backend.

Implemented behind the existing `KnowledgeProvider` interface without widening it,
and offline-tested against a synthetic corpus. The §24 smoke test was **skipped**
— no server binary, SDK or configuration exists in this environment.

### Required verification

- actual MCP tool schema
- telemetry lookup
- field knowledge
- citations
- existing detection lookup
- partial / malformed responses
- caching semantics
- `KnowledgeLedger` correctness

### Restrictions

- read-only
- no source mutation
- **no invented configuration names** — this is why no `.env.example` entry was
  created for NotebookLM in the first place

### The requirement a naive adapter fails

`observedAt` on every fact. A knowledge source that cannot say when it was last
reviewed cannot support the staleness reporting the knowledge plane exists for.

---

## LIVE-01 findings (2026-11-09) — wire verified; live hunt reaches the analyzer

A real Splunk 10.4.1 / BOTSv1 host (`splunk@192.168.237.131`, 33,413,777 events,
index `botsv1`) was reached through the `@tocharianou/splunk-mcp` server at
`127.0.0.1:3008/mcp`. `scripts/live-splunk-smoke.ts` passed every check: `ping`,
`listIndexes` (the extent survives), `discoverSourcetypes` (15, with counts), a
seven-day aggregate (7,171,970 events, 15 rows), exact window equality, the
35,540-event ground-truth hour, and the guard refusing an eight-day window.

**The four discovery/mapping gaps found by the first live audit are FIXED**
(2026-11-09):

1. Sourcetypes are discovered with `| metadata type=sourcetypes`, which returns
   the names raw search matches (`WinEventLog`, `XmlWinEventLog`) plus counts and
   last-seen times; tstats names are no longer used for discovery.
2. Fields are discovered with `fieldsummary` and coverage is measured from its
   count over the measured population, with bounded samples. Raw fields profile
   at their real coverage; `profileFields` no longer only sees indexed columns.
3. Role matching is case-insensitive, prefers a populated field over a merely
   existing one, and `SourcetypeKnowledge.coversConcepts` lets the enterprise
   name its own layout. A Windows 4688 rule resolves `new_process_name`,
   `Process_Command_Line`, `ComputerName` and `Account_Name` correctly.
4. Profiling/query windows anchor at the sourcetype's last event when the
   estate's end misses it, and raw evidence projects with a piped, deduped
   `| fields`; entity extraction uses the intent's physical group-by columns.

`scripts/live-bots-hunt.ts` now runs discovery, profiling, mapping, a real
aggregate (hundreds of events), a real evidence retrieval, and a verdict on the
live estate. The tested hypotheses end **`inconclusive`**: the analyzer requires
a distinguishing indicator on at least two hosts, and the tested BOTSv1
hypotheses did not meet that bar. No proposal was written, and none was
fabricated.

The remaining item is a product decision: choose a BOTSv1 scenario whose
indicator is genuinely distributed, or record a lab threshold of one host.

---

## TH7-01 — Autonomous Hunt Orchestration

> **DELIVERED as TH7A–TH7D (offline-tested).** The boundaries below were built
> and closed; see [threat-hunting/AUTONOMOUS-HUNTING.md](threat-hunting/AUTONOMOUS-HUNTING.md).
> One item did **not** land as written: TH7-01 anticipated the model would
> "propose a `DetectionCandidate`", and TH7 chose the stricter rule instead —
> the model may not supply a candidate or its SPL, and `DetectionBuilder` is its
> only producer. That is recorded in the TH7D closure rather than quietly
> applied, because it is a narrowing of the model's role.
> The entry is left below as the original statement of intent.

**Goal:** allow the model to choose the **NEXT bounded investigation step**.

Today `HuntOrchestrator` is deterministic and authoritative; the model has no
planning role. TH7-01 gives it one, inside boundaries that do not move.

### The model MAY

- choose the next hypothesis
- request a knowledge lookup
- request telemetry verification
- request an aggregate search
- request a narrowed evidence search
- refine a `SearchPlan`
- decide that more evidence is needed
- ~~propose a `DetectionCandidate`~~ — **not granted; see the note above**

### The model MUST NOT override

- `QueryGuard`
- `QueryBudget`
- `ReconciliationEngine`
- verification-class precedence
- ledger history
- `PermissionEngine`
- the production publishing boundary

### What TH7 is not

**TH7 does NOT mean arbitrary tool execution.**
**TH7 means model-driven planning over bounded capabilities.**

Concretely, the surface must still not express `splunk_search(spl)` or
`run_any_spl(...)` or `ask_notebook(prompt)`. The bounded semantic operation is
the unit, not the wire primitive — which is the same containment TH6A and TH6B
already use.

---

## PEAK-01 — The hunt program layer

> **DELIVERED (offline-tested).** See
> [threat-hunting/HUNT-PROGRAM.md](threat-hunting/HUNT-PROGRAM.md) for the
> architecture and [threat-hunting/GAP-REGISTER.md](threat-hunting/GAP-REGISTER.md)
> for the register. The entry is left below as the statement of intent.

**Goal:** take PEAK's thinking — Prepare, Execute, Act with Knowledge — into the
project, as a layer **above** the pipeline rather than a change to it.

**The diagnosis, verified by reading source rather than docs.** SplunkTH is a
complete *hunt execution engine*; PEAK is a complete *hunting program*. Every
ledger is constructed inside the runner and dies with it, so **the code can
detect a gap but can never say a gap recurred**. `ReconciliationEngine` already
emits an `EnvironmentDriftReport` with seven named categories,
`TelemetryMappingResult` already carries `unmappedConcepts`,
`ExistingDetectionRelationship` already has a `"gap"` member, and
`ReductionWarning` already reports truncation — all computed per hunt, consumed
by that hunt, and discarded.

So the gap register is an **accumulation problem, not a detection problem**.

**Scope as delivered:**

- `HuntBacklogItem` — PEAK Prepare. A hunt is a test, so the hypothesis is stated
  *before* the hunt and ATT&CK techniques live here rather than on the frozen
  `ThreatBehavior`.
- `GapRecord` + `program/gap-register.ts` — PEAK Act. Derived from what the
  pipeline already computed; the only authored field is a human's disposition.
- `program/metrics.ts` — derived counts, with `insufficient-environment` kept
  apart from `inconclusive`.
- `program/hunt-report.ts` — the stakeholder artifact, with "what we found" and
  "what we could not see" as separate fields that nothing merges.
- `program/hunt-program.ts` — the facade, plus `proposeFromGap`, the arrow that
  closes the loop.
- `program/store.ts` — `InMemory` + `JsonFile`, no new runtime dependency.

**What did NOT change:** the orchestrator, the controller, the action union, the
guard, the budgets, the detection/review-decision path, and the model tool
surface (still eight tools). `tests/threat-hunting/program/program-boundary.test.ts`
enforces that by source-scanning the layer against an import allowlist.

### Honest gaps recorded rather than papered over

- **Neither runner exposes reduction warnings.** `sources.reduction` is `false`
  on both adapter paths, so the register reports `bounding-gap:record-source:reduction`
  instead of defaulting to "not truncated". The gap closes by itself the day a
  runner exposes its warnings.
- **`HuntOrchestrator` has no `insufficient-environment` verdict.**
  `AssessmentVerdict` offers four values and none means "we could not look", so
  the adapter splits a non-committal verdict on a mapping that could not plan.
  That is a judgement, stated in the source so it can be disagreed with.

---

## PEAK-02 — Baseline / EDA hunting

> **DELIVERED (offline-tested).** See
> [threat-hunting/BASELINE-HUNT.md](threat-hunting/BASELINE-HUNT.md). The entry is
> left below as the statement of intent, with the one claim in it that did not
> hold corrected in place — because a backlog that quietly rewrites its own
> predictions is a backlog nobody can check.

**Goal:** PEAK's second hunt type — profile the estate and rank what is unusual,
with **no hypothesis**.

Delivered for the two reasons the entry gave:

1. It needed a **new engine**, not a new report. `HuntOrchestrator.run()` and
   `HuntController.run()` both begin with a `ThreatInput`; a baseline run has no
   threat and no claim to test, so it has its own loop.
2. PEAK's own warning — *"abnormal is not malicious"* — collides with a rule this
   repository already learned the hard way
   ([AUTONOMOUS-HUNTING.md](threat-hunting/AUTONOMOUS-HUNTING.md) §3, "high volume
   is not suspicion"). The ranking is therefore **entity-rarity and diversity
   weighted, not volume weighted**, and that definition got its own milestone.

**The seam held, exactly as predicted.** `HuntSource` already had
`"baseline-outlier"`, and `HuntBacklogItem` already carried `requiredConcepts` +
`hypothesisToTest`, so the engine emits backlog items with **no type change**.

**The reuse claim was wrong, and is corrected here rather than quietly applied.**
This entry said PEAK-02 "reuses `SplOptimizer` + `QueryGuard` + `ResultReducer` +
`SplunkProvider` unchanged." Two of the four hold:

- `QueryGuard`, `SplunkProvider` — **unchanged, yes.**
- `SplOptimizer` — reused, but only through a `TelemetryMapping` the engine
  constructs from live observation, because the optimizer's contract requires a
  mapping and the mapper that would normally supply one is hypothesis-bound.
- `ResultReducer` — **not reused.** It flattens the per-entity cross-tab the
  ranking needs, and lists `process_command_line` among its `NOISY_FIELDS` —
  precisely the column a baseline profile is usually about. PEAK-02 reuses its
  `ReductionWarning` **type** and emits its own bounds warnings.

---

## DET-01 — Detection Productionization

> **DELIVERED (offline-tested, tagged `v0.4.0-det-01`).** See
> [milestones/DET-01-COMPLETION.md](milestones/DET-01-COMPLETION.md) for the
> record, [DET-01-IMPLEMENTATION.md](DET-01-IMPLEMENTATION.md) for the reader's
> guide, and [DETECTION-ARCHITECTURE.md](DETECTION-ARCHITECTURE.md) for the
> design. The entry is left below as the statement of intent.
>
> **The pipeline below is built up to the human edge — and the last arrow is
> not.** Every stage through `DetectionProposal` exists, **two of them only
> partly** (see the diagram), and a human decision can be recorded against a
> proposal and an `ApprovedDetection` minted. **Publish does not exist**, no route
> to one exists, and that is a property of the design rather than a pending task:
> `ApprovedDetection` has no field to publish *to*. **The human edge is now
> reachable** — DET-01-02 added the caller (`--review`), so the boundary no longer
> rests on "nothing in `src/` calls it" but on a call site that structurally
> cannot choose the decision. Read the last arrow as what the design *forbids*,
> not as work outstanding.

**Goal:** a gated pipeline from a candidate to a shipped detection.

`DetectionCandidate` is explicitly not production-ready; its `status` field says
so and nothing deploys it. This item is what would change that — and only behind
human approval.

### The pipeline, as delivered

```
DetectionCandidate
  → DetectionValidator          built — reuses the guard's grammar
  → historical backtest         built — guarded SPL, proven-disjoint window
  → false-positive analysis     PARTIAL — classifyBacktest gives four answers rather
                                than three, but §6's FalsePositiveAnalyzer is NOT
                                built: the proposal's FalsePositiveSummary is
                                populated by the caller, so an empty summary means
                                "never taken", not "clean"
  → performance / cost validation   PARTIAL — readCost checks an estimate for
                                self-consistency, not affordability. No CostEstimator
                                component exists; measuring an estate is what would
                                make an estimate reliable, and there is no estate
  → existing-rule overlap validation   built — TH4, unchanged
  → DetectionProposal           built — §9, the last machine artifact
  → human approval              built — §10; reached by `--review` since DET-01-02,
                                which is the caller this line used to say did not exist
  → publish                     ✗ DOES NOT EXIST, BY DESIGN — see the note above
```

### Hard rule

**No autonomous publish.** The model may reach `DetectionProposal`. Only a human
crosses the last edge.

`live-verified` enablement status is currently **unreachable** in the overlap
vocabulary, and a guard test asserts it — documented is not active, and the day
someone makes it reachable they have to mean it.

---

## TW-01 — A search must have a time, and seven days is the most of it

> **DELIVERED (offline-tested).** The contract is in
> [threat-hunting/QUERY-PIPELINE.md](threat-hunting/QUERY-PIPELINE.md), *The time
> contract, and the 7-day ceiling*; the superseded ruling it amends is in
> [DETECTION-ARCHITECTURE.md](DETECTION-ARCHITECTURE.md). The entry is kept as the
> record of what was wrong and why the obvious diagnosis was the wrong one.

**Goal:** every search states the interval it runs over, in a form that can be
checked, and no single search spans more than seven days.

### The wrong diagnosis this entry replaces

An earlier report concluded the transport never sends `earliest_time`/`latest_time`,
so `search_splunk`'s `-24h` default overrode the in-SPL `earliest=`. **That is
false, and it was disproved by a controlled experiment, not by reading code:** a
query carrying `earliest="08/01/2016:00:00:00" latest="08/01/2016:01:00:00"`
returned the same 35 540 rows with and without a conflicting `earliest_time: "-24h"`
job parameter. **The in-SPL term wins.** What misled the report is that the server
echoes `Time: -24h → now` regardless of the SPL — that line is the job parameter
being printed back, not a statement about the window that ran. The old `-30d`
default returning zero was mundane: `now` is 2026, BOTSv1 is 2016.

### The defects that were real

| # | Defect |
|---|---|
| **D1** | `latest=now` anchored every composed window to wall-clock present, so `discoverSourcetypes("botsv1")` returned `[]` live — an estate read as empty because the window sat a decade after its last event |
| **D2** | No type carried an anchor or an absolute window; `LiveIndex` **discarded** the extent `RawIndex` already had |
| **D3** | The guard conflated **reach** with **width** and never read `latest=` |
| **D4** | Blindness was spelled as emptiness: a clipped window and a **failed** search both reported `count 0` |
| **D5** | The server's echoed `Time:` line was treated as the executed window |
| **D6** | The guard's time regex scanned the whole SPL, so a time-looking term inside a quoted value was read as the query's bound |
| **D7** | `rebindWindow` stripped the absolute interval and emitted `earliest=-<width>s` alone, so a backtest proposed over `[earliest, latest)` **executed** over `[anchor − width, anchor)` — a different period, and its own comment conceded the absolute interval was only "recorded on the result". The fake provider ignored the time bound entirely, so the offline demo could not catch it |
| **D8** | `#search` hard-coded `meta: { status: "success" }`, making `search-failed` unrepresentable and `complete` indistinguishable from `no-data` |
| **D9** | `#search` sent a **fixed** `output_fields` list — `["count","sourcetype","index","host"]` — for every query. The handler turns that into Splunk's `f=` parameter, and `f=` returns result objects with **no keys at all** as soon as it names a field the row does not have. Every composed query projects one column (`\| table sourcetype`, `\| table count`), so **every** field-reading search returned the right row COUNT and zero row CONTENT. This, not D1's window, is what `discoverSourcetypes("botsv1")` was reporting as `[]` — §28's blindness read as emptiness for the third time, at the transport's own call site |
| **D10** | `listSourcetypes` composed `\| tstats count … BY sourcetype \| table sourcetype`, **throwing away the count it had just computed**; the provider's `entry.eventCount ?? 0` then reported that absence as a measured zero. Visible only once D9 was fixed, because before it there was no `sourcetype` name to print beside the `0`. Live: `WinEventLog:Security (0)` for a sourcetype holding 380,109 events |
| **D11** | `QueryBudget.maxConcurrentSearches` stated a limit and **nothing read it**. The guard's only use was `budget.maxConcurrentSearches < 1` (`query-guard.ts:358`) — a sanity refusal that counts nothing — so the field was `1` at every call site and enforced nowhere. Meanwhile two fan-outs issue searches through `Promise.all`: `discoverSourcetypes()` over the index allowlist, and the profiling pass over **every discovered sourcetype** (fifteen concurrent jobs on BOTSv1, against 4 vCPU). A **stated but unenforced limit** is worse than a documented absence, because the number reads as a guarantee. The guard cannot enforce it at all: `evaluate(candidate, …)` sees one query and no in-flight state. Enforced now by `SearchSlots` in the transport, where concurrency is observable; the default budget states `2` and a cap below `1` is refused at construction, because a limiter that never grants would queue forever and a hang presents as a slow estate. **What the enforcement has as evidence, stated exactly, because the field's whole history is a number read as a guarantee**: unit tests of the limiter alone (`search-slots.test.ts`, 14), and three wiring tests in `splunk-mcp-http-client.test.ts` that read a scripted server's **request log** and assert the peak in-flight `tools/call` count. There is **no live measurement** — the fifteen-job profiling fan-out has never been observed being held to two against a real server. That is one measurement away from being discharged, and it is named here rather than implied by the word "enforced" |
| **D12** | **The outcome was thrown away one layer above where D8 stopped it.** D8 gave the transport six values so that "the search ran and the estate was quiet", "the server clipped the set" and "the response was not readable at all" would stop arriving downstream as one word. They arrived as one word anyway, because **nothing above the transport read the field**: `ReducedEvidence` had no `outcome`, `reduceAggregate`/`reduceEvidence` never touched `result.meta.outcome`, and `#ledgerEntry` derived both the stance and the finding from `evidence.totalEvents === 0` alone. So an `unknown` response with zero rows was written into the evidence ledger as **stanced `refuting`** with the sentence *"No events matched the AGGREGATION query over 3600s."* — a claim about the enterprise assembled entirely out of our own failure to look, in the artefact §20 exists to make a hunt re-derivable from. The same substitution sat in four more places: the analyzer's `refuted` branch (reading the `no-rows` warning code), the query ledger's `backendStatus: "success"` literal, the profiler's warning code where its *status* was already `unverified`, and `backtest-engine.ts`'s `refused()` path, whose `no-rows` code asserted the opposite of its own `evaluable: false`. Fixed by carrying the outcome onto `ReducedEvidence`, narrowing the negative to `no-data` alone, and adding a `negative-unestablished` warning code for the rest. The rule lives beside `SearchOutcome` rather than in the reducer, because five call sites across three layers ask the same question and the layers may not import each other. **The narrowing was itself too broad, and D13 is the correction**: it read `complete` as *"a row came back reporting events, so zero rows beside it is two components disagreeing"*, which mistakes a **row** count for an **event** count. **Test evidence:** 18 tests across 5 suites; the load-bearing pairs hold the emptiness fixed and vary only the outcome (`domain-model.test.ts` — same mapping, same hypothesis, same zero rows, verdict `refuted` vs `inconclusive`; `synthetic-hunt.test.ts` — same empty estate, stance `refuting` vs `neutral`), so a regression to row-count reasoning fails on the case that differs rather than on a hard-coded expectation |
| **D13** | **D12's fix, and the whole family behind it, rested on a unit mistake: "this result is empty" was being read off a ROW count and reported as a fact about EVENTS.** `SearchOutcome` is derived from the transport's `Results: N` line (`classifySearchOutcome` ← `reportedResultCount`), and `N` counts rows. A bare `\| stats count` over a quiet window returns exactly **one** row — `{count: 0}` — which Splunk reports as `Results: 1`, so the run is `complete` while **zero events matched**. That is not two components disagreeing; it is the ordinary shape of a completed search that found nothing. Under D12 it was stanced **`neutral`** with the ledger sentence *"The AGGREGATION query over 3600s returned nothing readable, and the run reported `complete` rather than a completed empty search"* — a claim that a response had not been read, about a response that had been read perfectly. The reducer did not fire at all (`:117` gated on `rows.length === 0`, and here a row had arrived), so the two components that were supposed to catch this each held half of it. **Two questions, one quantity**: `totalEvents === 0` is "did the estate match anything", `rows.length === 0` is "did anything reach me", and only the first is a reading of the enterprise. Fixed by replacing the outcome-only predicate with a **shape-aware** one — `accountsForEmptyResult(outcome, rowsInHand)` (`no-data` → true; `complete` → `rowsInHand > 0`; else false) — and gating both reducers on **either** emptiness so a summary row cannot slip past on the row question. D13 also fixes the reason the offline suite could never see any of this: `fake-splunk-provider.ts`'s `#projectAggregate` returned `[]` for an empty bare-count run — the zero-**row** shape, which is the *other* situation — while its own comment two lines above stated the live rule correctly ("a bare `stats count` returns one row with one column"). Comment right, code its opposite, so every case that turns on the distinction was untestable offline. **The sibling originally reported alongside this is NOT a live defect, and is recorded here as measured rather than assumed:** `totalEvents > 0` with no rows cannot be reached through any shipped provider, because the live client sets only `status`, `totalRows` and `elapsedMs` (`splunk-mcp-client.ts:510-514`) and never `totalEvents`, so `splunk-mcp-provider.ts:403`'s `?? rows.reduce(…)` fallback always derives the event count from the same row array the reducer sees. The **real** reachable case is the one above — zero events *with* a row — and it was reachable in production and invisible in test. **The same unit confusion, one field over, in the query ledger**: `hunt-orchestrator.ts:1437` wrote `totalRows: evidence.totalEvents` — an event count under a field its own type documents as *"rows the backend said the search produced, before any cap"* — while both quantities sat in the `resultSummary` two lines above. No branch reads it, so it misled a reader rather than a decision; it now records `evidence.returnedRows`, which is the right quantity imprecisely (it is post-cap, because the provider discards the transport's genuine pre-cap count — a named seam needing a `SearchResultMeta` field). **Test evidence:** the `(outcome × shape)` table in `negative-establishment.test.ts` (all six outcomes crossed with both shapes), the fidelity test that runs the real `FakeSplunkProvider` and asserts a bare count over an empty scope returns exactly one `{count: 0}` row with `outcome: "complete"`, and two ledger pairs in `synthetic-hunt.test.ts` that hold the one-row-zero shape fixed and vary only the outcome (`complete` → `refuting` with the sentence *"No events matched the AGGREGATION query"*; `unknown` → never refuting) |
| **D14** | **Three sites that D12 and D13 did not reach, plus the surface a model reads — found by auditing the fix rather than the symptom.** All four are the same substitution (*our own failure to look, recorded as a fact about the enterprise*), in the places the earlier passes did not search. **(a) `detection/backtest-engine.ts` certified a zero the run never accounted for.** The engine computed `firings` from the rows and set `evaluable` from the outcome alone — `insufficient-environment` and `unknown` excluded, everything else evaluable — so a `complete` or `partial` run that returned **no accounting row** produced `firings: 0`, `evaluable: true`, and `classifyBacktest` turned that into **`no-firing`**: a certified negative, the one verdict `refutes()` returns true for. The engine had no shape test at all, which is the half of D13 that D13 fixed in the reducer and the ledger and left here. Fixed with `accountsForEmptyResult(outcome, rows.length)` on the same two questions — a zero that arrives *with* `{count: 0}` is still `no-firing` (the quiet estate D13 established), and a zero that arrives without one is `evaluable: false`, which the existing branch order already converts to `not-run`. The engine's own `negative-unestablished` warning carries the precise cause, since the `not-run` sentence is shared with the genuinely-not-evaluable case. **The `not-run` detail sentence was deliberately left unchanged** ("never tested", asserted by `detection-phase-d.test.ts:111`): it errs toward claiming **less** coverage, which is the safe direction, and the new warning states which of the two situations produced it. **(b) `autonomy/action-validator.ts` accepted a `refuted` conclusion from an analyzer that had asked for more evidence.** The `supported` branch required a supporting ledger entry; the `refuted` branch — added under D12 — required only that the verdict not be `supported` and not be `undefined`. So `needs-more-evidence` and `inconclusive` were admitted, and §32's own sentence ("REFUTED requires valid negative evidence, not missing evidence") was enforced against *absence* while the two verdicts that **are** missing evidence passed. Now written as a positive requirement — `analyzerVerdict !== "refuted"` refuses — so a verdict added to the analyzer's vocabulary later arrives already denied rather than silently admitted. **The reachable end-to-end case is `needs-more-evidence`, and it is genuinely reachable**: the canonical hunt narrowed to the single host the aggregate surfaced (`host_name:host-014`) makes the analyzer return `needs-more-evidence`, and the old validator minted `finalStatus: "refuted"` from it. A clean-coverage `refuted` remains unreachable offline, because the synthetic estate's `acme:process` mapping is deliberately mismatched so `#coverageInsufficient` is truthy whatever the outcome — stated here rather than left for a reader to discover from a fixture. **(c) `splunk/fake-splunk-provider.ts`'s evidence path derived `outcome` from the list AFTER the budget cap** (`returned.length > 0`) while `totalEvents` beside it counted the run — D13's own unit mistake, one path over, missed when the aggregate path was corrected. With either cap at 0 the two disagree on **every** nonempty match, so the provider reported an estate full of matching events as `no-data`; `\| head 0` is what `query-guard.ts` renders for a zero-sample budget, so this was composed by the pipeline rather than invented for a test. Now read from `events.length`, the run's own match. **(d) The tools returned the counts and dropped the sentence.** `register-threat-hunting-tools.ts` returned `totalEvents`/`returnedRows` and `events` but not `result.meta.outcome`, so the surface a **model** is handed could not distinguish a search that failed from an estate that was quiet — D8's substitution re-created at the last hop, after every layer between had been given the vocabulary. Both search tools now carry `outcome`, and the test forces a fixed value through a provider subclass over an otherwise ordinary run, because no row count can produce `search-failed` and a hardcoded or dropped field would otherwise look identical to an honest one. **Disclosure, because it bounds what this row is worth:** this audit's completeness-critic pass **failed on an auth error** (19 agents, 18 completed, `critique: null`), so the finding list was never gap-checked — the four above are the ones the pass confirmed, not a proof that no fifth exists. And the pre-cap row count (`ExecutionMeta.totalRows`, parsed at `splunk-mcp-provider.ts:723` then discarded) is a **named seam, deliberately not built**: nothing reads it yet, and a field added before its reader is how D11's unenforced limit happened. **Test evidence:** the 5-case `(outcome × rows)` table in `detection-ir.test.ts` asserting `evaluable`, `firings`, warning codes and `(outcome.kind === "not-run") === !evaluable`; the `needs-more-evidence` rejection plus the `validateAgainstState` verdict table in `planner-policy.test.ts`; the raw-path cap test in `negative-establishment.test.ts`; and the two tools tests above |

### The conflict register — existing behaviour that violated the contract
Recorded because the review asked for it explicitly, and because **none of it was
correct under the new ceiling**:

| Where | Was | Now |
|---|---|---|
| `autonomy/action-validator.ts` `MAX_REQUESTED_TIME_RANGE_SECONDS` | **400 days** — a validation ceiling **57×** the hard cap, so validation *admitted* requests the guard would refuse | reduced to `MAX_SEARCH_WINDOW_SECONDS`; validation and enforcement agree |
| `planning/query-guard.ts` rewrite remedy | emitted `earliest=-${budget.maxLookbackSeconds}s`, which with a 30-day budget rewrote **into a window its own ceiling denies** | renders the absolute pair from the resolved window, clamped to `effectiveMaxSeconds(budget)` |
| `query-planner.ts`, `autonomy/planner.ts`, `autonomy/hunt-controller.ts`, `detection/detection-builder.ts` — 30-day lookback defaults | every default hunt search would be DENIED | **constants unchanged**; the window is clamped at construction, so the planner never states a window its own guard would deny |
| `splunk/fake-splunk-provider.ts` | the offline analogue ignored the time bound, so it could not diverge visibly from the live rule | declares the synthetic estate's domain and returns nothing for a window outside it — the D7 regression is now catchable offline |
| `tests/threat-hunting/efficiency.test.ts`, `baseline/estate-profiler.test.ts`, `detection-ir.test.ts` | fixtures hand-built `guardedSearch(…, "ALLOW")` over 30- and 14-day windows | windows shrunk to ≤7 days; the fixtures were constructing searches the guard would now deny |
| `scripts/review-demo.ts` | backtest fixture window of exactly 30 days | derived from the estate's own domain, two adjacent 7-day weeks |

Deliberately **not** touched: `reconciliation.test.ts`,
`environment-snapshot.test.ts`, `review-decision.test.ts` and the
`LiveIndex.overSeconds` figures of 30 days. Those are **estate, retention and
planning-bound** facts, not search windows. The ceiling is on `SearchWindow` width,
not on how much history an estate may hold; `planningBoundSeconds = 30 days` stays.

### The live run, and the two defects only it could find

`MCP-ADAPTER.md` §1 said *"Verified against a live Splunk server: **NO**."* That
is no longer the case for the search path: `scripts/live-splunk-smoke.ts` runs
against BOTSv1 and passed every check, which is what turned up D9 and D10 — both
invisible to the offline suite, because a scripted server returns whatever the
script says and the script never modelled `f=`.

| Check | Live result |
|---|---|
| extent survives `list_indexes` → `discoverIndexes` | `2016-08-01T00:00:00+00:00 → 2016-08-29T05:58:59+00:00`, 33,413,777 events |
| `discoverSourcetypes("botsv1")` | **15**, with counts (`WinEventLog:Security 380109`, `fgt_traffic 379985`, …) |
| a 7-day window inside the domain | `complete`, 15 rows, 7,171,970 events |
| the reported window **equals** the requested window | both `earliest=1470009600 latest=1470614400` |
| the ground-truth hour `2016-08-01T00:00:00Z`–`01:00:00Z` | **35,540 exactly** |
| an eight-day window | refused by `QueryGuard`, before anything reached the network |

**D9, measured by holding the query fixed and varying only the list:**

| `output_fields` sent | Server said |
|---|---|
| omitted | 15 rows, every `sourcetype` printed |
| `["sourcetype"]` (exactly the projected column) | 15 rows, every `sourcetype` printed |
| `["sourcetype","host"]` (one the row lacks) | 15 rows, **all fifteen empty** |
| `["host"]` (only one the row lacks) | 15 rows, **all fifteen empty** |
| the four-field list the transport sent | 15 rows, **all fifteen empty** |

So `f=` fails on **partial match**, and a single fixed list cannot be correct for
every query — a hunt's projection varies by rule. The repaired list would have to
be derived by parsing SPL to guess what columns a search will emit, and a guess
whose failure mode is a silently empty row set is the exact failure this list of
defects exists to name. The argument is therefore not sent at all.

**A live constraint carried, not buried.** The MCP server abandons a search job
after **60 seconds** (`search.js`: 60 polls at 1 s) and no client setting moves
that wall. A seven-day *raw-event* aggregate over 33,413,777 events does not
finish inside it — measured twice — so on this lab the ceiling-legal width and the
affordable width are different numbers and the narrower one wins. This is a
property of the server, not of the contract: the failure is **loud**
(`search-failed`, which the caller records) and is never read as `no-data`, which
is precisely why the outcome type exists. Finding it also showed the transport's
30 s default timeout is *shorter than the server's own limit*, so it replaced the
server's explanation with a client-side one; the live script sets it above 60 s so
the server gets to speak. **The default is now 10 minutes**, on the operator's
instruction, so that this holds for every caller and not only for the live script.
What that does and does not buy is worth stating exactly: it does **not** let any
search run past 60 seconds, because the wall is the server's and no value on this
side moves it. What it buys is that a search which cannot finish fails with the
**server's** diagnosis instead of our impatience. The cost is bounded and real — a
genuinely unresponsive endpoint now takes ten minutes to fail rather than thirty
seconds, and under the concurrency ceiling a hung call holds its slot for that
whole time.

**Why the wall is not simply raised, recorded here because the reason is not in
the repository.** The deployment already carries **three** patches to
`@tocharianou/splunk-mcp` 1.0.1. None is optional, and all three are in the same
few lines of `dist/index.js`:

| # | Patch | What breaks without it |
|---|---|---|
| **(a)** | `handleRequest(req, res, req.body)` — pass the third `parsedBody` argument | `express.json()` upstream has already drained the stream, so the SDK re-reads a consumed body and **every** POST answers `-32700 Parse error: stream is not readable`. As published the server cannot serve **any** spec-compliant MCP client over HTTP |
| **(b)** | `sessionIdGenerator: undefined` — the SDK's documented stateless form | a set generator selects **stateful** mode, so the SDK mints `Mcp-Session-Id` and then rejects non-initialization requests that omit it (`Bad Request: Mcp-Session-Id header is required`). `http-client.ts` is written against a stateless server |
| **(c)** | `app.listen(port, '127.0.0.1')` — bind loopback instead of every interface | **the security one, and the reason a reader must not conclude "two wire patches".** `app.listen(port, …)` names no host, so Node binds every interface — `ss -ltn` confirms `*:3008` — and this server holds the Splunk **admin** credential. As published it put an authenticated Splunk API on the LAN. Observed, not theorised |

Raising `MAX_POLL_ATTEMPTS` beyond 60 would therefore be a **fourth** patch, and
a further patch to a third-party package is **forbidden without explicit
authorisation** — the rule is not derived from anything in this repo, which is
exactly why it is written down here. Two consequences if it is ever authorised:
the installer must carry it or a reinstall silently reverts the server to a
60-second wall (the same silent-revert shape as the three patches above), and the
sentence above — "no client setting moves that wall" — becomes false and must be
revised rather than left standing.

**The live-verified search path is a patched build, and saying so is part of the
claim.** Every result in this file that came from a live run came from a server
carrying (a), (b) and (c). A reader reproducing the live path from this
repository alone cannot reconstruct that dependency, because the patch lives in
the lab project's installer, not here — so it is named here as a precondition
rather than left as an unstated one.

### What was not built

- **Multi-window / full-estate execution.** A request wider than the ceiling is
  denied, never split — each fragment would pass the guard while the cumulative
  cost is what the ceiling exists to prevent. A named seam.
- **A separate retention or age policy.** The ceiling is on width; forbidding *old*
  data is a different question and a different field.
- **Subsearch support.** Denied outright, rather than writing a parser whose bound
  propagation cannot be proven. Nothing the pipeline generates uses one.
- **Anchor discovery with no configuration.** Needs the sourcetype-renaming trap
  (`WinEventLog:Security` and `wineventlog:security` both present, 14 131 490 and
  87 430 events) resolved first.

---

## TH7 entry criteria

> **TH7 has since been delivered (TH7A–TH7D, offline-tested).** This was the gate
> it had to pass to *begin*, and it is kept as the record of that gate — the boxes
> are left unticked because they were a precondition, not a status.
>
> **One of the nine boxes did not hold when this was written, and the correction is
> kept rather than asserted away.** "`QueryGuard` cannot be bypassed" was **false**:
> the four guard-derived search paths were intact, but
> `tools/register-threat-hunting-tools.ts` constructed a `GuardedSearch` marked
> `"ALLOW"` at three sites without ever calling `QueryGuard.evaluate` — that was
> **GUARD-01**. **It has since been fixed**, so all nine boxes hold today: the three
> tool sites now evaluate the guard through `admitSearch` and refuse on `DENY`. See
> the GUARD-01 entry above, and "Where the guard sits" in
> [threat-hunting/ARCHITECTURE.md](threat-hunting/ARCHITECTURE.md) for the five call
> sites side by side. The last two boxes never depended on this: the tool surface is
> bounded and still has no `splunk_search(spl)`, which is exactly why GUARD-01 was a
> missing second control rather than an escape hatch.

TH7-01 may begin only when every box is checked. These are not aspirations; each
one is checkable against the repository.

- [ ] generic core remains green
- [ ] TH6C remains green
- [ ] ledger invariants remain intact
- [ ] `QueryGuard` cannot be bypassed
- [ ] `ReconciliationEngine` remains deterministic
- [ ] future agent toolset is bounded
- [ ] no arbitrary `splunk_search(spl)` capability is exposed
- [ ] no arbitrary `ask_notebook(prompt)` capability is exposed
- [ ] production publishing remains unavailable

**Live MCP verification is strongly preferred before real enterprise TH7
testing, but TH7 architecture may still be developed against fake adapters.**

That distinction is deliberate: LIVE-01/LIVE-02 verify the wire, TH7-01 builds the
planning loop, and the fake adapters are first-class enough that the second does
not have to wait for the first — provided nothing produced along the way is
described as live-verified.
