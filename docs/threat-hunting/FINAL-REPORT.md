# Threat hunting specialization — final report

> **This is the report as of the TH0–TH6C core, and it is left as written.**
> It records 162 tests on `splunkth/threat-hunting-core`; the suite is now 940.
> Several statements below — in particular §19's *"Neither adapter is
> implemented"* and §20's *"Structurally ready; not implemented, and not
> started"* — were true at this commit and are **not true now**.
>
> What has landed since, each with its own document: the Splunk MCP evidence
> adapter and the NotebookLM knowledge adapter (TH6A/TH6B), the
> knowledge-vs-live reconciliation (TH6C), autonomous model orchestration (TH7),
> the detection engineering pipeline (DET-01), the hunt program layer (PEAK-01)
> and the baseline / EDA engine (PEAK-02). See
> [ARCHITECTURE.md](ARCHITECTURE.md) for the current picture, and
> [../IMPLEMENTATION.md](../IMPLEMENTATION.md) for the milestone table.
>
> It is kept unedited because a report of what was true at a commit is evidence;
> a report quietly updated to match today is not. Read the numbers below as
> **that commit's**, not as the repository's.

Branch: `splunkth/threat-hunting-core` · 5 commits on top of `3e39e11`
Suite: **162 tests / 21 files / 162 pass / 0 fail** · `tsc --noEmit` clean

---

## 1. Generic test result

**106 generic core tests pass, unchanged.** No generic test was modified,
skipped or weakened. The core suite is the same 106 tests that were green before
this work began, and `npm test` runs both layers in one invocation.

No generic core file was modified to accommodate the domain except the two
permission files in item 18 below, which the brief itself asked for at §18.

## 2. New threat-hunting test result

**56 new tests across 3 files, all passing.**

| File | Tests | Covers |
|---|---|---|
| `synthetic-hunt.test.ts` | 15 | §25 end-to-end, §23 constructed-not-copied, §24 overlap, §16 guard |
| `efficiency.test.ts` | 17 | §26 cases A–H |
| `domain-model.test.ts` | 24 | §3, §5, §6, §11, §13, §20, §21 |

These were written to assert on **decisions**, not on SPL text. Asserting on the
query string would be brittle and, worse, would pass against a pipeline that
produced the right string for the wrong reason.

## 3. Source tree added

24 TypeScript files under `src/threat-hunting/`, in five layers:

```
types/        threat · hypothesis · telemetry · query · evidence · detection · provenance
knowledge/    KnowledgeProvider + FakeKnowledgeProvider
splunk/       SplunkProvider + FakeSplunkProvider + synthetic-environment
planning/     threat-interpreter · hypothesis-builder · telemetry-mapper
              query-planner · spl-optimizer · query-guard
analysis/     result-reducer · evidence-ledger · evidence-analyzer
detection/    overlap-analyzer · detection-builder
tools/        register-threat-hunting-tools
hunt-orchestrator.ts
```

Plus `src/permissions/spl-risk.ts` (§18, item 18).

## 4. `ThreatInput` / `ThreatBehavior` model

`ThreatInput` (§4) carries all five kinds — `idea`, `poc`, `cve`,
`threat-intelligence`, `existing-rule`. MVP is **text only**: no GitHub fetching
and no web scraping, per §4.

`ThreatInterpreter` (§5) extracts `ThreatBehavior`: structured surfaces
(`process`, `network`, `authentication`, `file`) plus entities and
`requiredTelemetryConcepts`. It **cannot emit SPL** — it knows nothing about this
enterprise's telemetry, so any field name in its output would be a guess
presented as a fact. This is asserted directly: the serialised behaviour is
checked for `index=`, `sourcetype=` and pipe commands.

Uncertainty is first-class. A description outside the interpreter's vocabulary
produces an `uncertainty` note rather than a silently empty behaviour, and an
`idea` produces more uncertainty than a `poc` — asserted in both directions.

## 5. `HuntingHypothesis` model

`status: open | supported | refuted | inconclusive`, with `alternativeExplanations`
required at construction. A hypothesis that cannot name the benign producers
before the hunt begins is a conclusion wearing a hypothesis's name.

The lifecycle is enforced by `canTransition` / `transition`: any terminal move
from `open`, and **no move out of a terminal status**. `transition` *throws* on
an illegal move rather than ignoring it. This prevents a real failure — a
hypothesis supported in one round and refuted in a later one because a
refinement found nothing, making the detection candidate's justification depend
on which round ran last.

## 6. `KnowledgeProvider` contract

Five separate lookups: `lookupTelemetry`, `lookupFields(subject)`,
`lookupSearchGuidelines(topic)`, `lookupExistingDetections(concepts)`,
`lookupDataModels(subject)`. Not one opaque `lookup(question)` — that would
return an untyped blob and lose exactly the distinction §2 forbids merging.

Every returned fact carries `Provenance` with `source: "knowledge"` and an
`observedAt` review date. `lookupFields` is scoped to fields **of** the subject,
because returning the whole dictionary lets the mapper resolve a
`process_command_line` claim while working on a FILE concept — how a field from
one sourcetype ends up in another's mapping.

`FakeKnowledgeProvider({ unavailable: true })` throws on every lookup, and the
pipeline degrades to evidence-only rather than crashing.

## 7. `SplunkProvider` contract

`discoverIndexes`, `discoverSourcetypes`, `profileFields`, `profileDataModels`,
`runSearch`, `runEvidenceSearch`, `lookupExistingDetections`.

**There is deliberately no `search(spl: string)`** (§8). Two mechanisms enforce
it: `GuardedSearch` is the only search input type and `HuntOrchestrator.execute`
its only constructor; and the model-facing surface has no search tool at all
(§17). `runSearch` and `runEvidenceSearch` are separate because they are bounded
differently — collapsing them would make one of the two bounds always wrong.

## 8. `TelemetryMapping` contract

Maps a concept onto index, sourcetype, field mapping, with a verification ladder:

```
SEVERITY = { verified: 0, unverified: 1, mismatch: 2, absent: 3 }
worseOf(a, b) → the worse of the two
```

A mapping is exactly as trustworthy as its **weakest column**. `mismatch` is
still **usable** — degraded, not dead, and the disagreement travels with it.
Only `absent` disqualifies; exported as `isMappingUsable` because the predicate
had been written twice with the two copies disagreeing.

`MIN_GROUPBY_COVERAGE = 0.5` is the floor below which a field is unusable for a
GROUP BY but still usable for FILTERING — one number, two different
consequences, decided in the mapper.

## 9. `QueryIntent` / `SearchPlan` model

`QueryIntent` (§12) precedes all SPL and carries `concept: string` — the
telemetry concept the query observes. That field is load-bearing: it is what
lets the analyzer refuse a finding drawn from a concept that could not carry the
behaviour. A file-creation query cannot evidence a payload download, but both
return rows.

`QueryIntent` structurally **cannot carry SPL**, which is how §21's "do not
directly produce arbitrary SPL here" is enforced by the type rather than by a
comment.

## 10. Optimizer behavior

`tstats` is admitted only when **all four** hold: the concept is eligible, the
mapping **names** a data model, the model is known to the environment, and the
model is accelerated **and** exposes every required field. Anything less falls
back to a raw search — so §14's "do NOT blindly rewrite every query to tstats"
is a set of gates rather than a comment, and fallback is the default rather than
the exception.

`escapeSplValue()` escapes backslash and quote, so an entity value taken from an
untrusted threat report cannot inject a `|` command. `rawEventPreview` is drawn
from `budget.maxEvidenceSamples` so the `| head` and the reducer that consumes it
cannot drift apart.

## 11. `QueryBudget` / `QueryGuard` behavior

The budget (§15) is passed at construction. **There is no model-facing tool that
accepts one** — §15's "the model does not get to override the budget" is
structural, not advisory. It bounds the hunt's *rounds* as well as its queries:
`maxRounds = 1 + requiredTelemetryConcepts.length * 2`.

`QueryGuard.evaluate` returns `ALLOW | REWRITE_REQUIRED | DENY` and is a pure
function over a candidate plus an environment. **It exists outside the LLM**
(§16). It denies `index=*`, unknown indexes, unbounded time ranges,
over-budget searches, and raw evidence when `allowRawEvidence` is false — each
with a `remedy` string, because a refusal a caller cannot act on just moves the
failure.

The structural guarantee: `HuntOrchestrator.execute` is the only `GuardedSearch`
constructor and **throws** on DENY (`refusing to execute a DENIED query`). An
unguarded search cannot be expressed. Asserted twice.

## 12. `ResultReducer` behavior

The **only** path from a `SearchResult` to anything model-facing (§19). It
bounds rows, **strides** samples rather than taking the first N, and reports
`ReductionStats` — `inputRows`, `outputTopValues`, `samplesKept`,
`samplesDropped`.

`samplesKept + samplesDropped === inputRows` is asserted directly. A reduction
that silently drops rows produces a confident finding resting on a subset nobody
counted, and §19's requirement is not merely to bound the payload but to make the
bound visible.

## 13. `EvidenceLedger` behavior

Append-only, with `supporting | refuting | neutral` stances and
`byStance(hypothesisId)`. Prior entries are consulted so a second round of
evidence **corroborates** rather than restarts: the verdict is about the
hypothesis, not about the most recent query.

`byStance` returns all three stances together because it is the query every
consumer actually makes, and doing it at each call site invites the mistake of
counting a `neutral` entry as support.

## 14. `EvidenceAnalyzer` / refinement behavior

Findings are attributed to **indicators and hosts**, never to volume. Support
additionally requires the indicator on at least `minDistinctHostsForSupport`
(default 2) hosts: one host is as consistent with a user installing software as
with the described behaviour.

This is where the fixture earns its keep. `host-001` runs benign administrative
PowerShell on a schedule from `C:\ProgramData\Acme\Scheduled\`, so a hunt that
reported the hosts the *query returned* rather than the hosts that showed the
*indicator* would name it. The volume-versus-evidence trap is only detectable
because the benign producer is present.

**The null-result branch reads coverage before it reports a verdict:**

```
no rows + coverage insufficient → inconclusive
no rows + coverage usable       → refuted
```

"We looked and it was not there" and "we could not look" both produce an empty
result set, and an assessment that conflates them reports a negative finding it
has not earned. The distinction is invisible from the outside — both produce an
unsupported verdict and no detection — which is why it has a dedicated test.

Refinement returns a `QueryIntent` (not SPL) through planner → optimizer →
guard, with `concept` preserved and the observed hosts carried as entity
constraints.

## 15. `DetectionCandidate` behavior

`status: "candidate"`. §22 is explicit that it is not production-ready, and the
type says so; nothing in this repository deploys it anywhere.

§23 is the constraint that makes the last step hard — the candidate must be a
**detection**, not the hunt query saved under a new name. `DetectionBuilder`
constructs rather than copies, refuses to build with no supporting evidence
(returning `undefined`, so the caller must handle the refusal), and refuses when
overlap analysis reports `covered` or `duplicate-risk`. `isCopiedHuntQuery()`
checks the result is not the hunt query with whitespace normalised.

Every candidate states its known false positives, its assumptions, and a
validation plan with success criteria and a proposed lookback.

## 16. Synthetic E2E hunt trace

Real output from the §25 scenario, offline, no Splunk, no API key:

```
STATUS:     supported / hypothesis: supported
CONCEPTS:   file creation -> payload download -> process creation
MAPPED:     file creation=verified, payload download=verified, process creation=mismatch
UNMAPPED:   (none)
DISAGREE:   parent process: kb="parent_process_name documented (confidence 0.9)"
                           live="parent_process_name observed at 12% coverage on acme:process"
QUERIES:    6  REFUSALS: 0
STAGES:     AGGREGATION, EVIDENCE
DETECTION:  powershell Download Activity — endpoint
  status:   candidate
  overlap:  partially-covered
  evidence: 6 refs
REASONING:  The distinguishing property of the described behaviour was observed on
            2 hosts (host-014, host-022) at the EVIDENCE stage on process creation.
            This conclusion rests on 5 raw event(s) retrieved for inspection, of
            which 1 matched a named benign pattern — the counts describe the
            retrieval, not the strength of the finding.
```

The rule names a discriminating condition, not a process:

```
search index=endpoint sourcetype=acme:process process_name="powershell"
  (process_command_line="*DownloadString*" OR process_command_line="*DownloadFile*"
   OR process_command_line="*Invoke-WebRequest*" ...)
```

The hunt walks the concept chain (file creation → payload download → process
creation) instead of looping on the first concept, the §10 disagreement is found
and recorded rather than overwritten, and the negative case behaves: a threat
whose behaviour the estate does not exhibit yields **no** detection.

## 17. Commits created

| | |
|---|---|
| `5fabda0` | `feat: add threat hunting domain model` |
| `d51c5c5` | `feat: add enterprise knowledge and evidence providers` |
| `44623c1` | `feat: add guarded Splunk query planning` |
| `7c8c45a` | `feat: add evidence reduction and hunt analysis` |
| `1288a21` | `test: add synthetic threat hunting vertical slice` |

Five commits, matching the §33 suggestion. Branch `splunkth/threat-hunting-core`.
**Not pushed. Not merged to `develop`. `main` untouched. No force-push.** Working
tree clean; `scratch/` (diagnostic files) deleted before committing.

## 18. Architectural contradictions found

**No contradiction in the generic core.** The core's provider abstraction,
trust boundary and permission model absorbed the domain without modification.
Two extensions were required, both anticipated by the brief:

1. **`SplunkResourceAccess` — a new resource kind, not a widening.** §18 asks
   for tool permissions for hunt operations, and a Splunk search is neither a
   file nor a process. Adding it as a new `kind` rather than widening
   `FileResourceAccess` means no existing constraint, rule or test changes
   meaning: the workspace write boundary simply does not apply to it, and a
   search can never be mistaken for a file. Its risk flags are derived by
   scanning the SPL text (`spl-risk.ts`), not read from the planner's own
   declaration — an adapter is not trusted to describe the resolved result of its
   own request, which is the same principle the filesystem boundary already
   follows.

2. **`QueryIntent` gained a required `concept` field.** Found during
   implementation, not designed up front. Without it the analyzer could claim a
   hypothesis *supported* by evidence drawn from a concept that could not carry
   the behaviour: a file-creation query cannot evidence a payload download, but
   both return rows and there was nothing to compare. This is an addition to a
   domain type, not a core change.

**Three real defects were found and fixed during this build**, each worth
recording because the failure mode is instructive:

- **Mappings were all `unverified` and every intent was `DISCOVERY`.** The root
  cause was not the per-role resolver but the aggregate seed: `worseOf` only
  moves toward worse, so seeding at `unverified` made `verified` *unreachable*.
  The seed had been introduced earlier as an "honesty fix" and was a bug — the
  honesty belongs to the per-role decision, where it already lives.
- **`#resolveFields` recorded only the first disagreement**, so §10's `absent`
  case was swallowed behind a coverage mismatch on a different field of the same
  concept. Now returns the full array, threaded through `TelemetryMapping`.
- **`#coverageInsufficient` returned `""`** when the mapper had certified no
  concept — `join("; ")` on an empty array — and the caller tests it with
  `if (coverageInsufficient)`. The empty string read as *"coverage was fine"*, so
  every hunt where nothing mapped reported **refuted** instead of
  **inconclusive**: precisely the §21 failure mode. Found by the
  `domain-model.test.ts` suite while it was being written.

## 19. Remaining limitations

1. **`ThreatInterpreter` is rule-based, not model-based.** It recognises the
   patterns it was written for and reports an `uncertainty` note for everything
   else rather than silently producing an empty behaviour. Honest, but narrow: a
   threat description outside its vocabulary produces a thin hypothesis.
2. **One synthetic enterprise.** A single small estate, so scale-dependent
   behaviour — hundreds of indexes, a budget that genuinely binds on volume — is
   not exercised. The §26 G test works around this with a deliberately tight
   budget, because the fixture has only nine distinct rows.
3. **No live MCP.** By design (§28). Neither adapter is implemented.
4. **`DetectionCandidate` is never deployed.** By design (§22).
5. **No persistent rule or evidence store.** Ledgers are in-memory per hunt.
6. **`mismatch` mappings are used, not blocked.** A hunt may proceed on a concept
   whose coverage is 12%. The disagreement is recorded and the verification is
   reported, but nothing forbids the query — a deliberate choice, since a sparse
   field is often the discriminator, and a system that refused to look at it
   could not hunt for exactly the things worth hunting.

## 20. Readiness for NotebookLM MCP and Splunk MCP integration

**Structurally ready; not implemented, and not started.**

Both interfaces are written so the adapters are drop-in with no consumer change
(§28):

```ts
class NotebookLMKnowledgeProvider implements KnowledgeProvider { … }
class SplunkMCPProvider          implements SplunkProvider    { … }
```

Two requirements a real adapter must not lose, because the offline loop depends
on them:

- **Coverage, not just existence.** An adapter returning field names without
  coverage loses the entire mismatch-detection path — the 12%-coverage
  `parent_process_name` case would become invisible and mapping would report
  `verified` for a field that drops 88% of the events a query should examine.
  Splunk exposes this via `| fieldsummary`.
- **Sample values.** `sampleValues.length === 0` is a mismatch signal in the
  ladder; an adapter that omits samples silently degrades every mapping it
  produces.

`observedAt` on every knowledge fact is the one thing a NotebookLM adapter must
supply that a naive implementation would omit: a knowledge source that cannot
say when it was last reviewed cannot support the staleness reporting the
knowledge plane exists for.

Neither adapter is written. The next milestone is a separate piece of work.

---

## STOP

All five STOP CONDITION clauses hold:

- ✅ all existing generic tests still pass (106, unchanged)
- ✅ TH0–TH5 pass
- ✅ no live MCP dependency
- ✅ QueryGuard blocks unsafe searches, structurally
- ✅ ResultReducer bounds model-facing evidence, visibly
- ✅ the synthetic E2E hunt produces a `DetectionCandidate`
- ✅ no real enterprise data in the repository

**Live MCP integration is not begun.** Nothing is pushed, and `develop` is not
merged.
