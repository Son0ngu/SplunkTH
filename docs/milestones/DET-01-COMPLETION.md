# DET-01 — Detection Engineering Pipeline Completion

> The milestone checkpoint. Records what exists as of this writing, not what is
> planned. Where a claim is unverified, it says so.

> **Addendum, recorded after the fact.** Everything below describes the moment
> this record was written, when the DET-01 work was still untracked. It has since
> been committed on `splunkth/th7-autonomous-hunt` as `bb39d43`, `81693dc` and
> `6292524`, and tagged **`v0.4.0-det-01`**, so the 648/648 figure now belongs to
> a frozen tag rather than a working tree.
>
> The body is left **exactly as written** and not edited to match. A checkpoint
> that quietly rewrites itself is not a checkpoint — read "uncommitted", the
> `HEAD` row and the working-tree row below as statements about **2026-09-29**,
> and this addendum as what changed since. The one item in
> [DET-01-LIMITATIONS.md](../DET-01-LIMITATIONS.md) that this closes, DET-01-01,
> is marked done there.

## Status

**COMPLETE — offline-tested, uncommitted.** *(as of 2026-09-29 — see the
addendum above)*

| | |
|---|---|
| Tests | **648 / 648 pass, 0 fail, 0 skipped, 0 todo** (140 suites) |
| TypeScript | `npm run typecheck` → exit 0 (strict, `noUncheckedIndexedAccess`, `erasableSyntaxOnly`) |
| Branch | `splunkth/th7-autonomous-hunt` |
| HEAD | `7c9485f37ae183c219ed404da97e84a3e4ccbc5f` (remote SHA verified) |
| Date | 2026-09-29 |
| Working tree | 17 untracked DET-01 files; **nothing committed, nothing pushed** |
| Baseline before DET-01 | 644 / 644 |
| Added by DET-01 | +4 tests net (24 phase-D + 27 → 28 approval, adjusted against the existing suite) |

### What "complete" means here, and what it does not

The DET-01 pipeline is **built and offline-tested end to end**: a threat input
becomes a candidate, the candidate becomes an inert IR, the IR is compiled and
validated, the backtest is run within a proven-disjoint window, its result is
**classified** rather than counted, the cost reading is checked for
self-consistency, and a proposal is assembled for a human. A human decision can
be recorded against that proposal and an approved artifact minted.

**Complete is not the same as closed.** Two distinctions this document keeps:

- The work is **not committed**. The 17 DET-01 files are untracked on
  `splunkth/th7-autonomous-hunt`. The test count above is the working tree's,
  not a frozen tag's.
- **Nothing here is live-verified.** No live Splunk, no live NotebookLM. See
  [Live-verification status](#live-verification-status).
- **No detection rule can be published from this repository**, and no route to
  one exists. That is a property of the design, not a pending task — see
  [The boundary](#the-boundary-is-an-absence).

---

## Implemented architecture

```
ThreatInput
  └─ DetectionBuilder ──────────────► DetectionCandidate        [TH4, pre-existing]
       └─ DetectionCompiler ────────► DetectionIR               [DET-01]
            │                          · inert: no index, no schedule, no destination
            │                          · timeSemantics is an alert, not a query
            │                          · unparsed clauses are a GATE INPUT, not a failure
            └─ DetectionValidator ────► ValidationResult         [DET-01]
                 │                       · reuses the guard's grammar, does not reimplement
                 │                       · availability is not validity
                 └─ BacktestEngine ────► BacktestResult          [DET-01]
                      │                    · guarded SPL; no QueryGuard bypass
                      │                    · may not reuse the generating evidence
                      └─ classifyBacktest ► BacktestOutcome      [DET-01 Phase D]
                           │                · FOUR answers, not three-plus-exception
                           └─ readCost ──► CostReading           [DET-01 Phase D]
                                └─ buildProposal ► DetectionProposal   [DET-01 §9]
                                     │              · validation must have SUCCEEDED (typed)
                                     │              · status: awaiting-human, terminal
                                     └─ recordDecision ► ReviewDecision  [DET-01 §10]
                                          └─ buildApproved ► ApprovedDetection
                                                          · 11 fields, none a capability
                                                          · NO PUBLISHING. NO ROUTE TO ONE.
```

The five pre-existing DET-01 components (`detection-builder.ts`,
`overlap-analyzer.ts`, and the candidate/overlap contracts) are unchanged. This
checkpoint adds the six modules to their right.

---

## The four-way separation, which is the load-bearing change

`BacktestResult.firings` is `0` in three unrelated situations: the rule was
tested and did not fire, the rule was tested on telemetry too thin to have shown
it, and the rule was **never tested at all** — the engine's `refused` path sets
`firings: 0` deliberately. A reader handed only the count reports the first, every
time.

That is the `#coverageInsufficient` defect SAFETY.md records as shipped: the code
returned `""`, `if ("")` is falsy, and every hunt where nothing mapped came out
REFUTED instead of INCONCLUSIVE. Phase D is the general form of that fix.

`BacktestOutcomeKind` has four members, and each is an **answer**:

| Kind | Meaning | Refutes? |
|---|---|---|
| `matched` | tested, and it matched | no |
| `no-firing` | tested, coverage adequate, nothing matched | **yes — the only one** |
| `inconclusive` | tested, nothing matched, but the estate could not have shown it | no |
| `not-run` | never tested | no |

`matched` is a member rather than a flag on `no-firing` because folding it in
"would let a reader test `kind === \"no-firing\"` and get the right answer for two
different situations — which is exactly how the original defect was written."

**The branch order is the safety property.** `classifyBacktest` reads
`evaluable` **before** `firings`, because the engine's refused path carries
`firings: 0`. Reading the count first reports "the rule did not fire" for a rule
that never ran.

**Adequacy comes from the plan, not from `coverage`.** The engine's
`coverageFrom` marks every field `available: true` with a fixed sentence — a
statement about the RULE, not the ESTATE. Deriving adequacy from it would make
every backtest adequate by construction and `inconclusive` unreachable: a
comfortable bug where the union looks complete and one member can never be
produced. The plan carries the estate reading, so the plan is where adequacy is
read.

---

## The boundary is an absence

DET-01 §10: *"The way to guarantee that only a human crosses the last edge is
not to build a publish function and gate it. It is to not build one, and to make
the attempt visible."*

`ApprovedDetection` has 11 fields — `id`, `proposalId`, `candidateId`,
`approvedBy`, `approvedAt`, `proposalDigest`, `proposal`, `ir`, `outcome`,
`acknowledgedOpenQuestions`, `status` — and none of them is a provider, a query,
a `spl`, a scheduler, a deployment target, an index, a saved search, a
credential, or an execution callback. There is no field to publish TO, so no
method could be written against this shape even by a later author who wanted one.
An absent field cannot be used at all; a runtime gate can be loosened by an edit.

**The strongest statement of this property is not in the type — it is in the
call graph.** `grep -rn "recordDecision\|buildApproved" src/` returns only the
module's own definition sites. **Nothing in `src/` calls either function.** The
module is imported by nothing but its own test and a doc anchor. No pipeline code
can approve anything, because no pipeline code invokes a reviewer.

> **AMENDED at DET-01-02 — the paragraph above is kept as the record of this
> moment, not rewritten.** It was true at `v0.4.0-det-01` and it is the finding
> that made DET-01-02 necessary: a boundary with no caller is a boundary nobody
> can cross, which is the same latent shape TOOLS-01 found one layer down. The
> grep now returns `src/cli/review-proposal.ts`, reached by `--review`, and the
> protection has moved from "there is no call site" to "the call site cannot
> choose the decision". See
> [DET-01-02-REVIEWER-CALL-SITE.md](DET-01-02-REVIEWER-CALL-SITE.md).

Supporting refusals:

- **Approval is not derived from the backtest.** `recordDecision` does not read
  `outcome` to choose a decision. `buildProposal` computes the outcome rather
  than accepting one. A `supported` verdict is what the human is *shown*; it is
  never what approves.
- **The reviewer is typed, not stringly.** `ReviewerIdentity.kind` is a
  discriminant with one member, `\"human\"`. A bare `reviewerId: string` would not
  distinguish a person from a string a model emitted.
- **Approval is of a VERSION.** `digestOf` covers the proposal's meaning-bearing
  fields; `buildApproved` re-derives and compares. A mismatch is a refusal, not a
  warning. The digest deliberately excludes `compiledAt`, the proposal `id` and
  `sourceSpl` — a judgement, stated so a reader can disagree explicitly.
- **Cost is not a gate on admissibility.** §7: *"An expensive rule is not an
  invalid rule."* `readCost` refuses only estimates that are **self-inconsistent**
  (reliable-with-no-measurements; measured-entries-all-blank). There is no
  threshold and no budget comparison anywhere in the module.

---

## Adversarial verification performed

**Nine mutations, run serially in a scratch copy (`/tmp/final-audit`), never
against the live tree.** Each was applied to exactly one site; the tree was
restored and verified byte-identical after each.

| # | Mutation | Tests that failed |
|---|---|---|
| A | auto-approve when `outcome.kind === "matched"` | 10 |
| B | accept a non-human reviewer | 2 |
| C | let a rejected decision produce an artifact | 2 |
| D | delete `requireSameValidation` | **0 → 1** (see below) |
| E | drop the digest comparison | 1 |
| F | accept an empty reviewer identity | 1 |
| G | delete `requireSameOutcome` | 1 |
| H | `buildApproved` skips the human re-check | 2 |
| I | leak status (`candidateStatus: "validated"`) | 3 |

**Mutation D survived the first pass, and that is the finding.** Deleting the
validation check broke nothing: every test either used a fixture whose validation
happened to match, or exercised mismatch through `outcome` — which
`requireSameOutcome` catches independently. The line was correct but
**unverified**. A test was added that drives `recordDecision` with an
`admissible: false` reading against an admissible proposal; D now kills it.

This is recorded rather than quietly fixed because it is the general lesson: a
correct line with no test that dies without it is an unverified line, and
mutation testing is how the two are told apart.

Additional checks run during the audit:

- The repository's own anchored §10 publishing regex over
  `src/threat-hunting/detection/` returns **NONE**.
- `review-decision.ts` imports four types and nothing else — no QueryGuard, no
  provider, no execution path.
- The end-to-end chain is exercised by **three tests that run the real
  pipeline** (hunt → `parseDetection` → `validate` → `buildProposal` →
  `recordDecision` → `buildApproved`), asserting every id resolves forward, that
  the candidate's status is untouched, and that the real artifact has no
  capability. This closed a genuine verification gap: the file's other 25 tests
  use hand-built fixtures and verify each link in isolation.

---

## Files

| File | Lines | Role |
|---|---|---|
| `src/threat-hunting/detection/detection-ir.ts` | 470 | inert IR; sole constructor `parseDetection` |
| `src/threat-hunting/detection/detection-compiler.ts` | 632 | evidence → IR |
| `src/threat-hunting/detection/detection-validator.ts` | 285 | admissibility; reuses guard grammar |
| `src/threat-hunting/detection/detection-query-plan.ts` | 309 | the plan; carries the ESTATE coverage reading |
| `src/threat-hunting/detection/backtest-window.ts` | 152 | disjointness proven, not asserted |
| `src/threat-hunting/detection/backtest-query-adapter.ts` | 419 | guarded SPL for the backtest |
| `src/threat-hunting/detection/backtest-engine.ts` | 251 | runs the backtest (imports QueryGuard **legitimately**) |
| `src/threat-hunting/detection/backtest-outcome.ts` | 291 | **Phase D** — the four-way classifier |
| `src/threat-hunting/detection/cost-reading.ts` | 146 | **Phase D** — self-consistency, not affordability |
| `src/threat-hunting/detection/detection-proposal.ts` | 270 | §9 — the last machine artifact |
| `src/threat-hunting/detection/review-decision.ts` | 394 | §10 — the human edge |
| `tests/threat-hunting/detection-ir.test.ts` | 1737 | IR + compiler + validator + proposal |
| `tests/threat-hunting/detection-phase-d.test.ts` | 336 | 24 — four-way separation, cost coherence |
| `tests/threat-hunting/review-decision.test.ts` | 563 | 28 — approval boundary, incl. 3 end-to-end |

Files not listed above (`detection-builder.ts`, `overlap-analyzer.ts`) are
pre-existing TH4 work, unchanged by DET-01.

---

## Live-verification status

**Nothing in DET-01 is live-verified.** No live Splunk. No live NotebookLM. No
live model call. Every provider in every DET-01 test is a fake.

This is unchanged from TH6C and TH7 and is stated here so it is not inferred from
a green suite.

---

## Known limitations and backlog

See [DET-01-IMPLEMENTATION.md](../DET-01-IMPLEMENTATION.md) for the summary and
[DET-01-LIMITATIONS.md](../DET-01-LIMITATIONS.md) for what is deliberately not
done, what is weaker than it looks, and the items that follow.
