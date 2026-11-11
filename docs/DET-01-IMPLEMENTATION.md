# DET-01 — Implementation Summary

A reader's guide to what was built, why each boundary is where it is, and which
decisions a reader is invited to disagree with. The milestone record is
[DET-01-COMPLETION.md](milestones/DET-01-COMPLETION.md); the architecture is
[DETECTION-ARCHITECTURE.md](DETECTION-ARCHITECTURE.md).

---

## 1. What was added, in dependency order

Six modules, each with one job. Nothing was added to an existing module's
responsibilities.

### `detection-ir.ts` — the inert intermediate representation

The IR exists so that the thing a human reads and the thing a query engine runs
are not the same object. `DetectionIR` carries no index, no saved-search name, no
app, no owner, no schedule, no severity. It has exactly one constructor,
`parseDetection`, and an unparsed clause is a **gate input** rather than a
failure: the validator decides admissibility, the parser only reports what it
could and could not read.

`timeSemantics` is the field that is an *alert* rather than a query — it records
what the rule means in time, which is a statement no SPL string can carry.

### `detection-compiler.ts` — evidence to IR

Where a hypothesis becomes a rule. It does not generate SPL; it produces the IR
that a later, guarded step compiles to SPL.

### `detection-validator.ts` — admissibility

Reuses the guard's grammar rather than reimplementing it. The property that
matters most: **availability is not validity.** "We could not look" and "we
looked and it was clean" must not arrive at the same artifact.

`exclusion-absent` is a refusal with an override, and the override is the point:
a rule that reads a process command line without excluding the benign producer is
refused, and a human who knows the estate can say so explicitly.

### `detection-query-plan.ts` — the plan, and the estate reading

This module is load-bearing for Phase D and its importance is easy to miss. The
backtest's own `coverage` array is built by the engine's `coverageFrom`, which
marks every field `available: true` with a fixed sentence. That is a statement
about the **rule** ("this field is part of the condition and was searched for"),
not about the **estate**.

The plan is where the estate reading lives: `documentedCoverage`,
`liveCoverage` and `assumedCoverage` kept apart, with
`PlanEvidenceRequirement.zeroRowsMeans` computed **before anything runs** — the
property that stops a result being read as a finding before it exists.

### `backtest-window.ts`, `backtest-query-adapter.ts`, `backtest-engine.ts`

The window proves disjointness rather than asserting it — a backtest that
overlaps the period the rule was written from is not a backtest. The adapter
produces guarded SPL. The engine runs it.

**`backtest-engine.ts` imports QueryGuard and executes queries, and that is
correct.** It is the component whose job is to run a backtest. Any statement in
this document about "no execution path" is about the *proposal and approval*
layer, not about the engine.

### `backtest-outcome.ts` — Phase D, what a result MEANS

Covered in detail in the milestone record. In one line: the count is never read
alone, `evaluable` is read before `firings`, and adequacy comes from the plan
rather than from the engine's rule-describing coverage array.

### `cost-reading.ts` — Phase D, coherence rather than affordability

`readCost` refuses exactly two inputs, both **self-inconsistent**:

- `reliable: true` with no measurements — a figure claiming a provenance it does
  not have;
- measurements present but every window blank.

It does **not** compare a figure against a budget. §7 is explicit that this is a
policy decision: *"Making cost a validator refusal would mean the validator is
quietly a policy about budgets."* It accepts `unreliable: true` **with**
measurements, because that combination is coherent — we measured, and we do not
trust the measurement in this estate.

### `detection-proposal.ts` — §9, the last machine artifact

Three refusals, and each is a type before it is a runtime check:

- `validation` is typed as a `ValidationResult` narrowed to `admissible: true`,
  so a failed validation is **not assignable to the field**. A caller holding one
  must write `as never` to reach `buildProposal` at all — and a caller who writes
  that is not making a mistake, they are removing a type deliberately, in a diff
  someone can see.
- `backtest` is narrowed to `evaluable: true` for the same reason.
- `outcome` is **computed** from the carried backtest, never accepted, so a
  flattering verdict cannot be attached to an unflattering result.

`status: "awaiting-human"` is the terminal state of the automated pipeline, and
it is **not a queue**. Nothing in the repository reads it and acts on it.

### `review-decision.ts` — §10, the human edge

Covered in the milestone record. The two things worth repeating here:

- `buildApproved` is reachable only through a decision marked `"approved"` with a
  reviewer marked `"human"`, and the digest must still match.
- `ApprovedDetection` has no capability and no destination. **At DET-01 nothing
  in `src/` called either function**; DET-01-02 supplied the caller
  (`src/cli/review-proposal.ts`, reached by `--review`) and the boundary moved
  from "there is no call site" to "the call site structurally cannot choose the
  decision". See
  [milestones/DET-01-02-REVIEWER-CALL-SITE.md](milestones/DET-01-02-REVIEWER-CALL-SITE.md).

---

## 2. The decisions a reader is invited to disagree with

Each of these is a judgement, recorded so disagreement can be explicit rather
than discovered by surprise.

**The digest is FNV-1a, not cryptographic.** It detects an edit between review
and build within one process, where the threat is a careless refactor rather than
a forgery. A digest claiming adversarial strength would invite someone to trust
it against a hostile author, which it is not built for.

**The digest excludes `compiledAt`, the proposal `id` and `sourceSpl`.**
Timestamps and identifiers are not what the reviewer judged, and hashing the rule
text would make the digest depend on the parser's output formatting rather than
the rule's meaning.

**Adequacy is `unknown` when no plan was supplied, not `adequate`.**
`unknown` is its own value and it permits no refutation. Collapsing it into
`adequate` would be the `#coverageInsufficient` defect one layer up.

**`needs-work` is not a soft approve.** It returns the proposal to the author and
produces no artifact, exactly like `rejected`. The distinction is for the human
reading the record; nothing downstream branches on it.

**Cost is reported, never gated.** See above.

---

## 3. Verification

| Check | Result |
|---|---|
| `npm run typecheck` | exit 0 |
| `npm test` | **648 / 648 pass, 0 fail, 0 skipped, 0 todo** (140 suites) |
| Baseline before DET-01 | 644 / 644 |
| Mutations applied | 9, all caught (one only after a test was added) |
| §10 publishing regex over `detection/` | NONE |
| Callers of `recordDecision` / `buildApproved` in `src/` | **none at DET-01** — see below |

Mutation methodology and the mutation-D finding are in
[DET-01-LIMITATIONS.md](DET-01-LIMITATIONS.md) and the milestone record. All
mutations were applied in a scratch copy, never against the live tree.

> **The "none" above is a DET-01 reading, kept because the table is that
> milestone's record.** DET-01-02 added the caller:
> `grep -rn "recordDecision\|buildApproved" src/` now returns
> `src/cli/review-proposal.ts`. The table's other figures are DET-01's, taken at
> its tagged SHA.

---

## 4. Not verified

- **No live Splunk. No live NotebookLM. No live model call.** Every provider in
  every DET-01 test is a fake.
- **No rule has been published**, and no route to publishing one exists.
- The suite was green on the working tree when the milestone record was written.
  The work has since been committed and tagged **`v0.4.0-det-01`**, so the
  648/648 figure now belongs to a frozen tag. See the addendum in
  [the milestone record](milestones/DET-01-COMPLETION.md).
