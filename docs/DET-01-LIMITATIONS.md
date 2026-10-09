# DET-01 — Known Limitations and Backlog

What is deliberately not done, what is weaker than it looks, and what follows.
Written so a reader does not have to discover any of it by surprise.

An item in **Known limitations** is a property of the shipped design — it will
not change without changing the design. An item in **Backlog** is work that could
be done and has not been.

---

## Known limitations

### L1. Nothing in DET-01 is live-verified

No live Splunk, no live NotebookLM, no live model call. Every provider in every
DET-01 test is a fake. The suite proves the pipeline is internally consistent; it
proves nothing about a real estate's field names, coverage, or query cost.

This is unchanged from TH6C and TH7. It is the largest limitation here, and it
is not addressable by more testing — see LIVE-01/LIVE-02 in
[BACKLOG.md](BACKLOG.md).

### L2. The digest detects drift, not forgery

`digestOf` is a deterministic FNV-1a string fold, 8 hex characters. It catches an
edit between review and build **within one process**, where the input is a known
object. It has deliberately low collision resistance and no key. A hostile author
who can edit both the proposal and the decision is not defended against.

This is a judgement, not an oversight: a digest that claimed adversarial strength
would invite someone to rely on it against an attacker, which it is not built
for. If approvals ever cross a trust boundary, this becomes a real finding.

### L3. A hand-built `ReviewDecision` can forge `"approved"`

The type system makes a model-generated approval awkward to write, but a caller
who writes `as never` on plain object data can produce a `ReviewDecision` with
`decision: "approved"` and a `reviewer` marked `"human"`, and `buildApproved`
will mint an artifact from it.

`requireHuman` is a runtime backstop against exactly this, but the backstop is
not a boundary — it is a check that catches the forged *narrowing*, not a
forgery of the whole object. This is the same tradeoff §9 accepts for
`AdmissibleValidation`: **the type is the guarantee, the runtime check is a
backstop.** The real protection is that the reviewer is supplied by an operator
at a call site that does not exist in this repository yet.

### L4. The approval layer's protection is partly that it has no caller

`recordDecision` and `buildApproved` are called by nothing in `src/`. That is the
strongest form of the §10 boundary today — but it means the layer is also
**unexercised in its intended use**. The first integration that wires a real
reviewer to a real proposal will be the first time the boundary is load-bearing
in production, and it will be a new code path with no production history.

Whoever writes that integration is writing the thing §10 is about. It deserves
review as such.

### L5. `backtest-engine.ts` executes queries and imports QueryGuard

Correct for its job, and stated here only so no one reads "DET-01 has no
execution path" as covering the whole pipeline. The proposal and approval layers
have no execution path. The engine is the execution path, by design.

### L6. Mutation D revealed the class of gap it belongs to

Deleting `requireSameValidation` broke no test on the first pass. The line was
correct and unverified. It has been covered, but the general point stands: **a
correct line with no test that dies without it is an unverified line.** The nine
mutations run were chosen by hand; they are evidence, not proof of coverage.

### L7. Cost estimates are carried, never judged

`readCost` refuses self-inconsistent estimates and nothing else. A rule that
would scan an estate's entire retention window is reported and passed to a human
with no flag beyond its measured figure. §7 makes this deliberate — cost is not
admissibility — but a reviewer reading only the proposal will not be told "this
is expensive", only shown the number.

### L8. The IR's `unparsed` clauses are carried, not resolved

An unparsed clause is a gate input, and the gate refuses it. But nothing
enumerates *which* clauses remain unparsed across the estate's rules, so there is
no reading of "how much of our detection surface the parser cannot express."
That is a reporting gap, not a correctness one.

---

## Backlog

Ordering: **DET-01-02** is the natural next step for this work. **DET-01-03**
onward are improvements that need their own justification. **DET-01-01 is done.**

### ~~DET-01-01 — Commit and tag the DET-01 work~~ — DONE

**Goal:** move the 17 untracked files onto `splunkth/th7-autonomous-hunt` as
reviewed commits, so the 648/648 figure belongs to a frozen SHA rather than a
working tree.

**Work:** split into `feat:` (modules), `test:`, and `docs:` commits in
dependency order. Verify the remote SHA with `git ls-remote`, never from the push
exit code.

**Done.** The work is on `splunkth/th7-autonomous-hunt` as three commits, and
tagged `v0.4.0-det-01`:

| Commit | Subject |
|---|---|
| `bb39d43` | `feat: implement the DET-01 detection engineering pipeline` |
| `81693dc` | `docs: record the DET-01 completion checkpoint` |
| `6292524` | `docs: add the DET-01 design and review documents` |

The 648/648 figure now belongs to a tagged SHA. The milestone record at
[milestones/DET-01-COMPLETION.md](milestones/DET-01-COMPLETION.md) was written
while the work was still untracked and says so in its own status table; it has
been **amended with a note rather than rewritten**, because it is a record of
what existed at that moment and rewriting it would destroy the thing that makes
it checkable.

### DET-01-02 — The reviewer call site

**Goal:** the first real integration of `recordDecision` into anything.

**Explicitly includes deciding what must NOT be built.** A UI that lists
proposals and offers an approve button is a legitimate shape; a service that
approves on a timer, a threshold, or a count of prior approvals is not — §10:
*"A design that allowed proposals to auto-approve after N consistent human
approvals would be the whole boundary undone by a counter."*

**Requires:** L3 and L4 resolved or explicitly accepted with a written reason.

### DET-01-03 — Structured (non-string) digest

**Goal:** replace FNV-1a with a keyed or structured digest, if approvals ever
cross a process or trust boundary. Addresses L2. **Depends on DET-01-02**
deciding whether that boundary exists — building it first would be solving a
problem the design has not yet created.

### DET-01-04 — Cost reporting beyond the raw figure

**Goal:** surface a cost reading a human can act on — for example a percentile
against the estate's other rules — without turning it into an admissibility gate.
Addresses L7. **Must not** become a threshold that refuses.

### DET-01-05 — Unparsed-clause inventory

**Goal:** report which clauses across the rule surface the parser cannot express.
Addresses L8. Read-only reporting.

### DET-01-06 — Audit the mutation set itself

**Goal:** the nine mutations in this checkpoint were hand-chosen. Systematically
enumerate the refusal sites in `detection/` and assert each has at least one test
that dies without it — turning L6 from a lesson into a checked property.

---

## Explicitly out of scope, permanently

These are not backlog items. They are things this repository is designed not to
do, and a future task asking for one is asking to change the design:

| | Why |
|---|---|
| Publishing, deploying, scheduling or enabling a detection | §10 — the boundary is an absence |
| Auto-approval by any predicate, counter or verdict | §10 — "undone by a predicate" |
| Setting `DetectionStatus.validated` from this pipeline | §10 — it means "ran against production data, FP rate observed"; a backtest is not that |
| A model choosing a decision | §10 — only a person crosses the last edge |
| Weakening `QueryGuard`, or a `splunk_search(spl)` / `run_any_spl(...)` escape | repository invariant |
| Re-deriving a coverage policy a second component already owns | §13 — two things that decide the same thing disagree eventually |
