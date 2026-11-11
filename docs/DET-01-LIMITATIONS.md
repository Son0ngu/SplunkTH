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

> **STATUS: ACCEPTED, unchanged, at DET-01-02.** The call site now exists
> (`src/cli/review-proposal.ts`), and it supplies `reviewer: { id, kind: "human" }`
> at the one place in the repository where that claim is true rather than
> asserted — the process is running because a person started it, and it proceeds
> because a person typed an answer. L3 is about a hostile or careless author
> editing the tree, and that threat is unchanged: a hand-built object plus
> `as never` still forges an approval. It is DET-01-03's subject if approvals
> ever cross a process or trust boundary. The written ruling is in
> [milestones/DET-01-02-REVIEWER-CALL-SITE.md](milestones/DET-01-02-REVIEWER-CALL-SITE.md) §3.

### L4. The approval layer's protection is partly that it has no caller

`recordDecision` and `buildApproved` are called by nothing in `src/`. That is the
strongest form of the §10 boundary today — but it means the layer is also
**unexercised in its intended use**. The first integration that wires a real
reviewer to a real proposal will be the first time the boundary is load-bearing
in production, and it will be a new code path with no production history.

Whoever writes that integration is writing the thing §10 is about. It deserves
review as such.

> **STATUS: RESOLVED at DET-01-02.** The caller exists, and the protection moved
> from "there is no call site" to "the call site structurally cannot choose the
> decision": there is no branch on `outcome.kind` in `review-proposal.ts`, no
> default when the answer is unrecognised (it records **nothing**), no flag or
> batch mode, no timer and no counter, and a piped stdin is refused so
> `echo approve | splunkth --review …` cannot approve with nobody deciding. The
> load-bearing test is a matrix of four verdicts × three answers. §3 of the
> milestone record is the written ruling.
>
> What is *not* resolved by this: no human has run the command. The TTY check is
> tested by reading `main.ts`, not by driving a real terminal — a real terminal
> is not something the suite can produce. Reachability is asserted; the person is
> still outside the tests.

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

### L9. The document channel proves coherence, not provenance (DET-01-02)

`readProposalDocument` re-derives the **outcome** (`classifyBacktest`), the
**cost** (`readCost`) and the **caveats** (`derivedOpenQuestions`), and refuses a
document that disagrees with any of the three. It does not re-derive
`backtest`, `validation`, `ir`, `falsePositives` or the two overlap readings:
doing so would need an estate to re-run the backtest against, a validation
context, and the candidate the IR was compiled from, and `--review` has none of
those.

So the channel is a **consistency check, not an attestation**. A document that
lies *consistently* is admitted, and the reviewer decides on a producer's word.
This is L3's shape one layer out: the same tradeoff, at the boundary where a
document enters rather than where an artifact leaves.

It does not weaken §10 — the human still decides, and the decision is still the
typed answer — but it means the reader must not be described as verifying a
proposal's truth. Closing it needs a signed or structured digest *and* a producer
that exists; `buildProposal` still has no caller in `src/`, so the producer side
of this channel is a document someone writes. DET-01-03's neighbourhood.

`plan` is refused outright rather than verified, for the same reason: it is
optional, `classifyBacktest` reads it, and this reader does not verify its shape.

### L10. Through the review channel, `no-firing` cannot be reached (DET-01-02)

`classifyBacktest` reads the plan to decide `adequacy`, and `readProposalDocument`
refuses a document that carries a plan (L9). Put together, every proposal
reachable by `--review` has `adequacy: unknown`, so a backtest with **zero**
firings classifies as `inconclusive` — never as `no-firing`. The four-way
separation is intact and the direction is the conservative one (`inconclusive`
refuses nothing; `no-firing` is the only kind that refutes), but it has a cost
that was not stated until the command was run: **the sentence "the rule was
tested and it did not fire" cannot reach a human through this channel at all.**

Observed, not inferred. The first real run produced a rule with 1,324 firings and
the reviewer was shown `matched / unknown`; had the same rule fired zero times it
would have read `inconclusive / unknown`, and a reviewer would have had no way to
tell "the estate could not have shown this rule" from "the estate could have and
it was quiet".

This closes when a `DetectionQueryPlan` verifier exists beside the producer that
emits both — DET-01-03's territory. Until then the channel is honest about it:
`unknown` is what `adequacy` means, and the alternative (trusting an unverified
plan) is the thing the refusal exists to prevent.

---

## Backlog

Ordering: **DET-01-01 and DET-01-02 are done.** **DET-01-03** onward are
improvements that need their own justification — and DET-01-03 now has one it
did not have before: L9 records that the document channel proves coherence
rather than provenance, because there is still no producer to attest to.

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

> **DELIVERED.** See
> [milestones/DET-01-02-REVIEWER-CALL-SITE.md](milestones/DET-01-02-REVIEWER-CALL-SITE.md)
> for the record, the L3/L4 ruling, and the list of what must NOT be built. The
> entry is left below as the statement of intent.

**Goal:** the first real integration of `recordDecision` into anything.

**Explicitly includes deciding what must NOT be built.** A UI that lists
proposals and offers an approve button is a legitimate shape; a service that
approves on a timer, a threshold, or a count of prior approvals is not — §10:
*"A design that allowed proposals to auto-approve after N consistent human
approvals would be the whole boundary undone by a counter."*

**Requires:** L3 and L4 resolved or explicitly accepted with a written reason.

**As delivered:** a CLI mode, `splunkth --review <file> --reviewer <id>`. It
renders a proposal document, asks one question, records the typed answer, and
prints an `ApprovedDetection` when — and only when — the answer was `approve`.
It stores nothing and ships nothing. L4 is resolved (§3 of the record); L3 is
accepted in writing (§3). The new limitation it introduces is **L9**.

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
