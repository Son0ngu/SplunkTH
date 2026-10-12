# DET-01-02 — The reviewer call site

> **Status:** DELIVERED (offline-tested, uncommitted at time of writing).
> **Scope owner:** the DET-01-02 entry in
> [DET-01-LIMITATIONS.md](../DET-01-LIMITATIONS.md).
> **Depends on:** DET-01 (tagged `v0.4.0-det-01`).

---

## 1. Why this milestone existed

DET-01 built the §10 human edge, tested it, and left it **unreachable**. That is
the finding, not a figure of speech: `grep -rn "recordDecision\|buildApproved"
src/` returned the module's own definition sites and nothing else. The boundary
existed and could not be crossed.

That is the same shape **TOOLS-01** found one layer down, and it is worth naming
because it is the reason this milestone is shaped the way it is.
`createThreatHuntingTools` was called only from tests, so GUARD-01 and the §18
permission mapping sat in the tree looking correct while enforcing nothing. The
fix there was not "add a test" — the tests already existed and passed. The fix
was **a production caller, plus a test that enumerates the caller set.**

DET-01-02 is that fix, applied to §10. A call site that only tests call is
latent; a call site the CLI reaches is load-bearing.

---

## 2. What was built

| File | Change | Why |
|---|---|---|
| `src/cli/review-proposal.ts` | **new** | The call site. Renders a proposal, asks one question, records the answer. |
| `src/cli/proposal-document.ts` | **new** | The input channel: reads a `DetectionProposal` document and **verifies** it. |
| `src/cli/main.ts` | **+`--review` / `--reviewer`** | The wiring, and the TTY and reviewer requirements. |
| `src/threat-hunting/detection/detection-proposal.ts` | **+`derivedOpenQuestions`** | One authority for the derived caveats, extracted so the reader re-derives rather than copies. |

### The shape

```
  splunkth --review proposal.json --reviewer analyst-a
        │
        ├─ stdin.isTTY?  ── no ──▶ refuse: a piped stdin is not a person deciding
        ├─ --reviewer?   ── no ──▶ refuse: an identity is never inferred
        │
        ├─ readProposalDocument(text)      the VERIFIER
        │     re-derives outcome  via classifyBacktest
        │     re-derives cost     via readCost
        │     re-derives caveats  via derivedOpenQuestions
        │     refuses any document that disagrees with any of the three
        │
        ├─ reviewProposal({proposal, prompt, write, reviewerId})
        │     1. render — the rule, the backtest, the cost, the overlap, EVERY open question
        │     2. ask ONE question
        │     3. recordDecision(...)   ← the answer, and nothing else
        │     4. buildApproved(...)    ← only when the answer was `approve`
        │
        └─ print the approved detection and exit. Nothing is stored or shipped.
```

---

## 3. The L3 / L4 ruling this milestone owes

DET-01-02's scope says: *"Requires: L3 and L4 resolved or explicitly accepted
with a written reason."* Here is the writing.

### L4 — RESOLVED

> *The approval layer's protection is partly that it has no caller.*

That protection is now gone, deliberately, and replaced by a stronger one. The
caller exists, and **it structurally cannot choose the decision**:

- **There is no branch on `outcome.kind` anywhere in `review-proposal.ts`.** The
  decision is `ANSWERS[answer.trim().toLowerCase()]` — a lookup by the person's
  typed answer. This is not a policy that could be relaxed; there is no
  expression in the file that reads the verdict to produce a decision.
- **There is no default.** An empty answer, a blank line, an EOF and an
  unrecognised word all return `{kind: "declined"}` and record **nothing** —
  not a rejection, nothing. A default of `approve` would make the boundary one
  keystroke wide; a default of `reject` would make an accidental Enter look like
  a decision.
- **There is no flag, environment variable, batch mode or `--yes`.** The one
  input is the answer a person types.
- **A timer, a threshold and a counter are absent**, and a test scans for them
  by name — §10's *"the whole boundary undone by a counter"* is the specific
  failure this rules out.
- **A piped stdin is refused.** `echo approve | splunkth --review …` would
  otherwise approve a detection with nobody deciding, and the record would name
  a person who never saw the proposal. That is the boundary undone by a shell
  redirect rather than by a counter, which is why the TTY check is load-bearing
  rather than cosmetic.
- **The reviewer id is required and never inferred.** `$USER` is the shell's
  notion of who is logged in, not a statement about who decided.

The load-bearing test is a **matrix**: four backtest verdicts × three answers,
asserting the recorded decision follows the answer every time. A `matched`
backtest answered `reject` records `rejected`; an `inconclusive` backtest
answered `approve` records `approved` and builds an artifact. A future author who
lets a verdict pick the decision fails twelve tests at once.

### L3 — ACCEPTED, with the reason

> *A hand-built `ReviewDecision` can forge `"approved"`.*

**Accepted, unchanged.** The reason DET-01 gave still holds and this milestone
does not weaken it: **the type is the guarantee, the runtime check is a
backstop.** A caller holding a failed validation has to write `as never` to reach
`buildApproved` at all, and a caller who writes that is not making a mistake —
they are removing a type deliberately, in a diff someone can see.
`requireHuman` catches the forged *narrowing*, not a forgery of the whole object,
and it was never claimed to do more.

What this milestone adds is that the *legitimate* path no longer requires any
assertion. `reviewProposal` supplies `reviewer: { id: reviewerId, kind: "human" }`
at the one place in the repository where that claim is **true rather than
asserted**: the process is running because a person started it, and it proceeds
because a person typed an answer. L3 is about a hostile or careless author
editing the tree; that threat is unchanged and is DET-01-03's subject if approvals
ever cross a process or trust boundary.

---

## 4. What must NOT be built — decided here, explicitly

DET-01-02's scope says it *"explicitly includes deciding what must NOT be
built."* These are refusals, and each is enforced by an absence rather than by a
convention someone could relax.

| Not built | Enforced by |
|---|---|
| **A publishing, deploying, scheduling or enabling path.** | `ApprovedDetection` has no field to publish *to*, and a source scan over both new modules applies DET-01's own §10 entry-point regex. |
| **A service that approves on a timer, a threshold, or a count of prior approvals.** | No `setTimeout`/`setInterval`/`Date.now()`, no threshold identifier — scanned by name. |
| **A queue of proposals.** | `--review` takes one file, asks one question and exits. `status: "awaiting-human"` is a document state, not a work item; nothing reads it and acts on it. |
| **A `--yes`, a `--batch`, or a non-interactive mode.** | The TTY check refuses a piped stdin; there is no flag that bypasses it. |
| **An approval inferred from the backtest verdict.** | No branch on `outcome.kind` in `review-proposal.ts`, plus the 12-case matrix. |
| **A second proposal constructor.** | The reader re-derives `outcome`, `cost` and `openQuestions` and refuses disagreement — see §5. |
| **Any write to `DetectionStatus.validated`.** | Nothing in either module names a status other than the one it refuses. |
| **A model-facing tool.** | `register-threat-hunting-tools.ts` is untouched; the surface stays at eight tools. |

---

## 5. The input channel, and the honest limit of what it proves

`readProposalDocument(text)` is a **verifier**, not a second constructor. The
distinction matters because a second constructor would be a place where a
proposal's meaning could be assembled differently from `buildProposal`.

It re-derives three things and refuses any document that disagrees:

- **`outcome`** — recomputed with `classifyBacktest` and compared field by field,
  *including the `detail` prose*, so a forged verdict has to reproduce the
  producer's own sentence exactly rather than merely pick a valid enum member.
- **`cost`** — recomputed with `readCost`; an estimate that claims reliability
  with no measurement is refused, as `buildProposal` refuses it.
- **`openQuestions`** — every sentence `derivedOpenQuestions` would add must be
  present. A proposal cannot reach a reviewer with the caveat that says its zero
  refutes nothing removed. `#coverageInsufficient` is the defect this closes.

It also refuses, in `buildProposal`'s own terms: a non-`awaiting-human` status, a
validation that did not succeed or whose checks could not be performed, a
backtest that never ran, a window not proven disjoint, a `candidateId`
disagreement across `ir`/`backtest`/`outcome`, an unknown top-level field, and a
missing required field (refused rather than defaulted — a default is how a
missing reading becomes a plausible-looking one).

### The limit, stated plainly

**The reader proves coherence, not provenance.**

`backtest`, `validation`, `ir`, `falsePositives` and the two overlap readings are
taken on the document's word. Re-deriving them would need an estate to re-run the
backtest against, a validation context, and the candidate the IR was compiled
from — and this command has none of those, because `buildProposal` has no caller
in `src/` either. A document that lies *consistently* is admitted.

This is L3's shape one layer out, and it is recorded as **L9** in
[DET-01-LIMITATIONS.md](../DET-01-LIMITATIONS.md) rather than left for a reader
to discover. It does not weaken §10 — the human still decides, and what they
decide on is still a producer's word — but it does mean the channel is a
consistency check and not an attestation. Closing it is DET-01-03's neighbourhood
(a signed or structured digest) and needs a producer that exists.

`plan` is refused **outright**, with a stated reason, rather than verified. It is
optional on a proposal, `classifyBacktest` reads it, and this reader does not
verify its shape — so a document carrying one is refused instead of admitted on a
guess. A verifier for the plan is DET-01-03's, and the refusal names it.

---

## 6. Verification

| Check | Result |
|---|---|
| `npm run typecheck` (`tsc --noEmit`) | **exit 0** |
| `npm test` | **1025 / 1025 pass, 0 fail, 0 skipped, 0 todo** (219 suites) |
| Baseline before DET-01-02 | 969 / 969 (211 suites) |
| New tests | **56**, in 8 suites, `tests/cli-review-proposal.test.ts` |
| End-to-end run | **done, for real** — see [§6.1](#61-what-running-it-for-real-found) |
| `derivedOpenQuestions` extraction | behaviour-preserving — the 117 DET-01 tests pass unchanged |
| §10 entry-point regex over the two new modules | NONE |
| `recordDecision` / `buildApproved` callers in `src/` | **`src/cli/review-proposal.ts`** |

The suite is offline and deterministic: no network, no credentials, no Splunk,
no NotebookLM, no model call. Every proposal in every test is built by the real
`buildProposal`, and every document is that proposal round-tripped through JSON.

**The one hand-built fixture** is the four-verdict table, and it is deliberate:
a proposal reachable through either channel can only be `matched` or
`inconclusive` (`adequacy` is `unknown` without a plan, so `no-firing` is
unreachable and `buildProposal` refuses `not-run`). The matrix's claim is that
the decision follows the answer for *every* verdict, including verdicts no
channel currently produces — so those two are hand-built, and `recordDecision`
is documented as having to tolerate exactly that.

### 6.1 What running it for real found

The suite was green and the command was unreadable. Both were true at once, and
the second is why this section exists.

`scripts/review-demo.ts` was written to produce a **real** proposal document
(the repository had none — see §8), and the command was then driven under a
pseudo-terminal with every answer. It worked on the first try and printed the
proposal as one run-on paragraph per section:

```
── proposal proposal-1 ──candidate  detection-…hypothesis …compiled   …status     awaiting-human
── the rule ──search index=endpoint sourcetype=acme:process …scopes to  1 index(es)time       openreads      …
```

`render` put a **leading** `\n` on each section header and nothing at all on the
lines inside a section, which is only correct if every following write also
begins with a newline — and most do not. Concatenated the way a terminal sees
them, its **twenty-nine writes arrived as eight lines**.

**Why 1024 passing tests did not catch it.** Every rendering assertion in the
suite reads `lines.join("\n")` — and joining with `\n` re-supplies exactly the
separators the renderer had failed to emit. The test reconstructed the output
instead of reading it, so it could not fail. The regression test added here
concatenates the writes with `join("")`, which is what stdout does, and asserts
that fourteen named fields each **begin a line**. That test fails against the
old renderer and passes against the new one.

A second, smaller over-claim was fixed in the same pass. The empty-cost line read
`measured   nothing — the provider never answered`, naming one cause for an empty
`measured` list and asserting it. In the real run the provider answered seven
guarded searches; what never ran was a cost estimator, because Phase C is not
built. The line now states the fact — no measurement was taken, so the cost is
unknown — which is the same correction as reading a zero count as "we could not
look" rather than "we looked and it was quiet".

Neither defect was reachable by reading the code with the tests beside it. Both
were reachable by running the command once, which is the argument for running it.

---

## 7. Not verified

- **No live Splunk, no live model call, no live NotebookLM.** `--review` never
  constructs a provider; it is handled before `createProvider` is reached, so a
  review needs no API key and no workspace.
- ~~**No human has run this command.**~~ **AMENDED — it has now been run, by
  machine, under a pseudo-terminal** (`script -qec`, which allocates a real tty
  and satisfies `stdin.isTTY`, so the guard fires exactly as it would for a
  person). All five answer paths were driven: `approve` → exit 0, a decision and
  an artifact; `reject` and `needs-work` → exit 0, a decision and no artifact; a
  blank answer and `maybe` → exit 1, **nothing recorded**. Eight tampered
  documents were refused before anything was shown, and all five CLI refusals
  fired (no `--reviewer`, `--review --hunt`, a piped stdin, `--reviewer` without
  `--review`, a file that is not a proposal).

  **What this does and does not establish.** It establishes that the command
  runs, renders, asks, records and refuses as designed on a real terminal, and
  it is what found the rendering defect in §6.1. It does **not** establish that
  a person has used it: the pseudo-terminal is a machine standing where a person
  stands, and `stdin.isTTY` is a property of the file descriptor, not evidence
  of intent. The TTY check still proves only that something interactive is
  attached — which is why the reviewer id is required by name rather than
  inferred, and why the record says `human` because the design says so, not
  because the terminal can tell.
- **No mutation run.** DET-01's nine-mutation methodology was not repeated here.
  The claim "the answer decides, not the verdict" is covered behaviourally
  twelve ways, which is stronger than a mutation for that specific property, but
  the broader mutation sweep has not been redone.

---

## 8. What this does not close

- **`buildProposal` still has no caller in `src/`.** Candidates are produced
  inside a hunt (`hunt-orchestrator.ts`, `hunt-controller.ts` both call
  `DetectionBuilder.build`), but nothing in `src/` assembles a `DetectionProposal`
  from one. So the producer side of this channel is still a document someone
  writes. That is DET-01-03's territory and is named here rather than implied.

  **Amended:** `scripts/review-demo.ts` now drives the whole chain — hunt →
  `parseDetection` → `validate` → `compile` → `BacktestEngine.run` →
  `buildProposal` — and writes the result as a document, so the channel has a
  demonstrated producer even though `src/` has none. It deliberately stops
  there: it never calls `recordDecision` or `buildApproved`, because a script
  that could record a decision would be §10's boundary undone by `npm run`.
  The `plan` it compiles is **not** passed to `buildProposal` (the reader
  refuses a plan), so the proposal it emits carries `adequacy: unknown` — see
  [L10](../DET-01-LIMITATIONS.md).
- **`FalsePositiveSummary` is still caller-populated.** §6's analyzer is not
  built, so an empty summary means "never taken", not "clean" — and the reader
  admits an empty one because `buildProposal` does. Unchanged from DET-01.
- **No reconciliation and no model surface.** Unchanged from DET-01.
