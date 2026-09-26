# The hunt controller (TH7)

`HuntController` owns the autonomous hunt loop. It is the only thing in TH7 with
authority over what happens next, and this document is about how it decides.

The actions it accepts are in [PLANNER-PROTOCOL.md](PLANNER-PROTOCOL.md), the
model adapter in [MODEL-PLANNER.md](MODEL-PLANNER.md), and the surrounding
motivation in [AUTONOMOUS-HUNTING.md](AUTONOMOUS-HUNTING.md).

## The loop

Each turn, in order:

1. Build `PlannerHuntState` from the ledgers the controller owns.
2. Compute `allowedNextActions` deterministically from that state.
3. Call the planner **once**.
4. Validate the returned action.
5. Apply the transition policy and delegate to a deterministic subsystem.
6. Update ledgers, then decide whether to continue.

Steps 1, 2, 4, 5 and 6 are the controller's. Only step 3 involves a model, and
the model's entire output is consumed by step 4.

## It is not a tool-call dispatcher

The shape TH7 forbids is `model → arbitrary tool_use → ToolRuntime`. The way it
is prevented here is that the controller has no tool registry to consult: it
switches on a closed union it owns, and each branch calls a named subsystem.

Adding an eighth action is a compile error at every consumer, because the switch
has no `default:`. That is the mechanism — the union's closedness is not a
convention maintained by review, it is a property the compiler enforces.

## The allow-list

`allowedActions` is a pure function of a small explicit input. That matters for
one specific reason: it makes a ledger record saying "allowed: [...]"
re-derivable years later, which is the only form of that claim an audit can use.
If the list were computed inline in the loop, "the planner was allowed to do X"
would be a fact about the order statements happened to run in.

It is deliberately generous within its bounds. It says what is **legal**, not
what is wise — four aggregate searches in a row are permitted when the budget
allows, because second-guessing the investigation strategy is not its job. What
it will not do is offer an action the environment cannot support, or one whose
prerequisites do not exist.

The rules, and the reasoning behind the ones that are not obvious:

- **Nothing at all when no turns remain.** Offering actions the controller will
  refuse turns a clean budget stop into a stream of invalid actions blamed on the
  planner.
- **`FORM_HYPOTHESIS` is legal while hypothesis budget remains.** The canonical
  script opens with it: the planner's first act is to state the claim it intends
  to test, and the controller must be able to accept that statement rather than
  having pre-empted it.
- **A lookup requires an open hypothesis.** Both knowledge and telemetry actions
  carry `hypothesisId`; a lookup attached to nothing has no subject.
- **Evidence-plane actions are removed entirely when evidence is unavailable.**
  Not offered-and-refused — absent. A planner that cannot see the option cannot
  spend a turn discovering it is forbidden. This is the difference between a
  policy and a speed bump.
- **An aggregate search requires a completed telemetry verification.** This is
  the rule that took two attempts to get right; see below.
- **An evidence search requires candidate entities.** This is what makes "raw
  evidence before aggregation" *unrepresentable* rather than merely rejected —
  before an aggregate there is no entity to name.
- **`CONCLUDE_HUNT` is always legal for an open hypothesis.** Even with no
  evidence, `inconclusive` is a legitimate and useful conclusion. A hunt that
  cannot conclude honestly will loop until the budget stops it.

### The search prerequisite, and two plausible gates that are wrong

An aggregate search must not be a planner's opening move. Without that rule the
seeded hypothesis exists before the loop starts, so "there is an open
hypothesis" is true on turn 1 and a search was offered immediately — a real query
executed before anything had established which fields the environment actually
carries. The entity rule cannot catch it, because an aggregate names no
entities.

The signal is the **telemetry-verification counter**: a `VERIFY_TELEMETRY` turn
has completed, so the environment has been re-profiled against the hypothesis
before any query is planned from it.

Two other signals look right and are not:

- `hasExecutableMapping` is computed from the same mapping scan and is true from
  turn 0, so it gates nothing.
- `hasLiveVerification` requires a mapping whose verification is `"verified"`,
  which needs a field both documented and live-observed at usable coverage. The
  synthetic environment deliberately degrades `parent_process_name` to 12%
  coverage, and the mapper takes the *worst* status across a concept's fields —
  so the concept the canonical hunt searches on can never be `"verified"`, and
  that gate would deadlock every hunt permanently.

The counter comparison is exact, needs no new plumbing, and is the thing the
rule is actually about.

## Conclusion validation

The planner may **claim** a conclusion. It cannot produce one.

`CONCLUDE_HUNT` is validated against the evidence analyzer's verdict and plane
availability:

| Claim | Requires |
|---|---|
| `supported` | A supporting evidence-ledger entry, and an analyzer verdict that is not `refuted` |
| `refuted` | The evidence plane to have been available — a negative claim needs evidence as much as a positive one |
| `inconclusive` | Nothing. Always permitted |
| `insufficient-environment` | Nothing. Always permitted |

Refusals are recorded with a category, returned to the planner as corrective
feedback on its next turn, and counted — beyond the threshold the hunt
terminates `repeated-invalid-actions`.

`insufficient-environment` and `inconclusive` are always permitted because they
are the honest outcomes, and refusing them would leave a hunt unable to stop.
They are also *distinct* in the outcome: the first is a finding about the
environment and is the one an operator can act on.

## Settling the final status

`#settleStatus` runs on **every** exit path, including the ones where the planner
never concluded. A hunt that ran out of budget while its evidence supported the
hypothesis reports `supported`; a hunt that could not see the environment
reports `insufficient-environment` however the evidence looked.

Neither answer is the planner's to give, which is why the settlement is a
deterministic function of evidence and availability rather than of the last
thing the model said.

## Budgets

Two, and they are independent:

- `HuntBudget` bounds reasoning — turns, hypotheses, lookups, verifications,
  searches, refinements.
- `QueryBudget` bounds Splunk execution — lookback, rows, raw events,
  concurrency, all-index and raw-evidence permission.

`BudgetLedger` tracks the first and refuses to widen it. The second is passed
through to `QueryGuard` and the provider unchanged. A hunt with capacity in both
still must not execute when the guard refuses, and that is asserted directly
rather than inferred from either budget separately.

## Loop detection and material progress

Repetition is a **progress** failure, not a cost one. The loop detector counts
consecutive actions with the same fingerprint that changed nothing, and a count
above the threshold terminates `loop-detected`.

"Changed nothing" is measured against a fact vector: hypothesis statements and
their statuses, evidence entries, candidate entities, knowledge facts. Material
progress is a new knowledge fact, a new evidence fact, a new reconciliation
record, a new entity, a new snapshot, a hypothesis revision or an assessment
change. It is **not** a changed rationale, the same empty result, a cached
lookup, or formatting differences.

The distinction is what makes the detector usable. A planner that rephrases its
reasoning without learning anything is looping; a planner whose follow-up query
returned new events is not, even if the action looks identical from outside.

## Cancellation

The run accepts an `AbortSignal` and holds it as a **per-run field** rather than
threading it through every helper signature. A parameter can be forgotten at a
call site — the code still compiles, and the forgetfulness is invisible until
the day it matters. A field cannot be forgotten: the helpers read
`this.#signal`, so a new call path is covered the moment it exists.

The signal is checked after each awaited phase:

| Phase | Checked |
|---|---|
| Planner request | Before the call and after the race |
| Knowledge lookup | After the provider returns, before availability is derived |
| Telemetry verification | Between discovery calls and inside the per-sourcetype loop |
| Aggregate / evidence search | After the provider returns, before reduction |

Two hazards the checks close, both of which were live before TH7D:

- **An abandoned query completed as `ok`.** The post-await check throws before
  reduction, so the record is closed as failed instead of transitioning to
  successful completion after the abort.
- **An escaping `AbortError` was filed as `provider-error`.** The search path's
  catch now recognises both the controller's own `HuntCancelledError` and a
  provider's `AbortError`, and records the category as `cancelled`.

A cancellation between turns already terminated correctly; what the fix adds is
that the work **inside** a turn also stops.

## Degraded planes

Both planes blind terminates `environment-unavailable` **before** the planner is
consulted. Asking a model to choose an action against an environment it cannot
observe buys nothing, so the ledger is legitimately empty rather than
incomplete.

One plane down does not take the other with it. A knowledge outage with evidence
up leaves the evidence actions offered and the searches executable; an evidence
outage with knowledge up withholds the evidence actions and permits enrichment.
The mirror-image case is tested as carefully as the direct one, because
withholding searches on a *knowledge* outage would be the same error in the
other direction — a degraded advisory plane taking the authoritative one down
with it.

## Termination

`TerminationReason` is always set; there is no "still running" state.

| Reason | Meaning |
|---|---|
| `concluded` | The planner concluded and the controller accepted it |
| `planner-budget-exhausted` | Turn limit reached |
| `query-budget-exhausted` | The QueryBudget could not cover the next search |
| `no-valid-actions` | The allow-list was empty with turns remaining |
| `environment-unavailable` | Both planes blind |
| `cancelled` | An operator aborted, or a phase was interrupted |
| `planner-error` | The planner failed past the retry threshold |
| `repeated-invalid-actions` | Too many refused actions |
| `loop-detected` | Repetition with no material progress |
| `internal-error` | An unexpected failure — the loop exited without recording a reason |

## Testing

The controller's own arithmetic is tested with a scripted planner, because a
model in the loop would only add a variable. The properties are about ordering
and bounds, and a scripted planner makes them exactly reproducible.

The adversarial properties are tested through the model path instead
(`ModelHuntPlanner` over a fake transport), because that is where an attack
would actually arrive. See [MODEL-PLANNER.md](MODEL-PLANNER.md).

Test files:

| File | Covers |
|---|---|
| `adversarial-planner.test.ts` | §13 A–J, §14/§15 SPL smuggling, §6 local validation authority |
| `planner-policy.test.ts` | §16 allow-list purity, §17 budgets, §18 QueryBudget independence, §19/§20 loops and progress, §32 conclusions, §34 the closed union |
| `degraded-planes.test.ts` | §21 four-mode matrix, §22/§23 outage semantics, §24 cancellation |
| `planner-audit.test.ts` | §25 ledger completeness, §26 trace resolution, §27 state bound, §28/§31 entity invariants |
| `model-planner.test.ts` | §35 the offline model-planner contract |
| `autonomous-hunt.test.ts` | The TH7A/B controller state machine and the canonical E2E |
