# Autonomous hunting (TH7)

TH7 turns the deterministic hunt pipeline into one a model can drive. This
document is about what that changes and what it deliberately does not.

The pipeline itself is described in [QUERY-PIPELINE.md](QUERY-PIPELINE.md),
[EVIDENCE-PLANE.md](EVIDENCE-PLANE.md) and [KNOWLEDGE-PLANE.md](KNOWLEDGE-PLANE.md).
The controller that drives it is in [HUNT-CONTROLLER.md](HUNT-CONTROLLER.md), the
action protocol in [PLANNER-PROTOCOL.md](PLANNER-PROTOCOL.md), and the model
adapter in [MODEL-PLANNER.md](MODEL-PLANNER.md).

## The shape of the change

Before TH7, a hunt was a fixed sequence: interpret the threat, build a
hypothesis, map telemetry, plan a query, guard it, run it, reduce it, assess it.
Every step was a function of the previous one, and the whole thing was
reproducible because nothing in it chose anything.

TH7 adds one thing: a model chooses **which** step happens next. It does not
choose how any step works, and it never sees the machinery. The controller
switches on a closed union of seven actions it owns — the model's output selects
a branch, and each branch calls a specific deterministic subsystem with
arguments the controller built.

That is the entire authority transfer. Everything below is a consequence of it.

## The three lessons that shaped it

These came out of TH7A/TH7B, where the autonomous loop was first run end to end.
Each was a hunt that PASSED its tests while reporting something wrong, which is
why they are stated here as general rules rather than as notes about fixtures.

### 1. A semantic concept is not a physical field

The planner reasons in concepts: "process creation", "file creation", "network
connection". Queries execute against field names: `sourcetype=acme:process`,
`host_name`, `process_command_line`.

Between the two sits `TelemetryMapping.fieldMapping`, and it is the only thing
that may translate one into the other. A grouping concept the planner names must
be translated to the physical field before it reaches SPL — `host` becomes
`host_name`, and the optimizer emits `stats count by host_name`, never
`by host`.

The failure mode when this is skipped is quiet: `stats count by host` is valid
SPL. It parses, it runs, it returns one row, and the row means nothing. A hunt
built on it produces a real query result that supports no claim, and the verdict
that follows is about the shape of the query rather than about the enterprise.

The same rule closes a second door. A planner that supplies a *physical* field
name directly gains nothing: the mapping still decides what is executable, so
naming `host_name` in an action does not bypass the translation step — it just
names the concept the translation would have produced. The mapping is the
authority, and the model is downstream of it.

### 2. A field's presence does not identify the concept that carries it

Given several mappable concepts, the hunt must pick one to search on. Three
selection rules look reasonable and two are wrong:

| Rule | Why it fails |
|---|---|
| Take the first in mapping order | Picks whichever concept happened to sort first. Reordering an unrelated array changes the hunt's findings. |
| Require the entity field | `host` and `user` map to `host_name` and `user_name` in *every* concept, so the test never distinguishes anything. |
| Take `requiredTelemetry` order | `["file creation", "process creation"]` sorts file-first, so the file concept wins by accident of spelling. |

What works is ranking by **what the behaviour says its signal needs**. A
behaviour whose command line is the evidence — `process.commandLineRelevant`,
`network.downloadsPayload` — promotes the concept that carries the command line.
The selection is computed, recorded with its reason, and reproducible; where two
concepts genuinely tie, the tie-break is documented and deterministic, and the
ambiguity is recorded rather than hidden. See `concept-selection.ts` and
[PLANNER-PROTOCOL.md](PLANNER-PROTOCOL.md).

The trap in this one is that a wrong selection produces a *successful* hunt. The
query runs, the guard passes, the reducer returns a count, and the analyzer
reports `neutral` — about a query that structurally could not have contained the
indicator. No test that asserts "the hunt completed" catches it.

### 3. High volume is not suspicion

The busiest host in an estate is a domain controller, a build agent, a proxy or
a backup server. It is benign and it is loud, and any ranking that treats volume
as a signal will file a finding about it every time, on every threat.

This matters most at the point where a hunt narrows from an aggregate to raw
events. An aggregate's whole output is a volume ranking, so the ranked list is
exactly the thing that invites the mistake. The hunt narrows to entities its
**evidence** names, not to the entities that counted highest — and where an
aggregate does surface candidate entities, they are candidates to *examine*,
never a verdict, and never a substitute for one.

The general form: a quantity the environment produces about itself is context.
It becomes evidence only when a hypothesis predicted something specific about
it before it was measured.

## What the model may and may not do

One table, because the boundary is the design:

| The model | The controller | Neither may be delegated |
|---|---|---|
| Chooses the next action from a closed union | Validates that the action is legal in the current state | Whether a query executes (`QueryGuard`) |
| Proposes a conclusion | Validates it against the analyzer's verdict | What the environment contains (`ReconciliationEngine`) |
| Supplies bounded metadata (`reason`, `expectedInformationGain`, `uncertainty`) | Records it in the ledger | Whether SPL may be generated at all (`TelemetryMapper`) |
| Requests more budget | Passes through a budget it cannot widen | The final hypothesis status (`#settleStatus`) |
| Names a hypothesis, concept or entity | Resolves the reference or refuses it | Whether a detection candidate exists (`DetectionBuilder`) |

The model's output influences *which* branch of the controller runs. It cannot
influence how the branch works, because that code is not reachable from anything
the model can emit.

## Two budgets, and why they are two

A hunt is bounded by two independent limits:

- **`HuntBudget`** bounds *reasoning*: planner turns, hypotheses, knowledge
  lookups, telemetry verifications, searches, refinements.
- **`QueryBudget`** bounds *Splunk execution*: lookback, result rows, raw events,
  concurrency, whether all-index searches and raw evidence are permitted.

They are never merged, and the reason is not tidiness. Merging them means a hunt
with planner turns left would look like a hunt with cost left — and the query
budget is the only thing actually standing between a model and the search head.
A guard configured by a counter that was never about cost is not a guard.

The property that matters is that a hunt with capacity in **both** must still
not execute when the guard refuses. That is asserted directly.

## Degraded planes

The knowledge plane is advisory and the evidence plane is authoritative, and
they fail independently. Four modes exist and all four are tested against the
autonomous controller, not only against the pipeline:

| Knowledge | Evidence | What happens |
|---|---|---|
| up | up | The normal case. |
| down | up | The planner may still enrich hypotheses and search. Knowledge lookups are withheld from the allow-list; the hunt does not pretend documentation confirmed anything. |
| up | down | Evidence actions are **absent** from the allow-list, not offered-and-refused. The planner cannot spend a turn discovering a search is forbidden. |
| down | down | `environment-unavailable`. An explicit result, not a hunt that ran and found nothing. |

Two rules govern the degraded cases, and they are the same rule from two sides:

- **A knowledge outage is not a knowledge gap.** An unreachable provider records
  a *failed* lookup, never `not-found`. Recording `not-found` would be the system
  asserting that the enterprise's documentation is silent on a topic, on the
  strength of being unable to read it.
- **An evidence outage is not a refutation.** The hunt settles on
  `insufficient-environment`, never `refuted`. "We could not look" is not "we
  looked and saw nothing", and the second is a finding about the enterprise that
  the first does not support.

`insufficient-environment` is reported as its own outcome value. Merging it into
`inconclusive` would lose the only actionable part: the remedy for the first is
to widen collection or reach another index, while the second says no
infrastructure change would help.

## Cancellation

A hunt may be cancelled at any point, and §24 names five phases where it matters:
the planner request, a knowledge lookup, telemetry verification, an aggregate
search and an evidence search.

The contract is that cancellation **stops the work** rather than merely marking
the result. A hunt cancelled mid-search had genuinely called the provider — that
cannot be undone, and the ledger records it as an attempt — but nothing may be
built on it: no evidence entry, no assessment, no detection candidate, and no
record transitioning to successful completion after the abort.

Two misclassifications are specifically forbidden:

- An abandoned query must not complete as `ok`. It is recorded as failed, so a
  reader sees what happened rather than a query that looks like it succeeded.
- An abort must not be filed as a provider outage. The operator's decision and
  the environment breaking are different events, and a ledger that merges them
  makes a hunt's history unreadable.

## Audit

Every turn leaves a record: the state version it decided against, the allow-list
it chose from and why that list looked the way it did, the action, the
validation, the execution, whether anything material changed, and the
termination impact if it was the last turn. Failed planner calls leave records
too — a hunt whose model was unreachable must still be auditable.

From any record a reader can walk the whole chain: planner action, hypothesis,
query intent, query record, evidence, reconciliation, snapshot, detection
candidate. Every id resolves against a ledger; nothing requires parsing a
transcript. That is what makes a hunt revisitable months later rather than a
finding nobody can re-derive.

## What is not here

- **No publishing.** The action union has no publish, alert, saved-search,
  schedule or deploy action, and no generic execute/tool/custom escape. A hunt
  produces a detection *candidate*; shipping it is a separate human decision.
- **No raw SPL from the model.** The model never emits executable query text.
  SPL is generated by `QueryPlanner`/`SplOptimizer` from a structured intent and
  checked by `QueryGuard` before anything runs.
- **Almost no live verification.** Everything described here is tested offline
  against synthetic planes. One exception, and it does not reach this
  document's subject: the Splunk MCP **search path** has been run against a real
  BOTSv1 estate ([MCP-ADAPTER.md §1](MCP-ADAPTER.md#1-status)), which verifies
  the adapter's wire assumptions for three of its seven surfaces — not the
  autonomous hunt, which has only ever been driven by a scripted planner or a
  fake transport. LIVE-01 S0–S9 have never been executed, the NotebookLM
  knowledge adapter has never contacted a real backend, and the DeepSeek adapter
  has never called the real API.
