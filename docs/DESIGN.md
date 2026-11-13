# Design

How SplunkTH is put together, how a hunt moves through it, and why the agent
can work on an estate it has never seen. Detailed records for each subsystem
are indexed in [README.md](README.md); the contracts new work follows are in
[spec/](spec/README.md).

## 1. System

```mermaid
flowchart TB
  subgraph Browser
    UI[Console<br/>HTML · CSS · ES modules]
  end
  subgraph "SplunkTH process (loopback only)"
    API[REST server<br/>token · session · CSRF · capability check]
    ACC[Accounts and roles]
    JOBS[Hunt job service<br/>durable runs · checkpoints · approvals]
    CTRL[Hunt controller<br/>deterministic state machine]
    PLAN[Model planner<br/>closed actions · strict decode]
    PIPE[Query pipeline<br/>mapper → builder → guard]
    CACHE[Provider cache]
    ANA[Reducer · observations · analyzer]
    SUM[Hunt summary · findings · suspects]
    DET[Detection builder<br/>validator · backtest]
  end
  MODEL[(Planner model<br/>DeepSeek or OpenAI-compatible,<br/>local or hosted)]
  MCP[(Splunk MCP server)]
  SPLUNK[(Splunk)]
  KNOW[(Knowledge pack<br/>optional, per estate)]
  DISK[(.splunkth/<br/>runs · proposals · reviews)]
  PG[(PostgreSQL<br/>accounts · sessions · roles<br/>cross-hunt graph)]

  UI <-->|REST + token + session| API
  API --> ACC <--> PG
  API --> JOBS --> CTRL
  CTRL <-->|one action per turn| PLAN <--> MODEL
  CTRL --> PIPE --> CACHE -->|guarded SPL| MCP --> SPLUNK
  MCP --> ANA --> CTRL
  KNOW --> CTRL
  CTRL --> SUM
  CTRL --> DET
  JOBS <--> DISK
  JOBS -->|derived index| PG
```

Three planes meet in the controller:

| Plane | Source | Authority |
|---|---|---|
| Evidence | Live Splunk through MCP | Decides what exists now |
| Knowledge | The estate's pack | Advisory; may be stale or absent |
| Planner | The model | Chooses the next action; decides nothing about truth |

When knowledge and evidence disagree, evidence is used for the query and the
disagreement is recorded. Neither is overwritten.

## 2. One planner turn

```mermaid
sequenceDiagram
  participant C as Controller
  participant P as Planner (model)
  participant V as Validator
  participant G as Guard
  participant S as SOC analyst
  participant M as Splunk MCP

  C->>C: build state, compute allowed actions
  C->>P: contract + state
  P-->>C: one JSON action
  C->>V: shape, then state checks (plan, ids, conclusion)
  alt refused
    V-->>C: violation
    C->>P: corrective feedback next turn
  else accepted
    C->>G: SPL built from the action's intent
    G-->>C: ALLOW / REWRITE / DENY
    C->>S: approval when the mode asks (plan, scope, raw evidence)
    S-->>C: decision
    C->>M: guarded search
    M-->>C: rows
    C->>C: reduce, measure, analyze, append ledgers
  end
```

The model's output selects a branch and supplies semantic arguments. It cannot
change how a branch works: the controller switches over a closed union of seven
actions, and a single builder (`planning/spl-optimizer.ts`) writes every query
from a `QueryIntent`.

## 3. How a hunt finds its subject

Hunts differ by telemetry, so nothing in the loop is specific to a dataset. It
is arithmetic over whatever the estate returns.

```mermaid
flowchart TD
  A[Brief] --> B[Plan: the planner restates the brief as questions q1, q2, …]
  B --> C[Sources: named concepts, plus every live sourcetype<br/>with its fields; the six most relevant shown in full]
  C --> D[Time profile: events per day of the source<br/>over its history; busy days become leads]
  D --> E[Rank the population in the busy period<br/>count · distinct of a field · profile · longest value]
  E --> F{One entity holds<br/>most of the ranking?}
  F -- yes --> G[Rank again with it left out] --> E
  F -- no --> H{An entity stands out<br/>on what the question asks?}
  H -- no --> I[Another field, filter, source or period] --> E
  H -- yes --> J[Describe it: every field of its events<br/>leading values become entities]
  J --> K[Follow its values into another source]
  K --> L[Raw evidence for that entity]
  L --> M[Conclude: name the entity,<br/>cite the searches that measured it]
  M --> N[Summary · findings and measured suspects · a decision per finding]
```

**How the brief is read.** Before its plan, a brief is read for the concepts
it needs, the dimensions it claims and the side of the acting source: by the
keyword table, then the analyst-approved phrases (`brief_vocabulary`), then,
only when those leave no concept or no dimension, a reading model. The model
sees the brief masked (`planning/brief-mask.ts`), selects only from the closed
lists and quotes the brief for each choice; `planning/brief-reading.ts` drops
the rest. The words it relied on are proposed as phrases for an analyst to
approve, so the model is needed less as the vocabulary grows. The reading is on
the plan card, the analyst may change it, and the hunt acts on the approved one:
it decides what is searched and what `supported` requires.

**From an advisory or a PoC to a hunt.** An analyst pastes what they have
(advisory, writeup, report, patch, public PoC). The reading model (`POC_MODEL_*`, else the brief model's `STRONG_MODEL_*`) reads it
as text, masked first, and lists what exploitation leaves in logs: attack-time
values (a path, a parameter, a user agent, a payload marker) and what success
leaves (a process, a command line, a file, a registry key, a destination). Each
value must be found literally in the source, or it is dropped; its telemetry
concept follows from its kind, by code (`planning/exploit-observables.ts`).
The server never runs a PoC, a container or a kit. With `SPLUNKTH_POC_LAB=on`, the reading model may write a benign reproducer for an isolated lab: it triggers the flaw and leaves only a marker from a closed list. Code scans it, a person holding `lab.approve` approves it, and only then can it be downloaded. The analyst keeps or drops
each value and approves the set; a hunt then starts with a brief written by
code, a reading whose concepts come from the kept kinds (`linkage` when both
stages are kept), and each value as a seed entity `observable:<value>`. A seed
is no field of any source, so narrowing to it searches the value as a literal
in every source; the hunt finds who sent it and what followed.

**Lab runs.** A person replays the PoC in a lab; each replay is a *lab run*
(`runtime/lab-run-store.ts`). The run is created first and carries a
correlation id; its marker, `splunkth-lab-<correlation id>`, is what the person puts into
what they send. They report when it ran and paste what the target showed: the
reproduction is `verified` only if that text holds the run's marker, by code.
On an analyst's order a *lab check* (`runtime/lab-checker.ts`) then reads the
lab index (`SPLUNKTH_LAB_INDEX`) over the run's period, with searches built
from literals by the one builder: the marker alone says whether the run's
telemetry arrived; each kept value is `matched` only in an event that carries
the value and the marker together, `seen-uncorrelated` when it is there without
the marker, `not-seen` otherwise. Detection is `not-matched` only when the
telemetry arrived and no value was seen; anything else short of a match is
`inconclusive`. The hunt is never given the marker: it would be told the
answer. A person's own reading of a hunt of the run (caught or missed) is kept
beside it.

**Lab kits.** The server never runs a PoC, a container or a kit. With
`SPLUNKTH_POC_LAB=on`, an analyst may ask for a kit for one CVE of an approved
set (`runtime/lab-generation.ts`), in the background. Research
(`planning/poc-research.ts`) gathers the set's source and added text and, with
`SPLUNKTH_POC_LOOKUP=on`, the CVE's NVD, GitHub advisory and CVE Program
records and up to three patches (the code they change, without tests, docs or
lock files), from fixed hosts with URLs built by code; the
analyst's text is masked before the reading model sees it, a public record or
patch is read as fetched. The model quotes evidence and
may write a reproducer; `planning/poc-lab.ts` keeps a quote only if it is word
for word in the source it names, and decides the mode: a *benign reproducer*
needs mechanism and trigger quoted, an operator's target whose version the
records place in the affected range, and a reproducer of a known form
(`http-request` steps code renders, or a `python-script`); short of any of
that, no kit is made: code never grants more than the model judged. A static scan,
best-effort, blocks a reproducer that sends a shell, a download, persistence,
deletion or credentials, or whose request points at a host outside the lab
(a request step is read as written and URL-decoded once), and
is never a downgrade. The files are code's, except a `python-script`'s
`poc.py`, which is the model's text; all are kept in
PostgreSQL with their digest; a person holding `lab.approve`, not the one who
asked (unless `SPLUNKTH_LAB_SELF_APPROVE=on`), approves that digest, and only
then can they be downloaded; an approval can be withdrawn. A lab run may name
the approved kit it used.

```mermaid
flowchart LR
  A[Advisory · writeup · PoC text] --> B[Mask] --> C[Reading model:<br/>values found in the text]
  C --> D[Proposed set] --> E{Analyst keeps values,<br/>approves}
  E --> F[Hunt: brief + reading + seeds]
  F --> G[Seeds followed as literals<br/>into every source]
  E --> K[Lab kit: research, model,<br/>quote check, gate, scan]
  K --> L{lab.approve:<br/>a second person}
  L --> H
  E --> H[Lab run: a marker,<br/>replayed by a person]
  H --> I[Report: period,<br/>what the target showed]
  I --> J[Lab check: marker and values<br/>in the lab index]
```

| Mechanism | Where | What it gives the planner |
|---|---|---|
| Hunt plan | `REFINE_HYPOTHESIS.revisedObservables`, `questionIds` | The brief as questions; every search names the one it answers; no conclusion while one has no search |
| Estate sources | `planning/telemetry-mapper.ts` (`estateSources`) | Every live sourcetype and its populated fields, under their own names |
| Source disclosure | `planning/field-kinds.ts` | The sources whose names share most words with the brief, in full; the rest by name, opened on request; fields grouped by the kind of value they hold |
| Time profile | controller, aggregate shape `timeline` | `evidence.activityPeaks`: the days far above the median day, and the window that reaches each; an empty profile is read again under the indexed sourcetype name a sample shows |
| Preflight | controller, aggregate shape `describe` with `sample` | The 100 latest matching events before a planner aggregate: no match refuses it; a grouped or measured field none carries is looked for once in the whole window (`<field>=* \| head 1`), and refuses it, with the fields they carry, only when no event has it |
| Ordered aggregate | `planning/spl-optimizer.ts` | `stats … \| eventstats count as population_size median(count) as population_median sum(count) as population_total \| sort - count`: a one-field ranking carries the size, the median and the sum of its whole population, computed before the sort and any row cap, and its head survives the cap |
| Measures | aggregate shapes `count`, `distinct`, `profile`, `max-length`, `describe` | Volume, variety of several fields, first and last seen, longest value, every field of an entity |
| Entity standing | `analysis/result-reducer.ts` | `ratioToMedian`, `shareOfTotal`, `distinctValues`, `isLargest` per entity. The population's statistics are read by name from the search's own columns (a live row is all strings) when it counted more groups than came back; when every group came back the local median is exact and is used. The first ten values of a field are entities, and so is every value past them that still stands ten times above the median, up to twenty-five |
| Filter | `candidateEntityIds` on an aggregate | A ranking inside one method, path, event code or host; still a ranking |
| Exclusion | `excludeEntityIds` | The same ranking without the actor that dominates it |
| Value pivot | `QueryIntent.terms`, `RUN_EVIDENCE_SEARCH.concepts` | An entity's value followed into a source whose fields are named differently |
| Observations | `analysis/observations.ts` | Outliers on volume, breadth and length, with the filter they were ranked in; a value found in a second source is a linkage, a lead that carries no verdict |
| Findings | `CONCLUDE_HUNT.entityId`, `measurementIds`, `findings` | The conclusion names up to five entities, each citing searches; code reads every number and lists measured suspects it did not name |
| Rarity | aggregate shape `rare`, controller `#rarity` | Fewest-first values inside a narrowed population, absent from the window before: a lead, never a verdict |
| Seeds | `HuntControllerOptions.seeds`, `observable:<value>` candidates | Values from an approved observable set, labelled with stage, kind and source, count 0 until a search sees them; narrowing to one searches it as a literal |
| Seed coverage | `analysis/lab-coverage.ts`, `HuntSummary.seedCoverage` | Per seed, from the hunt's own searches: `observed` (a completed search of that literal alone matched events), `searched-not-observed` (a completed search of that literal, alone or beside other seeds and narrowed by nothing else, matched no event: nothing for `a OR b` is nothing for each; the sources and the periods searched are named, and it holds only there and then) or `unknown`. A search that follows a literal is never rewritten to `tstats`, which cannot express it |
| Summary | `autonomy/hunt-summary.ts` | Searches, events, sources, period, plan coverage, measurements, entities, evidence, open questions |
| Source scope | `planning/threat-interpreter.ts` | An address on the wrong side of the brief's "external"/"internal" does not carry the hypothesis |
| Whitelist | `analysis/whitelist.ts`, `runtime/whitelist-store.ts`, controller `#labelOf` | A value under a rule an analyst wrote (addresses, ranges, exact values), or a routine approved as known benign, carries the label. It stays in every ranking and list; a search narrowed to it or a read of its raw events is refused when it would run, so the hunt investigates who stands out behind it. A seed is followed whatever its label. An address or range labels a value only in a field the estate's profile shows holding addresses, within its own address family; an exact member labels its text wherever it appears. A rule covers its values in every source, a routine only the source it was approved in. An `isolated` rule is checked by two searches of the hunt's own (`autonomy/isolation-check.ts`), authorised and recorded on the query ledger as discovery: a member seen beside an address outside the rule loses the label in that hunt, whichever ranking gave it; a check that cannot be made, was not made, or read one direction leaves the label, each case said to be unverified |
| Open leads | controller `#uninvestigatedOutliers`, `#openLeads` | Beside the busy days no ranking has covered: the entities that stand out on a claimed dimension and that no search was aimed at, strongest first. Advice to the planner; only an uncovered busy day blocks a conclusion |
| Investigation ledger | `autonomy/hunt-ledger.ts`, `runtime/ledger-view.ts` | Every row of every ranking with its standing, what the hunt aimed at each entity, and its label, written once as `ledger.json` beside the run, redacted like the run's events. A measurement made inside a filter keeps that filter and ranks behind one made among every peer. Read with the investigations ordered since and the labels in force now (the hunt's own when those cannot be read); only a search that answered counts as an investigation; an entity past the cap on observations still reads as an outlier from its own ratio |
| Investigation on order | `runtime/entity-investigator.ts`, `POST /api/hunts/:runId/investigate` | For one entity an analyst picks from the ledger: what its latest events carry, its events per hour, and its value counted in the other sources the hunt searched. Aggregates only, each built by the one builder and guarded. It needs `hunt.start` and `data.unmask`, runs one at a time per hunt, and reads no zero from a search that did not account for its empty result |
| Lessons | `analysis/hunt-lessons.ts`, `hunt_lessons` | When an analyst confirms a finding, how it was reached is kept: the field and each cited search's shape (measure, grouping, the fields it was narrowed on), never a value. A hunt whose brief reads the same way is shown the two newest as hints, without the earlier hunt's title |
| Search budget | `cli/hunt-run.ts` (`huntSearchBudget`) | `SPLUNKTH_HUNT_MAX_SEARCHES`, 5 to 50, default 15: rankings, raw reads and planner turns follow from the one number |
| Routine | `analysis/recurrence.ts`, `runtime/routine-checker.ts`, `runtime/known-benign-store.ts` | On an analyst's order, one entity is read per day back to a month; present every day at its usual rate with no outside address, it is proposed as known benign; approved, it is a label in hunts for 30 days, never a filter |

A high ratio is a lead and never a verdict: the busiest entity is often a
backup server, a NAT gateway or a scanner that hides the actor the brief is
about. The evidence rules support a hypothesis only when an entity is measured
on every dimension the brief claims and its raw events were read; a marker seen
in a sample is a lead, not support.

## 4. Verdict and finding

| Outcome | Who decides | Effect |
|---|---|---|
| Verdict (`supported`, `refuted`, `inconclusive`, `insufficient-environment`) | The evidence rules | The hunt's status; the planner may disagree but not overrule |
| Finding carried by the evidence | The rules, on an entity the planner named | Shown with its measurements; an analyst signs off |
| Finding proposed by the planner | The planner's judgement of recorded measurements | Status stays `inconclusive`; an analyst confirms or rejects. A claim that one stage followed another always ends here: a value found in two sources is a link, recorded and shown, and the rules do not carry it. A finding on an address on the other side of the estate than the brief places the actor is refused |
| Measured suspect | Code: an outlier on a dimension the brief claims, or a rarity lead | Listed whether the planner named it or not; never a verdict |
| Whitelisted | An analyst: a whitelist rule the value belongs to, or a routine approved as known benign | A label on the entity; it stays ranked and listed, and the hunt does not investigate it by itself. An analyst may order its investigation |

A conclusion may name up to five entities, because a hunt often surfaces more
than one actor; each is its own finding. The planner writes no number into a
finding: it names an entity and the ids of searches that measured it, and a
cited search that did not measure that entity is refused. A search narrowed to
several values of one field, or that followed several values at once, read the
events of any of them: it measured no single one, records no link for one, and
cannot be cited for one. The analyst decides
each finding once, beside it, and the decision never changes the verdict.
Naming a false lead costs an analyst a click; leaving a true one out costs a
missed attacker, so the summary also lists every measured suspect the planner
did not name.

## 5. Trust boundaries

```mermaid
flowchart LR
  M[Model output<br/>untrusted] --> D[Strict decode<br/>exact keys, no repair]
  D --> V[Validator<br/>allow-list · plan · ids · conclusion]
  V --> B[Budgets<br/>turns · searches · failures]
  B --> G[Query guard<br/>window · index · caps]
  G --> H[Human approval<br/>by mode]
  H --> X[Execution]
```

- **Decode** accepts exactly one JSON object with exactly the fields its action
  defines. Prose, code fences and unknown keys are refused, not repaired.
- **Validator** refuses an action outside the allow-list, a search before the
  plan or without the question it answers, an invented hypothesis or entity,
  and a conclusion the evidence does not carry. A refused action is shown to
  the planner on its next turn (what it sent, and why it did not run): the
  planner keeps no memory between calls, so a refusal it is not shown is an
  action it sends again.
- **Builder** writes every value quoted and escaped, and refuses a value that
  holds `*`: a search reads it as a wildcard and cannot escape it. The guard's
  term reader honours the same escapes, so a value that holds a quote is one
  term and the time bound after it is read.
- **Budgets** are fixed at construction. No action can raise one.
- **Guard** refuses unbounded windows, wildcard indexes and oversized
  retrievals, and flags `join`, `map` and `transaction`. A search whose window
  is known not to finish in time is refused before it runs.
- **Human approval** gates the plan, scope expansion and raw evidence, as the
  approval mode sets; a new index, an unusual query and a detection proposal
  always wait.
- **Access** is checked on every route: the session's roles grant capabilities
  from a closed set, read from the database on every request.
- **Nothing ships.** A proposal is a file; review records a decision.

## 6. Accounts and roles

```mermaid
erDiagram
  console_users ||--o{ console_sessions : "signs in"
  console_users }o--o{ console_roles : "holds (JSON ids)"
  console_users {
    text user_id PK
    text username
    text roles
    text state
  }
  console_roles {
    text role_id PK
    text capabilities
    boolean built_in
  }
  console_sessions {
    text token_hash PK
    text csrf_hash
    text expires_at
    text revoked_at
  }
```

- **Capabilities** are code: each is checked by a route (`access/http-policy.ts`).
- **Roles** are data: eight built-in roles are written from code at start and
  are read-only; an administrator adds roles that bundle any capabilities.
- **Sessions** store hashes only, expire after eight hours, and are revoked by
  sign-out, password change, password reset or disabling the account.
- **No lockout:** a change that would leave no active account holding
  `admin.platform` is refused inside the transaction that made it.

## 7. Durable runs

```mermaid
stateDiagram-v2
  [*] --> queued
  queued --> planning
  planning --> awaiting_plan_approval
  awaiting_plan_approval --> profiling: approved
  awaiting_plan_approval --> awaiting_soc_context: revision requested
  awaiting_soc_context --> planning
  profiling --> investigating
  investigating --> awaiting_evidence_approval
  investigating --> awaiting_scope_approval
  awaiting_evidence_approval --> investigating
  awaiting_scope_approval --> investigating
  investigating --> concluding
  concluding --> awaiting_proposal_review
  concluding --> completed
  awaiting_proposal_review --> completed
  awaiting_plan_approval --> denied
  investigating --> cancelled
  investigating --> failed
```

A run is written to disk before the server answers. It survives a browser
reload and a server restart, and resumes from its checkpoint. A search whose
outcome is uncertain is never replayed automatically.

| Store | Holds | Authority |
|---|---|---|
| `.splunkth/runs/` | Run records, event traces, checkpoints, approvals, program bundles | The record of what happened |
| PostgreSQL `hunt_runs` | The hunt list, one small row per run | An index of the run files: follows each write, rebuilt from them at start |
| PostgreSQL `graph_*` | The cross-hunt index | Derived from the runs; rebuilt on demand |
| PostgreSQL `console_*` | Accounts, sessions, roles | The record of who may do what |
| PostgreSQL `known_benign` | Routines proposed by checks an analyst ordered | `proposed` until an analyst approves; approved, in force 30 days as a label |
| PostgreSQL `whitelist_rules` | Named sets of values analysts trust, with the reason and a checkable condition | `proposed` until `soc.manage` approves; in force 90 days; members fixed |
| PostgreSQL `hunt_lessons` | How a confirmed finding was reached: field and measurements, no value | Written only from a person's confirmation; shown to hunts whose brief reads the same |
| `ledger.json` beside each run | Every entity the hunt measured or aimed a search at | Written once when the hunt ends, without the secrets its values held; later investigations are events |
| PostgreSQL `analyst_verdicts` | Each analyst answer to a finding | Shown on the same entity in later hunts as a label (`history`), never a filter |
| PostgreSQL `telemetry_catalogue` | Each sourcetype's field profile | Reused for a day instead of profiling the estate again |
| PostgreSQL `observable_sets`, `observables` | What an advisory or PoC says exploitation leaves, the values an analyst kept, the last hunt | One set per source; masked text, never run; a hunt starts only from an approved set |
| PostgreSQL `lab_runs`, `lab_evidence` | Every replay of a set in a lab: its marker, period, what the target showed, what a lab check's searches saw, a person's reading of a hunt of it | States are set by code from the report and the searches; a newer check replaces the one before |
| PostgreSQL `poc_labs`, `poc_lab_files` | Lab kits: research, assessment, scan report, files and their digest | Mode and state are code's; files are written once; a download needs an approval of that digest |
| PostgreSQL `brief_vocabulary`, `brief_readings`, `unsupported_needs` | Phrases briefs are read with, each run's reading, needs no concept covers | A phrase applies only once an analyst approves it; the run file keeps its own reading |
| Provider cache | Discovery, field profiles, identical searches, five minutes | A memory, never a source of truth; a failure is not remembered |

The console serves every request on one thread, so reading the run files must
stay cheap:

- `run.json` holds only what the list and the run panel show. The program
  bundle a finished hunt leaves (about a megabyte) is kept beside it in
  `program-execution.json` and read only when an analyst adds the run to the
  program. A run record from before this split carries the bundle inside; it is
  moved out the next time the record is rewritten.
- A parsed run record is kept in memory until its file changes (inode, mtime,
  size). An event trace is append-only: a file that grew is read from where the
  last reading stopped, and a line still being written waits for the next read.
- The hunt list is paged by `hunt_runs`. The run store tells the console each
  write and removal (`HuntRunStore.observe`), which queues them to the table in
  order. A write that fails makes the list read the files until a background
  sync succeeds. The run store stays synchronous, and the files stay the record.
- The page asks only for events after the last one it holds, leaves the run
  panel alone when a poll brings nothing new, and stops polling a run that
  ended.

## 8. Source layout

| Path | Responsibility |
|---|---|
| `src/access/` | Capabilities, roles, principals, route policy, accounts and sessions |
| `src/storage/` | PostgreSQL client (Node built-ins only), migrations |
| `src/export/` | Hunt export as text, JSON and workbook |
| `src/model/eval/` | Evaluation scenarios and scoring |
| `src/core/` | Agent loop, session, transcript, tool runtime |
| `src/permissions/` | Permission engine, profiles, SPL risk analysis |
| `src/providers/` | Model provider adapters |
| `src/threat-hunting/planning/` | Interpreter, hypotheses, mapper, field kinds, query builder, guard, windows |
| `src/threat-hunting/autonomy/` | Controller, actions, validator, budgets, planner state, model planner, summary |
| `src/threat-hunting/analysis/` | Reducer, observations, analyzer, ledgers |
| `src/threat-hunting/splunk/` | Splunk provider, MCP adapter, provider cache |
| `src/threat-hunting/runtime/` | Durable job service, stores, approvals, hunt graph and its index |
| `src/threat-hunting/detection/` | Detection IR, compiler, validator, backtest, overlap |
| `src/threat-hunting/program/` | Hunting program, gap register, metrics |
| `src/cli/` | CLI entry points and the REST server |
| `frontend/` | Console |
| `eval/scenarios/` | Scenarios with known answers, per dataset |
| `tests/support/` | Test doubles and sample estates (never runtime paths) |

## 9. Interface

Style: minimalism, bento grid, dark-first, Aurora. Dark, light and graphite
themes share the same token names.

| Principle | Implementation |
|---|---|
| Aurora | Two fixed sheets of eased gradients behind the page hold four glows that drift slowly against each other; motion stops under `prefers-reduced-motion` |
| Glass tiles | Translucent surfaces with backdrop blur and a hairline border |
| Bento | 12-column grid. Overview: a hero tile beside a 2×2 block of metrics, then 8 + 4, then full-width tables. A run: its state, each block of its summary and its trace are tiles of the page |
| Few words | A page title, the controls, the data; no explanatory paragraphs where the data speaks |
| Tokens | Colour, spacing, radius, type and motion live in `frontend/styles/tokens.css` |
| Contrast | Text, controls and status colours meet WCAG AA in all three themes (measured) |
| Brand | The in-app mark uses theme tokens; the browser favicon switches to the matching dark, light or graphite SVG |
| Responsive | 12 columns → two per row below 1120px → one below 680px; the rail becomes a drawer |

```text
┌──────────┬──────────────────────────────────────────────────────┐
│  Rail    │  Topbar: title · search (Ctrl/⌘+K) · state · theme   │
│          ├──────────────────────────────────────────────────────┤
│ Overview │  Eyebrow · Page title                       [action] │
│ Hunts    │  ┌────────┐ ┌────────┐ ┌────────┐ ┌────────┐         │
│ Decisions│  │ metric │ │ metric │ │ metric │ │ metric │         │
│ Proposals│  └────────┘ └────────┘ └────────┘ └────────┘         │
│ Program  │  ┌───────────────────────────────┐ ┌──────────────┐  │
│ Data     │  │ primary content (8)           │ │ side (4)     │  │
│ Baseline │  └───────────────────────────────┘ └──────────────┘  │
│ Whitelist│  ┌────────────────────────────────────────────────┐  │
│ Status   │  │ table: a row opens its summary in place (12)   │  │
│ Access   │  └────────────────────────────────────────────────┘  │
│ [account]│                                                      │
└──────────┴──────────────────────────────────────────────────────┘
```

Sign-in is a single centred card. Pages a role cannot use are hidden from the
rail and refused by the server. No screen shows sample numbers: with nothing
on disk every tile says what will appear there and how to produce it.
