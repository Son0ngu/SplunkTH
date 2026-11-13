# Frontend contract

**Style:** Minimalism + Bento Box Grid + dark-first Aurora interface

**Runtime:** static HTML/CSS/ES modules served by the local REST server

## Design direction

Minimalism controls typography, spacing, colour discipline and density. Aurora
is one blurred light layer (mint, blue, violet) that drifts slowly behind the
page; tiles are translucent glass over it, with a hairline border and a top
highlight. Bento tiles group metrics and workflow modules: a row of four metric
cards, then an 8 + 4 split, then full-width tables for dense evidence. Dark is
the default; light and graphite override the same semantic tokens. The brand
mark follows those tokens, and the browser favicon switches among the matching
dark, light and graphite SVG assets when Appearance changes.

Every value comes from `frontend/styles/tokens.css`. Status is conveyed by text
and shape as well as colour. Body and muted text meet WCAG AA in all three themes.
In the light theme every pair the console renders was computed, not judged by
eye: text on each surface (with the aurora tint under it) is at least 4.5:1;
pill text on its tinted fill is at least 4.5:1; the edge of a text field or
button (`--border-control`), chart bars, the focus ring and graph nodes are at
least 3:1. A token change is checked the same way before it lands.

The page's CSP is `style-src 'self'`, which discards a `style` attribute. A
computed size is therefore passed to `h()` as an object
(`style: { height: "40%" }`) and set property by property, which the CSP allows.
The grid collapses from twelve columns to two tiles per row below 1120px and to
one column below 680px, where the rail becomes a drawer with a scrim that closes
on Escape or an outside tap. The full design rationale and a screen layout are
in [DESIGN.md](DESIGN.md) section 9.

## Screens

| Screen | Primary task |
|---|---|
| Overview | readiness, recent durable runs (a row opens its summary in place), review queue |
| Agent hunts | submit a threat brief; the live trace, hunt summary, proposed findings, measured suspects, routine checks, graph and export; past runs open their summary in place |
| Decision queue | approve a bounded plan, scope expansion or exact evidence query |
| Proposals | inspect validation/backtest/overlap and record a human decision |
| Program | read executions, gaps, metrics and record a program hunt |
| Data plane | discover live indexes/sourcetypes and locate fields |
| Baseline | run one bounded behavioral profile |
| Status | current evidence/model/knowledge readiness; no hard-coded claims |
| Known benign | routines proposed by checks an analyst ordered; approve (a label in hunts for 30 days) or revoke; needs `soc.manage` to decide |
| Access | accounts, roles and the permissions matrix; needs `admin.platform` |
| Profile | signed-in identity, roles, capabilities and password rotation |

Before the application shell, local-auth deployments render a sign-in screen:
one centred card with the brand, two fields and the button, nothing else to
read. The rail footer is the account switch:
it shows the signed-in operator, then opens Profile,
Appearance, System status and Sign out actions. Version/build text is not part
of this navigation surface.

The three Evidence screens follow the Overview's rhythm: four metric cards, then
an 8 + 4 split. Data plane shows the allowlist and the evidence state at once
and reads the estate on request: sourcetypes ranked by events with their share,
the index's extent, and the notes that say what is unknown. Baseline keeps the
form beside the outliers and puts the offered fields and the executed query
under them. Each result keeps the command's own lines one click away under
*Raw command output*. A region that is redrawn in place is a `.contents`
wrapper, so its tiles stay direct members of the bento grid.

A finished run shows a **Hunt summary** between its status and its trace,
rendered from `summary` on `GET /api/hunts/:runId`. It is a `.tile-grid`: the
bento's twelve columns inside the result tile, so the metric cards and the tile
span classes are used there unchanged. Four metric cards carry the statistics;
then the verdict beside what was not established, one **Proposed finding**
block per entity the planner named (*n of m* when several), **Measured
suspects** (every outlier on a claimed dimension and every rarity lead, marked
*named* or *not named*), **Routine behaviour** when known benign labels or
checks exist, and the traced searches, measurements, entities, evidence and
activity peaks as tables. The planner's sentence sits in its own marked block
(*The planner's words*), apart from the measurements the code read. Each
finding's form carries its `entityId` and posts to `POST /api/hunts/:runId/finding`;
once decided, that form is replaced by who decided, when, and the note, read
from `findingDecisions` (an older run's single answer belongs to its only
finding). A decision never changes the verdict shown above it. The *Entities
that stood out* table has a **Routine** column: a **Check** button that posts
`POST /api/hunts/:runId/routine` for that entity, or the result once checked.
Measured rarity reads *N times rarer than the median, absent from the window
before*. A hunt started from an observable set also shows **Seed coverage**
after the searches: a count per state (no percentage) and one row per seed
with its state, the searches that followed it, and where it was read:
*seen in* or *not seen in* each source with the period searched
(`seedCoverage[].periods`), and for a negative always "other sources and
other periods were not searched for it". A run without a summary keeps the
earlier page.

A run on the Agent hunts screen has an **Export** control (`.txt`, `.json`,
`.xlsx`). It fetches `GET /api/hunts/:runId/export?format=…` with the token
header and saves the bytes through an object URL, because a plain link cannot
send the header.

Overview metrics and its seven-day activity chart are derived from `/api/status`,
`/api/hunts`, `/api/proposals` and `/api/program`. With no durable artifacts, the
screen renders an empty state rather than example numbers.

## Data rules

- Browser code never contacts Splunk or DeepSeek directly.
- Local-auth browser sessions use an HttpOnly, SameSite=Strict cookie; the
  short-lived CSRF value remains in module memory and is attached only to
  state-changing same-origin API calls.
- The API token is injected into a meta tag for the current process only; it is
  never stored in local storage or a URL.
- Hunt history, proposals and reviews are server artifacts, not browser-local
  state.
- Once a valid hunt request has been accepted, its execution is independent of
  the response socket. Reloading or navigating away cannot cancel the hunt;
  cancellation must be an explicit server-side operation.
- `POST /api/hunts` returns `202` with a durable `runId` after writing the
  initial `awaiting-plan-approval` artifact. The Hunts screen polls
  `/api/hunts/:runId` and its sequenced event stream, then
  refreshes `/api/hunts`, so an active run appears immediately and transitions
  in place when it completes or fails.
- The active-run trace exposes phases, accepted/refused actions, guard decisions,
  exact guard-approved SPL, bounded result counts/timing and the analyzer's
  stance/confidence/reason. It never exposes model chain-of-thought, raw event
  payloads or credentials.
- Run detail exposes redacted execution receipts. The Hunts screen expands any
  `started` or `failed` receipt so SOC can see that automatic replay was blocked;
  completed receipts stay available as a collapsed transport audit.
- `Review queue` combines pending runtime decisions and durable detection
  proposals while keeping the two workflows visibly separate. `Program hunts`
  counts the separate program store; ad-hoc Agent Hunt artifacts remain under
  `Agent runs` until an explicit program workflow records one.
- HTTP transport errors throw. A successful HTTP response with `ok: false`
  remains readable so the UI can render diagnostic lines and partial data.
- Stale route renders cannot overwrite a newer route.
- DOM content is created with `textContent`; no API data enters `innerHTML`.

## Security boundary

The server accepts loopback hosts only, validates the token, caps JSON bodies at
1 MiB, sets a restrictive CSP, redacts output, refuses custom program-store
paths, allocates proposals atomically and persists reviews immutably. There is no
publish/deploy endpoint.

## SOC-supervised workflow

This contract is implemented by the durable hunt runtime. Delivery details and
remaining hardening items are tracked in
[`SOC-HUNT-IMPLEMENTATION-PLAN.md`](SOC-HUNT-IMPLEMENTATION-PLAN.md).

### Navigation and ownership

- `Agent hunts` owns a run's live phase, trace and operator context.
- `Decision queue` owns permission approvals and requests for SOC input.
- `Proposals` owns detection accept/reject review. It must not be merged with
  permission approval.
- `Program` owns explicit program membership. Completing an ad-hoc hunt does not
  silently create a program hunt.
- `Exploit intel` (`#/observables`, `intel.read`; reading a source, deciding,
  making and reporting a lab run need `intel.manage`; starting a hunt or a lab
  check needs `hunt.start`) owns observable sets: the source form, one card per set with
  its values (stage, kind, value, quote, a keep checkbox while proposed),
  Approve kept / Reject, Start hunt (opens the new run), the masked source on
  request, and on an approved set its lab runs: a table (marker, period,
  reproduction, telemetry, detection, a person's reading of a hunt), New lab
  run, Check per reported run, what each check saw (one row per value with its
  searches), and one form that reports any run. Reading takes up to two
  minutes; the button says so while it waits. When `GET /api/observables`
  says `labKits`, an approved set also shows **Lab kits**: a form (CVE, target
  image/digest/port or external, a required version, added text; `intel.manage`), the
  kits table (generation, CVE and title with who asked and decided beneath,
  mode, state, reason),
  polled every three seconds while one is `generating` and the block is on
  screen; Details (sources and their quality, references, a public-PoC note,
  providers not reached, quoted evidence, why it is not a reproducer, scan
  findings, digest, target); Read files (`intel.manage`; **Read answer** on a
  kit without files, such as a blocked one: the model's answer as received);
  **New run with kit** on an approved kit, which creates a lab run naming it;
  **Approve these files** under the files Read files shows, never in the row
  (`lab.approve`; hidden from the person who asked unless `labSelfApprove`);
  Reject in the row, which reads **Withdraw** on an approved kit; Download, which fetches each file with the token and
  saves it through an object URL like Export. Labels: the pill holds the short
  mode, never prose; no kit is called reproduced, validated or safe.
- `Vocabulary` (`#/vocabulary`, `hunt.read`; decisions need `soc.manage`) owns
  the phrases briefs are read with: proposed, approved, rejected, how often each
  was used, the words it came from, and the needs no concept covers. It reads
  `GET /api/vocabulary` and `/needs` and shows only whether a reading model is
  configured, never which one.

### Run presentation

The selected run is keyed by the `runId` returned from `POST /api/hunts`. A
newer or older list result cannot replace it merely because list polling finished
later. The screen renders these durable phases directly:

```text
queued · planning · awaiting plan approval · profiling · investigating
awaiting evidence approval · awaiting scope approval · awaiting SOC context · concluding
awaiting proposal review · completed · denied · cancelled · failed
```

`awaiting` is not styled as an error. A pending card names the decision owner and
provides a link to its exact approval request. A run may be safely left in any
durable phase.

The trace is append-only by sequence and filters, client-side, into Planner,
Permission, Query and Analysis. It shows exact guard-approved SPL and bounded result
metadata, never chain-of-thought, credentials or raw event bodies.

The run panel is not rebuilt on each poll. The trace (`createTrace` in `ui.js`)
and the graph live as long as their run is shown and only receive what is new;
the summary is rebuilt only when what it displays changed. Consequences the UI
depends on: the trace keeps the reader's scroll position and chosen filter,
follows the tail only while the reader is at the end (otherwise a `↓ n new`
button appears), and a half-typed form is not wiped. The log has
`overscroll-behavior: contain`, so reaching its end does not scroll the page.

The watcher keeps polling while a run waits for a decision (every 2.5 s
instead of every second), because the decision may come from another tab or
from a change of approval mode. It polls every 5 s while the browser tab is
hidden and stops when the run ends. Each poll asks only for the events after
the last one it holds (`/events?after=n`); a poll that brings no new event and
no change to the run leaves the panel as it is. The history list is fetched
again only when the watched run changes state.

The history shows 20 hunts a page (`GET /api/hunts?page=`), with a pager under
it. Each row has a checkbox, Stop (while the run is active) and Delete (once it
has ended); Stop selected and Delete selected act on the checked rows through
`POST /api/hunts/stop` and `/delete`, and Delete asks for confirmation first.

### Approval mode

A three-way switch (Manual, Plan, Auto accept) appears in the composer and in
the run panel of a run that has not ended. One line under it states what the
pressed mode does. Changing the mode of a run needs an operator ID; the last
one typed is remembered in this browser only. The mode is shown as a pill next
to the run's state. The server decides what a mode may accept
(`approval-mode.ts`); the page only sends the choice. `GET /api/hunts` carries
`maxApprovalMode`; modes above it are disabled with a title that names
`SPLUNKTH_MAX_APPROVAL_MODE`.

### Hunt graph

`GET /api/hunts/:runId/graph` returns nodes (`id`, `kind`, `label`, `state`,
`weight`, `facts`, optional `code`, `sequence`) and edges. The page renders
them and holds no knowledge of what a query or an entity is: the detail panel
lists a node's `facts` in order, shows `code` as SPL, and lists its neighbours
grouped by relation.

| File | Role |
|---|---|
| `graph3d-core.js` | Force layout, orbit camera, projection, picking. No DOM; tested from Node |
| `graph3d.js` | Canvas drawing and pointer, wheel, touch and keyboard input |
| `hunt-graph.js` | The tile: polling, kind filters, detail panel, Jump to node menu |

Performance rules the implementation keeps: no timer-driven rendering (a frame
is requested only on change); the layout cools and stops, in wall-clock time
whatever the frame rate; nothing is drawn off-screen or in a hidden tab; a poll
that finds the same graph version costs no drawing; one hunt's graph draws
120 entities by default. The Selected and All hunts views draw all entities
unless the person picks a limit (Top 40 to Top 1000, remembered in the
browser); entities are kept most important first. Large limits cost frame
rate. The wheel zooms only when the canvas has focus (after a click)
or with Ctrl held, so passing over the graph never traps page scrolling. Node
kinds differ by shape as well as colour. Colours come from the `--graph-*`
tokens in all three themes.

The tile has two scopes, chosen by a segmented switch in its head. **This
hunt** is the graph above. **All hunts** renders `GET /api/graph`, the same
node and edge shape with one `run` node per hunt, polled three times slower
because each poll makes the server compare every run. In the hunt scope the
tile also reads `GET /api/hunts/:runId/graph/related`: when the run ends, and
at most every thirty seconds while it is live. A node's panel lists the other
hunts that met it; the overview lists related hunts. Both are plain links to
`#/hunts?run=<id>`, so opening one is a normal navigation. If that request
fails the hunt's own graph still works.

Both cross-hunt routes read an index in PostgreSQL and answer `503` with the
reason when it cannot be used. The tile then shows `unavailable` and that
reason in the **All hunts** scope, and simply leaves the cross-hunt lists out
in the hunt scope.

Below the trace, the receipt table shows step id, transport state and durable
start/completion timestamps. An uncertain receipt is an operator checkpoint,
not permission to silently retry the same Splunk query.

### Decision drawer

Before SOC can decide, the drawer shows:

- why the action is requested;
- indexes, sourcetypes and time window;
- exact guarded SPL;
- raw-event and result-row caps;
- `join`, `transaction`, `map`, wildcard and forbidden-command risk flags;
- remaining run budget and request digest;
- whether the decision is once-only or scoped;
- for a plan, **Brief read as**: the concept, dimension and side toggles
  (`.brief-reading`), pressed as read, each titled with who read it and the
  quoted words, from the lists `GET /api/approvals` returns in `briefLists`.
  Approving with different toggles sends `briefReading: { concepts,
  dimensions, scope }`; unchanged toggles send nothing.

Actions are `Approve once`, `Approve this scope`, `Request revision` and `Deny`.
Every action requires an authenticated operator id, a comment and the run
revision the analyst reviewed. There is no global “approve all”.

### Inconclusive result

An inconclusive run must render structured content rather than only the planner's
one-line verdict:

1. what was searched, including scope and query ids;
2. evidence found and its coverage/limitations;
3. why the evidence could not prove or refute the hypothesis;
4. the next decision or context requested from SOC.

An inconclusive run without those four groups is a presentation defect even when
the backend status is technically correct.

### Runtime API

The frontend consumes `/api/hunts/:runId/events`, `/api/approvals`,
`/api/approvals/:approvalId/decision`, `/api/hunts/:runId/context`,
`/api/hunts/:runId/replan` and `/api/hunts/:runId/cancel`. Mutations carry an
idempotency key and expected revision; `409` triggers a refetch and never an
automatic re-submit against newer state.
