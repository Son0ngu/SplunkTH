# Frontend contract

**Style:** Minimalism + Bento Box Grid + dark-first Aurora interface

**Runtime:** static HTML/CSS/ES modules served by the local REST server

## Design direction

Minimalism controls typography, spacing, colour discipline and density. Aurora
is one blurred light layer (mint, blue, violet) that drifts slowly behind the
page; tiles are translucent glass over it, with a hairline border and a top
highlight. Bento tiles group metrics and workflow modules: a row of four metric
cards, then an 8 + 4 split, then full-width tables for dense evidence. Dark is
the default; the light theme overrides the same semantic tokens.

Every value comes from `frontend/styles/tokens.css`. Status is conveyed by text
and shape as well as colour. Body and muted text meet WCAG AA in both themes.
The grid collapses from twelve columns to two tiles per row below 1120px and to
one column below 680px, where the rail becomes a drawer with a scrim that closes
on Escape or an outside tap. The full design rationale and a screen layout are
in [DESIGN.md](DESIGN.md) section 7.

## Screens

| Screen | Primary task |
|---|---|
| Overview | readiness, recent durable runs, review queue and trust boundary |
| Agent hunts | submit a threat brief and inspect the live execution trace |
| Decision queue | approve a bounded plan, scope expansion or exact evidence query |
| Proposals | inspect validation/backtest/overlap and record a human decision |
| Program | read executions, gaps, metrics and record a program hunt |
| Data plane | discover live indexes/sourcetypes and locate fields |
| Baseline | run one bounded behavioral profile |
| Status | current evidence/model/knowledge readiness; no hard-coded claims |

Overview metrics and its seven-day activity chart are derived from `/api/status`,
`/api/hunts`, `/api/proposals` and `/api/program`. With no durable artifacts, the
screen renders an empty state rather than example numbers.

## Data rules

- Browser code never contacts Splunk or DeepSeek directly.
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
- whether the decision is once-only or scoped.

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
