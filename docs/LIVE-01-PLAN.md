# LIVE-01 — Live Splunk MCP Verification Plan

> **Status: PHASE D IMPLEMENTED, OFFLINE-TESTED, NOT LIVE-VERIFIED.**
> The concrete transport now exists — see §7. Nothing here has been run against
> a live Splunk server, no credential exists in this repository, and no MCP
> server has been deployed. §3's smoke tests remain unschedulable.

The existing entry in [BACKLOG.md](BACKLOG.md) states the goal and the
restrictions. This document is the plan that sits under it. Where the two
overlap, BACKLOG is the statement of intent and this is the detail.

**The three claims, kept apart (§27).** *Implemented* means the code exists.
*Offline-tested* means a test exercises it with no network. *Live-verified* means
a real Splunk server was contacted. LIVE-01 Phase D is the first two and **not**
the third.

---

## 1. What is already implemented

Everything below exists, is offline-tested, and requires **no** network. The
distinction that matters is between *built* and *verified against a live server*.

| Component | File | Tests | Live-verified |
|---|---|---|---|
| `SplunkProvider` contract | `src/threat-hunting/splunk/splunk-provider.ts` | — (type only) | n/a |
| `SplunkMCPTransport` contract | `src/threat-hunting/splunk/mcp/transport.ts` | — (type only) | n/a |
| MCP failure vocabulary | `src/threat-hunting/splunk/mcp/errors.ts` | covered | n/a |
| **MCP wire client** | `src/threat-hunting/splunk/mcp/http-client.ts` | **covered** | **NO** |
| **Concrete transport** | `src/threat-hunting/splunk/mcp/splunk-mcp-client.ts` | **covered** | **NO** |
| `SplunkMCPProvider` (live adapter) | `src/threat-hunting/splunk/splunk-mcp-provider.ts` | 40 contract | **NO** |
| Hunt loop against the adapter | `tests/threat-hunting/live-adapter-integration.test.ts` | 29 | **NO** |
| `FakeSplunkProvider` | `src/threat-hunting/splunk/fake-splunk-provider.ts` | used everywhere | n/a |
| `QueryGuard` | `src/threat-hunting/planning/query-guard.ts` | covered | n/a — pure function |
| `QueryBudget` / `GuardDecision` | `src/threat-hunting/types/query.ts` | covered | n/a — pure types |
| `QueryRecord` / ledger shape | `src/threat-hunting/types/query.ts` | covered | n/a |
| DET-01 backtest over the provider | `src/threat-hunting/detection/backtest-engine.ts` | covered | **NO** |

**The honest summary.** The adapter is correct *against a described MCP server*.
Whether any real server behaves as described is unknown. `MCP-ADAPTER.md` §9 says
this already and the plan does not soften it.

### What the guard and budget do NOT need from a live server

`QueryGuard` is a pure function over `(candidate, intent, budget, environment)`.
It never sees live data and never executes anything. **Live verification adds
nothing to it** — its correctness is a property of its logic, which offline tests
already exercise. The plan therefore does *not* include guard verification as a
live activity; what it includes is proof that the live path still *passes through*
the guard (S3, S9).

### What the DET-01 pipeline needs from the live plane — and only one thing

Reading `backtest-engine.ts`, the DET-01 backtest touches the Splunk plane in
exactly one place:

```ts
const result = await this.#splunk.runAggregateSearch(guarded)
firings = rows.reduce((total, row) => total + Number(row["count"] ?? 0), 0)
```

Everything else — the window, the guard decision, the outcome classification,
the cost reading, the proposal — is offline logic. So live verification of DET-01
reduces to: **does a real backend return a `count` column this code can sum, for
a real rule over a real disjoint window?** That is S8, and it is the smallest
possible live surface for the largest amount of DET-01.

---

## 2. What requires a real Splunk / MCP environment

Grouped by what actually blocks it, because the blockers are different.

### A. Blocked on a chosen MCP server implementation

**Status: RESOLVED (Phase D).** Nothing in this repository implements MCP, so
the first task was choosing a server and writing the client that speaks to it.
That client now exists — see §7 — and it speaks the *general* MCP Streamable
HTTP shape rather than one vendor's schema, so the choice of server no longer
gates the transport's existence. It still gates every smoke test below, because
a transport that has never been pointed at a server proves nothing about one.

### B. Blocked on credentials and a reachable estate

A Splunk instance (or a Splunk Cloud trial) with an account whose permissions are
*narrower than admin* — a read-only account scoped to the indexes in
`discoveryIndexes`. An admin account would make several checks pass vacuously.

### C. Blocked on real telemetry with known ground truth

The verification that matters most cannot be done on an empty estate. It needs
indexes that contain data, and at least one sourcetype where **the answer is
known independently** — so a coverage figure can be checked against a number
obtained another way.

### D. Unblockable by any live probe

Three assumptions stay unverified even after a successful LIVE-01:

- whether a *different* MCP server behaves the same way;
- whether the adapter's behaviour holds at estate scale (millions of events)
  versus a trial dataset;
- whether Splunk's cost semantics match what the ledger records, since the ledger
  records what the backend *reports*, not what was truly scanned.

---

## 3. Smoke tests

Ordered. Each is a stop point: a failure at S*n* means S*n+1* is not meaningful.

Restrictions carried from BACKLOG: **metadata first**, no `index=*`, no broad raw
event search, no production changes.

### S0 — transport reachability: `ping()`

`ping()` exists so an auth or connection failure is distinguishable from an
empty result. **Assert:** resolves without throwing; on failure,
`lastErrorCategory` is `auth` or `connection`, and the message contains no
credential.

**This is deliberately first**: every later test's "no results" reading is
worthless if the server was never reachable.

### S1 — index discovery: `listIndexes()` via `discoverIndexes()`

**Assert:** returns the configured `discoveryIndexes` and nothing outside them;
event counts, where reported, are `>= 0`; an index the account cannot see is
absent rather than present-with-zero. **Critically:** an index *outside* the
allowlist must not appear even if the account can see it.

### S2 — sourcetype discovery: `listSourcetypes(index, overSeconds)`

**Assert:** every returned sourcetype names the index it came from; the cap
(`maxDiscoveredSourcetypes`, default 200) is honoured; results are deduped across
indexes. **Not verified:** whether the cap truncates a genuinely broad estate —
if it does, the reading is "capped", not "complete", and the ledger must say so.

### S3 — field profiling with a real denominator: `profileFields(...)`

The load-bearing one for §10. **Assert:** a coverage figure, where one is
reported, carries its `population`; `coverage` is never present without a
denominator; sample values are bounded by `maxSampleValues`.

**The dishonest outcome to watch for** is a backend reporting `coverage: 0.98`
with no `population`. The adapter's contract says that cannot happen; only a live
server can confirm the adapter's normalization is what drops it.

### S4 — guarded aggregate search: `runAggregateSearch(GuardedSearch)`

**Assert:** a `stats count by <field>` over an explicit index and a bounded window
returns a `count` column; `executedSpl` in the meta matches what ran; rows are
clamped to `maxResultRows`.

### S5 — execution metadata: does the backend actually report it?

**Assert, and record truthfully:** whether `scannedBytes` is present or
`undefined`, whether `totalRows` differs from `returnedRows`, whether `elapsedMs`
is reported, and what `status` normalizes to.

**Do not fail this test on an absent byte count.** §13: unknown cost is unknown,
not zero. The *result* of S5 is a table of what this backend reports, and that
table is the deliverable.

### S6 — cancellation: `runBoundedQuery(query, signal)`

**Assert:** aborting mid-flight rejects with something the adapter classifies as
`cancelled` — **not** `execution` and not `unknown`; and that no ledger record
is left `pending` afterwards (the `pending`-forever defect MCP-ADAPTER §8
records was exactly this class of bug, caught offline but never against a real
slow backend).

### S7 — `QueryLedger` correctness over a live hunt

Drive a real hunt through `SplunkMCPProvider`. **Assert:** every executed search
appears exactly once; no record stays `pending`; `guardDecision` is recorded on
every record; a rewritten query records both `generatedSPL` and `executedSPL`;
`execution` metadata matches what S5 found.

### S8 — the DET-01 backtest against real data

The one live surface DET-01 has. Over a real disjoint window:

**Assert:** `runAggregateSearch` returns rows whose `count` the engine can sum;
`firings` is not silently `0` because a column was named differently; and — the
important one — **a `0` is classified as `inconclusive` rather than `no-firing`
unless the estate genuinely could have shown the rule.** A real estate is where
`#coverageInsufficient` would resurface if the plan's coverage reading disagrees
with reality.

### S9 — no `QueryGuard` bypass, on the live path

A regression, run live: attempt `index=*`, an unbounded window, and a query over
the row cap. **Assert:** each is refused by the guard *before* the transport is
reached — proven by the transport's call counter not advancing — and no request
carrying `index=*` appears in any log or ledger record.

---

## 4. Credentials and configuration requirements

### The governing constraint

`.env.example` already states the position, and this plan does not change it:

> There is no in-tree MCP server implementation, so there is no existing
> implementation whose variable names could be honoured — and §20 says not to
> guess them. So the variables below are LEFT UNNAMED ON PURPOSE rather than
> invented.

**This plan therefore names no environment variable, and invents no MCP schema.**
Where a name is needed, this document says *what must be decided* and stops.

### What must be decided before any live run

| Decision | Why it cannot be guessed |
|---|---|
| Which MCP server implementation | Determines the tool names, the payload shapes and the auth scheme. Every one differs. |
| The credential's variable name | Belongs to that implementation. Inventing one produces a config that silently does nothing. |
| Whether the server is reached over stdio, HTTP+SSE, or something else | Changes the client entirely. |
| The estate's index names for `discoveryIndexes` | **This one is not an invention problem — it comes from the environment.** It must be a real, non-empty allowlist or the constructor throws. |
| The read-only account's permission scope | Narrows what S1 can prove; an admin account makes S1 vacuous. |

### Handling rules, which do not vary by implementation

These are already repository invariants (`.env.example`, `src/util/redact.ts`)
and apply to LIVE-01 unchanged:

- `.env.example` gets the chosen implementation's variable names with **empty
  values**. `.env` is git-ignored and never committed.
- **No secret is printed** — not in logs, errors, reports, or console output.
  `redactSecrets` is the single chokepoint for anything the CLI writes.
- A missing credential produces an error naming the **variable**, never a value.
- **No credential reaches a ledger record.** `McpErrorInfo.message` is scrubbed
  by the adapter before storage; a live run is the first real test of that.
- The account used is **read-only and index-scoped**, so a misconfigured run
  cannot modify an estate.

### What is explicitly NOT required

- **No production changes.** No saved searches created, no alerts enabled, no
  index configuration touched. The adapter only searches.
- **No NotebookLM configuration** — that is LIVE-02.
- **No new dependency is implied by this plan.** Choosing an MCP client is a
  separate decision with its own justification; this repository has zero runtime
  dependencies today.

---

## 5. What this plan does not decide

Stated so the gaps are visible rather than filled in by a later reader:

- **No MCP tool schema is proposed.** MCP-ADAPTER §2 records what a schema
  inspection found (`search_splunk(search_query, ...)`) and the design conclusion
  drawn from it. This plan does not extend, contradict or re-derive that.
- **No environment variable name is proposed.** See §4.
- **No server implementation is chosen.** S0 is therefore not yet schedulable.
- **No acceptance threshold is set** for S5's metadata table. What the backend
  reports is the finding; whether it is *enough* is a judgement for whoever reads
  it against a real hunt's needs.
- **No statement is made about whether LIVE-01 unblocks the TH6C §10 `tstats`
  gate.** BACKLOG says the gate is currently unreachable because
  `dataModelCapabilities` stays empty. Whether a live probe fills it depends on
  what `profileFields` can actually enumerate, which is S3's finding.

---

## 6. Prerequisites before S0 can run

1. Choose an MCP server implementation and record the choice, with its actual
   tool schemas, in `MCP-ADAPTER.md` — replacing the current *described* schema
   with an *observed* one. **Still outstanding** — the transport is written
   against the general MCP wire shape, so it does not yet depend on a specific
   server's tool names; pointing it at one is what will make them observable.
2. ~~Write the concrete `SplunkMCPTransport` client for it~~ — **done, Phase D.**
   See §7. The client is offline-tested against a scripted `fetch` and has never
   been pointed at a server.
3. Provision a read-only, index-scoped account and a non-empty
   `discoveryIndexes` allowlist for a real estate. **Still outstanding.**
4. Add the chosen implementation's variable names to `.env.example`, empty.
   **Still outstanding, and deliberately so** — see §7, which holds to §20 and
   names none.
5. Establish ground truth for at least one sourcetype — an independent count to
   check S3's coverage against. **Still outstanding.**

Until 1 and 3–5 exist, this plan is design-only, exactly as the BACKLOG entry
says. What Phase D changed is that prerequisite 2 is no longer one of them.

---

## 7. Phase D — the concrete transport, as built

This section records what now exists. It is a status section, not a re-plan: it
does not revise §3–§5, and it settles none of the open questions in §5.

### What was added

| File | What it is |
|---|---|
| `src/threat-hunting/splunk/mcp/http-client.ts` | The MCP **wire** client: JSON-RPC 2.0 over Streamable HTTP — handshake, `Mcp-Session-Id`, SSE and bare-JSON framing, timeout, cancellation. |
| `src/threat-hunting/splunk/mcp/splunk-mcp-client.ts` | `HttpSplunkMCPTransport`, the concrete `SplunkMCPTransport`: bounded operations composed into guarded SPL, responses parsed out of the server's prose. |
| `tests/threat-hunting/splunk-mcp-http-client.test.ts` | 100 offline tests over an injected `fetch`. |

The split is deliberate and is the same containment the rest of the repository
uses: the wire half knows about JSON-RPC and headers and **nothing** about
Splunk, and the Splunk half knows about indexes and guards and **nothing** about
framing.

### The three claims, for this code specifically

- **Implemented.** Yes. Both files exist and compile under `tsc --noEmit`.
- **Offline-tested.** Yes — 100 tests, 15 suites, all passing with no network.
  The fixture is an injected `fetch` that records every observed request, so the
  assertions are on *what was sent*, not merely on what was returned. That
  distinction is load-bearing: a test asserting only that `listSourcetypes()`
  returned rows would pass against an implementation that ran `index=*` to get
  them.
- **Live-verified.** **NO.** No Splunk server has been contacted. No MCP server
  has been deployed. No credential exists in this repository or was used. S0–S9
  in §3 have not been run and are not schedulable from here.

### The configuration limitation, stated plainly

- **The endpoint arrives through the constructor** — `new HttpMcpClient({
  endpoint, timeoutMs })`, and `HttpSplunkMCPTransport` wraps it. There is no
  other way to supply it.
- **No environment variable name exists, and none was invented.** §4 and §20
  still govern: the variable's name belongs to a server implementation that has
  not been chosen, and inventing one produces a config that silently does
  nothing. `.env.example` was not extended.
- **SplunkTH holds no Splunk credential**, and the client has no field in which
  one could be placed. It does not compose an `Authorization` header.
- **Authentication belongs to the external MCP server.** The transport speaks to
  that server; how that server authenticates to Splunk is that server's concern.
  This is why §4's scrubbing invariants still matter and are still tested: a
  credential can arrive *back* in an error message even though it never left
  from here.
- **Live deployment remains a separate step**, and is not authorised by this
  document. Phase D delivers code that has been read and tested, not a
  deployment.

### What Phase D found, since it changed behaviour

Two defects surfaced while writing the tests, both in error classification, and
both are now fixed and pinned:

1. **A real timeout classified as `unknown`.** The client enforces its own
   deadline — the MCP server offers no request-timeout header — so it has no
   `AbortError` to show, only a sentence. `classifyMcpError`'s timeout branch
   keyed on the `AbortError` name and filed it as `unknown`. Since `timeout` is
   recoverable and `unknown` is not, the loop would have abandoned a hunt it
   could have salvaged.
2. **A pre-existing latent bug in the `rejected` pattern.** The unbounded
   `search.*(not found|error)` matched *any* message containing "search" and then
   "error" — including every backend execution fault — which made the
   `execution` branch below it unreachable. A recoverable execution failure was
   being recorded as a non-recoverable rejection.

Both are described in the source comments at the site of the fix. Neither was
visible from the passing test suite before Phase D, which is the argument for the
fixture being request-observing rather than return-observing.

### What Phase D did not do

- It did not choose a server, name a variable, or add a dependency. The
  repository still has **zero** runtime dependencies.
- It did not touch `QueryGuard`. The guard remains the authority, outside the
  model, and the tests prove refusals happen *before* any socket is touched.
- It did not run, or make schedulable, any part of §3.

