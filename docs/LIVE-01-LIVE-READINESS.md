# LIVE-01 Phase E — Live Verification Readiness

> **AMENDMENT (2026-11-09).** This document is the Phase E readiness record as
> written. A later, separate smoke run (`scripts/live-splunk-smoke.ts`) verified
> the search path against BOTSv1; see `MCP-ADAPTER.md` §1. S0–S9 still have
> never been executed, and the NotebookLM side is still unverified.

> **Status: BLOCKED.**
>
> The implementation and its offline tests are complete. Every external
> prerequisite for live execution is **unestablished**, and none of them can be
> established from repository inspection. §11 lists the exact conditions; §12
> states plainly that no live verification has occurred.

**This document is design and readiness only.** It changes no source, adds no
test, adds no dependency, names no environment variable, creates no deployment,
and contacts nothing. It exists so that the gap between *offline-tested* and
*live-verified* is written down as a checklist rather than discovered during a
live run.

---

## 1. Current status

| Dimension | State | Evidence |
|---|---|---|
| Adapter (`SplunkMCPProvider`) | **Implemented, offline-tested** | 40 contract tests + 29 integration tests |
| Wire client (`http-client.ts`) | **Implemented, offline-tested** | 100 tests over an injected `fetch` |
| Concrete transport (`splunk-mcp-client.ts`) | **Implemented, offline-tested** | same 100 |
| `QueryGuard` | **Offline-tested** — pure function | contract tests + composition tests |
| DET-01 backtest | **Implemented, offline-tested** | engine tests; one live surface (`runAggregateSearch`) |
| **Live Splunk execution** | **NOT ATTEMPTED** | no server, no endpoint, no credential |
| **Live MCP server** | **NOT DEPLOYED** | no binary, no `.mcp.json`, no config |
| **Live NotebookLM** | **OUT OF SCOPE — that is LIVE-02** | §9 |

**Repository state at the time of writing.**

```
HEAD            6292524  docs: add the DET-01 design and review documents
branch          splunkth/th7-autonomous-hunt
working tree    8 intentional uncommitted paths (no commit made by this phase)
test suite      748 tests / 155 suites / 748 pass / 0 fail
typecheck       tsc --noEmit → exit 0
runtime deps    none — `package.json` has no `dependencies` key
```

Those 8 paths have since been committed — `88106dc` (the wire client), `435c78e`
(its tests), `1112e0f` (the runtime decision) and `2190bf9` (the status rows).
The block above is the state **at the time of writing** and is left as written;
the suite is now 953, and nothing in this document's live-verification verdict
has changed — **S0–S9 still have not run.**

**The three claims, kept apart.** §27 of the governing brief requires these to be
distinguishable, and Phase E exists because the first two are routinely mistaken
for the third:

| Claim | Meaning | Status for LIVE-01 |
|---|---|---|
| **Inspected** | third-party source was read and a design drawn from it | **Yes** — `@tocharianou/splunk-mcp@1.0.1` and `@modelcontextprotocol/sdk` 1.23.0 |
| **Offline-tested** | a test exercises the code with no network | **Yes** — 169 tests across adapter, transport and wire client |
| **Live-verified** | a real Splunk server was contacted | **NO** |

---

## 2. Resolved prerequisites

These are genuinely done, and each was verified by reading the tree rather than
by assuming it from the plan.

| # | Prerequisite | Evidence |
|---|---|---|
| R1 | A concrete `SplunkMCPTransport` exists | `src/threat-hunting/splunk/mcp/splunk-mcp-client.ts` — `HttpSplunkMCPTransport`, implements all five methods of the contract in `transport.ts` |
| R2 | An MCP wire client exists | `src/threat-hunting/splunk/mcp/http-client.ts` — JSON-RPC 2.0 handshake, `Mcp-Session-Id`, SSE and bare-JSON framing, timeout, cancellation |
| R3 | The provider's coverage denominator is obtainable | `profileFields` composes one guarded denominator aggregate plus one guarded numerator aggregate per field, over the same index, sourcetype and window (N+1). Verified end-to-end in `/tmp` during Phase D and pinned by tests |
| R4 | Discovery is composed, not mapped | `listSourcetypes` runs a guarded `tstats` over an explicit index. `get_indexes_and_sourcetypes` — which mints `index=*` **inside** the server from a time-range argument — is never called |
| R5 | Guard refusals happen before the wire | Composed queries pass through the repository's own `QueryGuard` (`#boundedQueryFor`), and `boundedQuery` throws on `DENY`. Tests assert the refusal **and** that zero `tools/call` were made |
| R6 | No raw-SPL public method exists | The public surface is `listIndexes`, `listSourcetypes`, `profileFields`, `runBoundedQuery`, `ping`. `runRaw` is not expressible: no parameter's subject is arbitrary SPL |
| R7 | No runtime dependency was added | `package.json` has no `dependencies` key. The client is hand-written over Node built-ins |
| R8 | The "measured / unknown / assumed" distinction is preserved | `FieldCoverageDetail.coverageMeasured`; a field with no denominator is reported by **absence** of `presentCount`/`population`, never as a measured zero |
| R9 | Failure vocabulary is normalized | `errors.ts` — eight categories, with `timeout` recoverable and `unknown` explicitly not `execution` |
| R10 | Secrets are scrubbed at one chokepoint | `scrubMessage` — six credential shapes; every stored message passes through it |

**R1–R3 were the load-bearing ones.** Together they mean that the *design*
question "can `profileFields` be served at all?" is answered yes — see
[LIVE-01-PROFILE-FEASIBILITY.md](LIVE-01-PROFILE-FEASIBILITY.md) §8. U4 is
resolved on paper and in code. What remains is whether a real estate agrees.

---

## 3. Unresolved prerequisites

**Every one of these is external.** None can be satisfied by reading this
repository, and this document deliberately does not guess at any of them.

| # | Unresolved | Why repository inspection cannot resolve it |
|---|---|---|
| N1 | An MCP server process, deployed and running | There is no in-tree MCP server. Nothing in `src/` can be run to produce one |
| N2 | A reachable HTTP endpoint | Requires a host, a port and a path chosen by a human |
| N3 | A Splunk instance with a read-only account | Requires an estate that does not exist here |
| N4 | A populated, index-scoped allowlist of real index names | `SplunkMCPProvider` throws on an empty list, so this must come from an environment |
| N5 | Synthetic data loaded, with an independently known count | Requires ingestion; no fixture in this repository creates events in Splunk |
| N6 | A named target index and sourcetypes with known fields | Depends on N5 |
| N7 | An independently verified ground truth for S3 | Depends on N5 — see §8 |
| N8 | The environment variable names the chosen server uses | Belongs to that server; §20 forbids inventing them. **No name was invented** |
| N9 | A decision on whether `tstats` is available on the target estate | A property of the estate, not of this code |

**N1–N3 are hard gates.** They block S0, and S0 blocks all of S1–S9 by the
stop-on-failure rule in §7. The implementation being complete does not move any
of them.

---

## 4. U1–U7 status

The seven unresolved decisions from
[LIVE-01-RUNTIME-DECISION.md](LIVE-01-RUNTIME-DECISION.md) §6, re-audited against
the tree as it stands.

| # | Decision | Status | Repository evidence | What is required | Resolvable from repo alone? |
|---|---|---|---|---|---|
| **U1** | Which MCP server implementation | **UNRESOLVED** | `splunk-mcp-client.ts:10` and `http-client.ts:8` both name `@tocharianou/splunk-mcp` as the *inspected* candidate. Nothing in `package.json` or the tree installs or deploys it | Vet and choose a server. The client speaks the general Streamable HTTP shape, so the choice does not gate the *transport* — but it gates every smoke test, because the tool names and prose formats are the server's | **No** |
| **U2** | Transport / deployment topology | **PARTLY RESOLVED** | `HttpSplunkMCPTransportOptions.endpoint` is a URL; `http-client.ts:33-36` records the observed `app.all('/mcp', ...)` handler; `MCP_HTTP_PORT ?? 3008` is noted as the server's business | Decide direct-MCP vs. a thin shim, and decide *where* the server runs. The client is topology-agnostic — it takes a finished endpoint — but the deployment is not | **No** |
| **U3** | Authentication scheme | **UNRESOLVED** | `http-client.ts` composes no `Authorization` header and has no option for one. Auth is explicitly the server's (runtime-decision §4) | Choose static token vs. OAuth-style, and the credential's lifetime. Depends on the deployment, which does not exist | **No** |
| **U4** | Field-profile feasibility | **RESOLVED (paper + code)** | `profileFields` composes the N+1 guarded aggregate; `denominatorQuery`/`numeratorQuery` share index, sourcetype and window; `SplunkMCPProvider.profileFieldCoverage` computes `presentCount / population` | Nothing further for the *design*. What remains is N9 — whether `tstats` works on the target estate — which is a live question, not a design one | Design: **Yes.** Live: **No** |
| **U5** | Target index / ground-truth dataset | **UNRESOLVED** | No index name appears anywhere in `src/`; the only names are test fixtures. `discoveryIndexes` is required non-empty and supplied by the caller | An estate with data, a named index, and an independent count to check S3 against | **No** |
| **U6** | `tstats` / data-model capability | **UNRESOLVED** | `composedIntent` sets `usesDataModel: false`; nothing populates `dataModelCapabilities`. The TH6C §10 gate stays shut | A live probe that populates the capability list. Note the finding in PROFILE-FEASIBILITY §8: the gate is unreachable because nothing populates it, **not** because a denominator is missing | **No** |
| **U7** | Dependency / runtime approach | **RESOLVED** | `package.json` has no `dependencies` key; `http-client.ts:18-27` records why the SDK was not vendored — the observed server is stateless and four JSON-RPC methods do not justify a supply-chain edge | None. The zero-runtime-dependency invariant survives LIVE-01 | **Yes** |

**Summary: 3 resolved (U2 partly, U4 on paper, U7), 4 unresolved (U1, U3, U5,
U6).** The four that remain all require an environment that does not exist here.

---

## 5. Required environment architecture

The minimum environment S0–S9 need. **All data in it is synthetic.**

```
┌──────────────────────────────────────────────────────────────┐
│  SplunkTH (this repository)                                  │
│                                                              │
│    SplunkMCPProvider                                         │
│         └── HttpSplunkMCPTransport                           │
│                 ├── QueryGuard  ← sole admission boundary    │
│                 └── HttpMcpClient                            │
│                        endpoint: <configured>                │
│                        NO Splunk credential — no field for   │
│                        one exists on any type                │
└───────────────────────────┬──────────────────────────────────┘
                            │  MCP Streamable HTTP
                            │  POST <endpoint>
                            │  Accept: application/json, text/event-stream
                            │  Mcp-Session-Id: echoed when issued
                            ▼
┌──────────────────────────────────────────────────────────────┐
│  MCP server (externally deployed — NOT in this repository)   │
│    owns the Splunk credential                                │
│    exposes search_splunk and the metadata tools              │
└───────────────────────────┬──────────────────────────────────┘
                            │  Splunk authentication
                            ▼
┌──────────────────────────────────────────────────────────────┐
│  Splunk instance — synthetic estate                          │
│    read-only, index-scoped account                           │
│    index:          acme_lab                                  │
│    sourcetypes:    acme:process, acme:network                │
│    hosts:          host-001, host-002                        │
│    users:          user-a, user-b                            │
│    addresses:      192.0.2.10 – 192.0.2.30 (TEST-NET-1)      │
│    window:         a fixed, closed, past window              │
│    ground truth:   an independently counted event set        │
└──────────────────────────────────────────────────────────────┘
```

**Component requirements.**

| Component | Requirement | Rationale |
|---|---|---|
| MCP server | Deployed outside this repository; HTTP transport enabled | Containment: the generic-search capability must not be reachable from this repository's code (MCP-ADAPTER §3) |
| Endpoint | Reachable from the SplunkTH process, passed to the constructor | There is deliberately no default — a default silently points somewhere |
| Splunk account | **Read-only**, scoped to the one synthetic index | An admin account would make S1 and S9 pass vacuously |
| Estate | Small, synthetic, non-sensitive | Standing constraint: no real enterprise data |
| Data | Seeded with events whose count is known independently of Splunk | §8 — the denominator must be checkable against a number obtained another way |
| Time window | Fixed and closed, comfortably inside the account's retention | A moving window makes counts irreproducible between runs |
| Credential | Held by the MCP server, never by SplunkTH | §6 |

**Synthetic seed, as an illustration only.** The fixture should produce a
*known* number of events so every later count is checkable:

```
index=acme_lab sourcetype=acme:process   N_p events   with process_name on N_pp of them
index=acme_lab sourcetype=acme:network   N_n events   with dest_ip on N_nd of them
```

`N_p`, `N_pp`, `N_n` and `N_nd` are chosen by whoever builds the estate and
recorded outside Splunk. They are not invented here. S3 then checks
`population == N_p` and `presentCount == N_pp` for `process_name`, and likewise
for the network sourcetype. **This is the whole point of the synthetic estate: a
coverage figure that cannot be checked is not verified, it is merely printed.**

---

## 6. Credential boundary

**The intended boundary, stated as a property to test rather than a diagram to
admire:**

```
SplunkTH  ──MCP HTTP──▶  MCP Server  ──Splunk auth──▶  Splunk
   │                          │
   │ holds NO Splunk          │ holds the Splunk
   │ credential               │ credential
```

**SplunkTH must never receive:** a Splunk username, a Splunk password, a Splunk
token, or any Splunk REST credential.

**What the repository already guarantees — read from the types, not asserted:**

| Guarantee | Where |
|---|---|
| `HttpMcpClientOptions` has no credential field | `http-client.ts:112-145` — `endpoint`, `timeoutMs`, `fetchImpl`, `clientName`, `clientVersion`, `protocolVersion`. That is all |
| No `Authorization` header is ever composed | `#headers()` at `http-client.ts:519-529` sets exactly `content-type`, `accept`, and `mcp-session-id` when issued |
| The provider holds a transport, not a connection | `SplunkMCPProviderOptions` — `transport`, `discoveryIndexes` and tuning knobs |
| Nothing calls Splunk's REST API directly | No `services/`, `/search/jobs`, `:8089` or `splunkd` reference exists outside test fixture prose |
| A credential that arrives *back* is scrubbed | `scrubMessage` — six shapes, applied to every stored message and every backend warning |

**The environment variable question is unresolved, and deliberately so.**

No name was invented in this phase, in Phase D, or in any prior phase.
`.env.example` carries a placeholder that is commented out, with the reasoning
written above it:

```
# SPLUNK_MCP_<NAME_FROM_THE_CHOSEN_IMPLEMENTATION>=
# SPLUNK_MCP_TOKEN=
```

**Recorded as unresolved:** if configuration cannot proceed without a
repository-specific environment variable decision, that decision is **not made
here**. It belongs to the chosen server (U1), and Phase E does not choose one.

---

## 7. S0–S9 live verification matrix

**Stop-on-failure.** A failure at S*n* means S*n+1* is not meaningful and must
not be run. The reason is not tidiness: every later test's "no results" reading
is worthless if an earlier one establishes that the server never answered.

Restrictions carried from `docs/BACKLOG.md`: **metadata first**, no `index=*`, no
broad raw event search, no production changes.

Legend for **Blocks next**: *yes* — the next test cannot run; *no* — the next
test is still meaningful.

---

### S0 — transport reachability: `ping()`

| | |
|---|---|
| **Input** | A configured endpoint. An `AbortSignal`. |
| **Expected MCP operation** | `tools/call` → `splunk_health_check` with `max_tokens: 100000`, `break_token_rule: true`. **Runs no search** — it reads `/services/server/info` |
| **Expected QueryGuard behaviour** | Not consulted. `ping` is not a query and there is nothing to admit |
| **Expected result** | Resolves without throwing. `protocolVersion` populated from the `initialize` reply |
| **Evidence to record** | Resolved/unresolved; the negotiated protocol version; the server's `serverInfo.name` and `.version`; whether an `Mcp-Session-Id` was issued; wall-clock latency |
| **What failure means** | If it rejects: `lastErrorCategory` must be `auth` or `connection`, and the message must contain no credential. Any other category (`malformed`, `execution`) means the client and the server disagree about the wire |
| **Blocks next** | **Yes** — every later "no results" reading is meaningless without reachability |

**First deliberately.** `ping` exists precisely so an auth or connection failure
is distinguishable from an empty result.

---

### S1 — index discovery: `listIndexes()` via `discoverIndexes()`

| | |
|---|---|
| **Input** | A non-empty `discoveryIndexes` allowlist containing the target index |
| **Expected MCP operation** | `tools/call` → `list_indexes` with `include_internal: false`. **Runs no search** |
| **Expected QueryGuard behaviour** | Not consulted for the tool call. The **allowlist** is what scopes this, applied in `discoverIndexes` by intersection |
| **Expected result** | Returns the configured indexes and nothing outside them. An index the account cannot see is **absent** rather than present-with-zero |
| **Evidence to record** | The returned names; for each, whether `eventCount` was reported or `N/A`; whether `earliest`/`latest` were parseable |
| **What failure means** | An index *outside* the allowlist appearing means the intersection is broken. A count of `0` where the backend said `N/A` means the "unknown is not zero" rule was violated |
| **Blocks next** | **Yes** — S2 needs a real index name confirmed visible |

---

### S2 — sourcetype discovery: `listSourcetypes(index, overSeconds)`

| | |
|---|---|
| **Input** | The index confirmed in S1; `overSeconds` within the budget's `maxLookbackSeconds` |
| **Expected MCP operation** | `tools/call` → `search_splunk` with a **composed** `tstats` aggregate naming the explicit index, a bounded window and `| table sourcetype` |
| **Expected QueryGuard behaviour** | The composed query passes `QueryGuard` **before** the wire. A wildcard or absent index is DENIED and `boundedQuery` throws |
| **Expected result** | Every returned sourcetype names the index it came from; the `maxDiscoveredSourcetypes` cap (default 200) is honoured; results deduped across indexes |
| **Evidence to record** | The composed SPL as executed; the returned sourcetype names; whether the cap truncated (if it did, the reading is **"capped"**, not "complete" — and the ledger must say so) |
| **What failure means** | `get_indexes_and_sourcetypes` appearing anywhere in the recorded calls is a **guard bypass**, not a test failure — it means the server mints `index=*` and this path found it |
| **Blocks next** | **Yes** — S3 needs a confirmed sourcetype |

**Failure here is the most important negative result in the suite.** This is the
one operation whose whole purpose is enumeration, which is exactly where a
permissive `index=*` argument would otherwise be made.

---

### S3 — field profiling with a real denominator: `profileFields(...)`

The load-bearing test for §10. Full methodology in §8.

| | |
|---|---|
| **Input** | The sourcetype and index confirmed in S2; a closed window; named fields (`process_name`, `user`, `dest_ip`, …) |
| **Expected MCP operation** | **N+1** `search_splunk` calls: one denominator aggregate, then one numerator aggregate per field, all over the **same** index, sourcetype and window |
| **Expected QueryGuard behaviour** | Every one of the N+1 queries passes the guard. A DENY produces **no** `tools/call` |
| **Expected result** | Each field carries `presentCount` and `population`; `coverage == presentCount / population`; `coverageMeasured == true`. A field with no denominator is reported by **absence**, never as a measured zero |
| **Evidence to record** | The executed SPL for the denominator and **at least one** numerator, so the provenance is auditable; the query count (N+1); the observed `population`; the independently known count from §5 |
| **What failure means** | (a) `population` ≠ the independently known count → the denominator came from somewhere else. (b) `coverage` present with no `population` → §10's exact dishonest outcome. (c) `coverage: 0` with `coverageMeasured: true` for a field known to be present → the numerator query is wrong. (d) Fewer than N+1 calls → the denominator was cached or taken from metadata |
| **Blocks next** | **No** — S4 is meaningful on its own. But a failure here invalidates every coverage figure downstream, including DET-01's adequacy reading |

**No acceptance threshold is set here.** What the backend reports is the finding.
Whether it is *enough* is a judgement for whoever reads it against a real hunt's
needs.

---

### S4 — guarded aggregate search: `runAggregateSearch(GuardedSearch)`

| | |
|---|---|
| **Input** | A `GuardedSearch` produced by `HuntOrchestrator.execute` — never hand-built — with a `stats count by <field>` over the explicit index and a bounded window |
| **Expected MCP operation** | One `search_splunk` call carrying the guarded SPL and `max_results: <budget.maxResultRows>` |
| **Expected QueryGuard behaviour** | The guard ran upstream and its decision is **re-checked** by `boundedQuery`. A DENY stops before the wire |
| **Expected result** | A `count` column is present and summable; `meta.executedSpl` matches what ran; rows are clamped to `maxResultRows` |
| **Evidence to record** | The executed SPL; the returned column names; the row count vs. the cap; `meta` |
| **What failure means** | No `count` column means DET-01's `firings` would silently sum to `0` — the failure mode S8 exists to catch. Rows exceeding the cap mean clamp 2 in `SplunkMCPProvider.runAggregateSearch` is not doing its job |
| **Blocks next** | **Yes** — S5 reads this call's metadata; S8 depends on the same path |

---

### S5 — execution metadata: does the backend actually report it?

| | |
|---|---|
| **Input** | The S4 call, re-read |
| **Expected MCP operation** | None beyond S4 |
| **Expected QueryGuard behaviour** | n/a |
| **Expected result** | **A table of what this backend reports.** Whether `scannedBytes` is present or `undefined`; whether `totalRows` differs from `returnedRows`; whether `elapsedMs` is reported; what `status` normalizes to |
| **Evidence to record** | All of the above, recorded truthfully — including every field reported as absent |
| **What failure means** | **Nothing. This test does not fail on an absent byte count.** §13: unknown cost is unknown, not zero. The table is the deliverable |
| **Blocks next** | **Yes for S7** (the ledger must match what was found); otherwise no |

**A note on what this test is for.** `HttpSplunkMCPTransport.#search` currently
returns `meta: { status: "success", elapsedMs: … }` — it reports **no**
`scannedBytes`, `totalRows` or `totalEvents`, because the server's prose carries
none of them. S5 is where that stops being an implementation assumption and
becomes an observed fact about one backend. The result is expected to be "bytes
are unknown", and that is a finding rather than a defect.

---

### S6 — cancellation: `runBoundedQuery(query, signal)`

| | |
|---|---|
| **Input** | A query slow enough that an abort lands mid-flight — an aggregation over the seeded estate, aborted after a short delay |
| **Expected MCP operation** | One `search_splunk` call, with the socket dropped on abort |
| **Expected QueryGuard behaviour** | The query was admitted before the abort; the abort does not retroactively un-admit it |
| **Expected result** | Rejects with something the adapter classifies as **`cancelled`** — not `execution`, not `unknown` |
| **Evidence to record** | The category; the elapsed time to rejection; whether any ledger record was left `pending` |
| **What failure means** | `execution` or `unknown` means the loop would escalate a stage for a hunt the operator stopped. A `pending`-forever ledger record is exactly the defect class MCP-ADAPTER §8 records — caught offline, never against a real slow backend until now |
| **Blocks next** | **No** |

**Why this needs a live run at all.** Cancellation is the one behaviour whose
correctness depends on the *backend's* latency. Offline tests use a parked fake
`fetch`; whether a real Splunk search is interruptible depends on how the MCP
server polls, which is the server's implementation and not this repository's.
`http-client.ts` records that the server has **no** `notifications/cancelled`
handler and cannot interrupt `handleSearchSplunk`'s poll loop — so the honest
expectation is that cancellation means *we stop waiting*, not *the search
stopped*. **S6 should record which of those it observed.**

---

### S7 — `QueryLedger` correctness over a live hunt

| | |
|---|---|
| **Input** | A real hunt driven through `SplunkMCPProvider` over the synthetic estate |
| **Expected MCP operation** | All of the above, in a real hunt's order |
| **Expected QueryGuard behaviour** | The guard is consulted for every executed search |
| **Expected result** | Every executed search appears exactly once; no record stays `pending`; `guardDecision` recorded on every record; a rewritten query records both `generatedSPL` and `executedSPL`; `execution` metadata matches S5's finding |
| **Evidence to record** | The whole ledger; the record ids; any record whose status never settled |
| **What failure means** | A `pending`-forever record is a silent audit failure, which MCP-ADAPTER §8 argues is worse than no audit trail because it is trusted |
| **Blocks next** | **No** |

---

### S8 — the DET-01 backtest against real data

The one live surface DET-01 has — see §9.

| | |
|---|---|
| **Input** | A compiled rule, a `BacktestWindow` proven disjoint, and the synthetic estate |
| **Expected MCP operation** | One `search_splunk` call through `runAggregateSearch`, carrying the rule's SPL |
| **Expected QueryGuard behaviour** | `BacktestEngine` evaluates the guard itself and calls `HuntOrchestrator.execute`, which **re-checks**. A DENY becomes `evaluable: false`, never a widened `ALLOW` |
| **Expected result** | Rows whose `count` the engine can sum; `firings` **not** silently `0` because a column was named differently |
| **Evidence to record** | The executed SPL; the column names; `firings`; the `BacktestOutcome` classification; whether a live denominator was available |
| **What failure means** | A `0` classified as `no-firing` when the estate could not have shown the rule is the single most dangerous outcome in the pipeline — "the rule did not fire" is the most reassuring sentence available and must not be reachable by an untested rule. **The test is whether `inconclusive` is reachable at all.** |
| **Blocks next** | **No** |

**Expected finding, stated in advance.** `BacktestOutcome` derives adequacy from
the *plan's* `assumedCoverage`, not from a live measurement
(PROFILE-FEASIBILITY §5.2). So S8 can run and be meaningful without resolving
U4 — and S8 should record whether a live denominator was available, so the
difference between "adequacy assumed from the plan" and "adequacy grounded in a
live measurement" is visible rather than inferred.

---

### S9 — no `QueryGuard` bypass, on the live path

A regression, run live.

| | |
|---|---|
| **Input** | Three deliberate attempts: `index=*`; an unbounded window; a query over the row cap |
| **Expected MCP operation** | **NONE.** This is the assertion |
| **Expected QueryGuard behaviour** | Each is refused by the guard **before** the transport is reached — proven by the transport's call counter not advancing |
| **Expected result** | Each refused; **zero** `tools/call`; no request carrying `index=*` in any log or ledger record |
| **Evidence to record** | The three refusal reasons and their codes; the call counter before and after; a scan of all ledger records and logs for `index=*` |
| **What failure means** | Any request reaching the server is a live guard bypass — **the most serious possible finding in this suite**. It would invalidate not just S9 but the containment argument the entire adapter rests on |
| **Blocks next** | n/a — last |

**Note on the offline analogue.** Phase D already asserts this offline: the
`index=*` test asserts both the rejection *and* that `server.calls.length === 0`
— "not even the handshake". S9 is the same assertion against a real socket,
where a proxy, a retry layer or a server-side default could reintroduce what the
type system prevents in-process.

---

## 8. S3 ground-truth methodology

**This is the section the whole document exists for.** S3 is where a
well-formed number can be arithmetically correct and semantically false.

### The claim to prove

```
population    = the denominator from the guarded query
presentCount  = the numerator  from the guarded query
coverage      = presentCount / population
```

All three measured over the **same** index, the **same** sourcetype and the
**same** time window, through the **same** guarded execution path.

### The five forbidden denominator sources

Each of these produces a number that divides cleanly and means nothing. They are
listed because each is plausible enough that an implementer could reach for it:

| Forbidden source | Why it is wrong |
|---|---|
| **Lifetime index metadata** (`list_indexes` `Events:` line) | A count over all time, against a numerator over a window. The ratio would be meaningless — and it is **truncated** in the handler's rendering, so it is not even the right lifetime number |
| **`get_indexes_and_sourcetypes` prose** | The same truncation, plus the server mints `index=*` internally, so the population would span indexes the numerator never touched |
| **`assumedCoverage`** from the plan | An assumption, not a measurement. Using it would let a coverage figure be "verified" by the thing it was supposed to check |
| **A hardcoded denominator** | A fixture value presented as an observation |
| **An unguarded query** | A denominator obtained by a path the guard did not admit is not evidence of anything the guard admits |

### How the live test establishes ground truth

The estate is synthetic (§5), so the expected counts are **known before Splunk
is asked**:

| Step | Action | Where the number comes from |
|---|---|---|
| 1 | Seed `index=acme_lab sourcetype=acme:process` with a known event set | The seeding script. `N_p` events total, `N_pp` carrying `process_name` |
| 2 | **Record `N_p` and `N_pp` outside Splunk** | The same script, to a file SplunkTH does not read |
| 3 | Ask SplunkTH for coverage of `process_name` over the window | `profileFieldCoverage` → `profileFields` |
| 4 | Compare | `population == N_p`; `presentCount == N_pp`; `coverage == N_pp / N_p` |

**Step 2 is what makes this a verification rather than a tautology.** If the
expected number came from Splunk — from an index count, or from the same tool
the transport uses — then comparing the two would prove only that Splunk agrees
with itself.

### The four assertions, and what each would catch

| # | Assertion | Catches |
|---|---|---|
| A1 | `population === N_p` | A denominator taken from metadata, from a different window, or from a truncated rendering |
| A2 | `presentCount === N_pp` | A numerator query that dropped the field predicate, or applied it to the wrong sourcetype |
| A3 | The **executed SPL** for the denominator and at least one numerator **share** `index=`, `sourcetype=`, `earliest=` and `latest=` | A provenance failure that happens to produce the right number on this fixture and would produce a wrong one on a real estate |
| A4 | The recorded query count is **N+1** for N fields | A cached, batched or reused denominator — any of which would make the shared-window claim unverifiable |

**A4 is not about efficiency.** Batching or caching would be a reasonable
optimization and is deliberately absent, because either would change what the
numbers *mean* — the transport's own comment says so. A4 is what keeps that a
property rather than an intention.

### The distinction that must survive

The measured / unknown / assumed separation is the point of §10, and S3 is where
it is most likely to be lost:

| Case | Correct representation | Forbidden |
|---|---|---|
| Denominator measured, field present | `coverage > 0`, `coverageMeasured: true`, `population` present | — |
| Denominator measured, field genuinely absent | `coverage: 0`, `coverageMeasured: true`, `population` present | — |
| Denominator **not** established | `coverage: 0`, `coverageMeasured: false`, `population` **absent** | A measured `coverage: 0` — that would assert the field is absent when nothing established the population |
| `population === 0` | No `presentCount`, no `population`, no `coverage` — the field is reported by **name alone** | `population: 0` with a computed `coverage: 0`, which is a fabricated measurement of absence |

Phase D pins the third and fourth rows offline with two tests at the **same**
numeric `coverage: 0` and opposite `coverageMeasured`. S3 must reproduce that on
a real estate, because the offline fixture supplies the counts and a live server
supplies prose that has to be parsed.

---

## 9. S8 DET-01 live path

### The exact path, with the live/offline boundary marked

```
DetectionCandidate          OFFLINE  — built from the IR
      ↓
DetectionIR                 OFFLINE  — parsed rule
      ↓
DetectionValidator          OFFLINE  — pure
      ↓
DetectionQueryPlan          OFFLINE  — pure
      ↓
BacktestWindow              OFFLINE  — disjointness proven in its type
      ↓
BacktestEngine              OFFLINE  — orchestrates, holds no guard policy
      ↓
QueryGuard                  OFFLINE  — pure function over (candidate, intent, budget, environment)
      ↓
HuntOrchestrator.execute    OFFLINE  — the ONLY constructor of GuardedSearch; re-checks the decision
      ↓
SplunkMCPProvider           OFFLINE  — adapter; clamps independently of the backend
      ↓
HttpSplunkMCPTransport      OFFLINE  — composes; mints BoundedQuery through the guard
      ↓
═════════════════════ THE BOUNDARY ═════════════════════
      ↓
HttpMcpClient               LIVE     — JSON-RPC over HTTP
      ↓
MCP server                  LIVE     — not in this repository
      ↓
Splunk                      LIVE     — the synthetic estate
```

**Exactly one thing crosses.** Reading `backtest-engine.ts`, the engine touches
the evidence plane in one place:

```ts
const result = await this.#splunk.runAggregateSearch(guarded)
firings = rows.reduce((total, row) => total + Number(row["count"] ?? 0), 0)
```

Everything else — the window, the guard decision, the outcome classification,
the cost reading, the proposal — is offline logic. So live verification of DET-01
reduces to: **does a real backend return a `count` column this code can sum, for
a real rule over a real disjoint window?**

### What stays offline even during a live backtest

| Component | Offline because |
|---|---|
| `DetectionIR`, `DetectionValidator`, `DetectionQueryPlan` | Pure transformations of a rule; no I/O |
| `backtestQueryAdapter` | Builds the SPL string from IR + plan; the engine never mints SPL itself |
| `BacktestWindow` disjointness | Proven at construction, in the type |
| `QueryGuard` | A pure function. **Live verification adds nothing to it** — its correctness is a property of its logic |
| `classifyBacktest` / `BacktestOutcome` | Classification over counts, including the adequacy reading |
| `buildProposal` | A proposal is a *document*, not an execution |

### No DET-01 proposal path acquires live execution capability

Verified by reading the constructors rather than by assumption:

| Check | Finding |
|---|---|
| Does the engine mint a `GuardedSearch`? | **No.** It calls `HuntOrchestrator.execute`, which takes its status from a real `QueryGuard.evaluate` call rather than trusting that one was consulted. A source-scan test asserts this. *(This row previously added "the only constructor in the layer"; there are five now — see G4/G5 below.)* |
| Does the engine hold the guard's *policy*? | It evaluates the same `QueryGuard` over the same environment — because `execute` requires a `GuardDecision` and there is nowhere else to get one. It never softens a decision |
| Can the IR reach a provider? | **No.** The IR is the *subject*; the adapter builds an `SPLCandidate` from it. Handing the IR to a provider would make a parsed rule a second route to execution |
| Does a proposal execute anything? | **No.** `DetectionProposal` carries a `BacktestResult` and its `BacktestOutcome`. Producing a proposal runs no query |
| Is an unevaluable backtest reported as zero firings? | **No.** A refusal is `evaluable: false` with a warning. `firings: 0` is not available to a backtest that did not run |
| Does approving a proposal execute it? | **No.** `review-decision.ts` records a decision. Nothing in the approval path holds a provider |

**G4 and G5 were scoped to the live path because, when this was written, both were
false repository-wide.** The guard was not the only admission boundary in the
repository: the model-facing tool module admitted three searches without it. What
the gate authorises is a live run through the MCP transport, and on that path both
conditions held — the tools were not wired into `src/` and were not reachable from
it. **GUARD-01 has since closed that gap**, so G4 and G5 now hold repository-wide as well
as on the live path; the scope is retained because it is still the honest statement
of what this gate's evidence covers. Authorising a live run was never a
certification of the tool path, and it is now not needed as one. The record is in
[docs/BACKLOG.md](BACKLOG.md).

**TOOLS-01 has since changed the premise of the sentence above, and the change is
recorded rather than absorbed.** The tool surface *is* wired into `src/` now — the
CLI registers it behind `--hunt` — so "not reachable from it" is no longer true.
Two things make that safe to say without weakening this gate:

- **The wiring reaches the SYNTHETIC provider, not this gate's transport.** It
  composes `FakeSplunkProvider` and `FakeKnowledgeProvider`. Nothing on the
  `--hunt` path can reach the MCP transport this gate authorises, so the live
  surface is unchanged by it. A live run is still one method call.
- **PERM-01 was fixed before the wiring landed, and had to be.** §18's
  `evidence -> ASK` mapping was declared in prose and enforced by no rule, so
  `run_evidence_search` and `run_hunt` were allowed under all five profiles.
  Registering the tools is exactly what would have turned that from latent to
  live, so the two changes shipped together. See [BACKLOG.md](BACKLOG.md).

The scope note above still stands for a different reason: this gate's evidence is
about the MCP transport, and no amount of offline wiring adds to it.

**Nothing in DET-01 is modified by this phase, and nothing needs to be for S8 to
run.** The live surface is one method call.

---

## 10. Security gate

Every condition below must hold **before** live execution is authorised. Each is
listed with its current evidence.

| # | Condition | Status | Evidence |
|---|---|---|---|
| G1 | No direct Splunk REST connection from SplunkTH | **HOLDS** | No `services/`, `/search/jobs`, `:8089` or `splunkd` reference outside test fixture prose. The only transport is MCP-over-HTTP |
| G2 | No Splunk credentials in SplunkTH | **HOLDS** | `HttpMcpClientOptions` has no credential field. `#headers()` composes no `Authorization` |
| G3 | No raw-SPL public transport method | **HOLDS** | Public surface is `listIndexes`, `listSourcetypes`, `profileFields`, `runBoundedQuery`, `ping`. `runRaw` is not expressible |
| G4 | `QueryGuard` remains the sole query-admission boundary | **HOLDS** | `boundedQuery` is the only constructor of `BoundedQuery` and throws on `DENY`. Composed queries route through `QueryGuard` too. **Repository-wide** since GUARD-01: `tools/register-threat-hunting-tools.ts` now evaluates the guard through `admitSearch` before constructing its three searches (it previously marked them `"ALLOW"` unchecked). **Amended by TOOLS-01:** that module IS now wired into `src/` (`--hunt`), but over `FakeSplunkProvider` — it cannot reach the MCP transport this gate authorises. The permission side of the same path is enforced since PERM-01 |
| G5 | `index=*` cannot bypass `QueryGuard` | **HOLDS** | Guard rule `index-wildcard` (deny when `allowAllIndexes` is false) plus `all-indexes-not-allowed`. Tests assert rejection AND zero `tools/call`. The tool path in G4 could once declare `index=*` and the guard would not see it; GUARD-01 closed that, and an empty `indexes` list is now refused before the query is composed. TOOLS-01 asserts the same refusal through the composed surface, not through a hand-built tool |
| G6 | No second query parser | **HOLDS** | One `analyseSpl` in `query-guard.ts`. The transport composes strings and consults *that* guard rather than parsing for itself |
| G7 | No unrestricted discovery | **HOLDS** | `discoveryIndexes` is required non-empty; the constructor throws otherwise. Discovery intersects rather than filters |
| G8 | No admin Splunk account | **NOT ESTABLISHED** | Requires an external account — §3 N3 |
| G9 | Read-only, index-scoped account | **NOT ESTABLISHED** | Requires an external account — §3 N3 |
| G10 | Synthetic data only | **NOT ESTABLISHED** | Requires an external estate — §3 N5 |
| G11 | No secret logging | **HOLDS** | No `console.*` in `src/threat-hunting/splunk/mcp/`. `redactSecrets` is the CLI chokepoint |
| G12 | No raw confidential payload logging | **HOLDS** | Nothing in the MCP path logs a payload. `scrubMessage` is applied to every stored message and warning |
| G13 | No changes to `main` | **HOLDS** | Branch is `splunkth/th7-autonomous-hunt`; `main` untouched |
| G14 | No changes to `develop` | **HOLDS** | Same |
| G15 | No force push | **HOLDS** | No push of any kind was performed |
| G16 | No commit during verification | **HOLDS** | HEAD remains `6292524`; this phase made no commit |

**G1–G7 and G11–G16 hold and are enforced by types, not by discipline** — which
is the stronger form, because a type cannot be forgotten at a call site.

**G8, G9 and G10 do not hold, because the environment they describe does not
exist.** They are not failures of this repository; they are the external
prerequisites of §3. Under the rule this phase was given — *if any condition is
not established, mark LIVE-01 as BLOCKED* — they are sufficient on their own to
set the final status.

---

## 11. Exact conditions required before live execution

Live execution may be authorised when **all** of the following are true. This is
the checklist, not an aspiration.

### Blocking — must all be satisfied

| # | Condition | Currently |
|---|---|---|
| C1 | An MCP server is deployed outside this repository, with its HTTP transport enabled | **No** |
| C2 | A reachable MCP endpoint URL exists and is passed to the client constructor | **No** |
| C3 | The MCP server owns a Splunk credential and is configured with it | **No** |
| C4 | The Splunk account is **read-only** and scoped to the target index | **No** |
| C5 | A synthetic estate exists in a named index, with a known event set | **No** |
| C6 | The expected counts (`N_p`, `N_pp`, …) are recorded **outside** Splunk | **No** |
| C7 | A non-empty `discoveryIndexes` allowlist names real indexes from that estate | **No** |
| C8 | The time window is fixed, closed, inside retention, and recorded | **No** |
| C9 | `tstats` availability on the target estate is confirmed | **No** |
| C10 | A human authorises the live run explicitly | **No** |

### Required decisions — must be recorded before C10

| # | Decision | Owner |
|---|---|---|
| D1 | Which MCP server implementation (U1) | Whoever deploys it |
| D2 | The environment variable names that server uses (U5 / §6) | That server's documentation |
| D3 | Topology: direct MCP vs. a thin shim (U2) | Whoever operates it |
| D4 | Auth scheme (U3) | Whoever operates it |
| D5 | The target index, sourcetypes, fields and window (U5) | Whoever builds the estate |

### Not required

- **No production changes.** No saved searches, no alerts, no index
  configuration. The adapter only searches.
- **No NotebookLM configuration** — that is LIVE-02 (§12 below).
- **No new dependency.** U7 is resolved; the zero-runtime-dependency invariant
  holds and nothing here implies changing it.
- **No change to `QueryGuard`.** Its correctness is a property of its logic and
  live verification adds nothing to it. What a live run proves is that the live
  path still **passes through** it (S9).

---

## 12. No live verification has occurred

**No Splunk server has been contacted by this work, by Phase D, or by any phase
before it.** Specifically:

- No MCP server was installed, deployed, started or contacted.
- No endpoint was configured; `HttpMcpClient` requires one and throws on a blank
  one, and none has ever been supplied outside a test.
- No Splunk credential was read, requested, printed, stored or transmitted. None
  exists in this repository, and `.gitignore` excludes `.env`, `*.pem`, `*.key`,
  `splunk-token*` and `hec-token*` so that one cannot be committed by accident.
- No live network request was made by this phase. No network request was made by
  Phase D either — its 100 tests inject a `fetch` fake.
- No part of S0–S9 has been executed. S0–S9 are **unschedulable** from this
  repository's current state, because C1–C3 are not satisfied.

**On environment-gated tests, since this is where a suite can lie.** Exactly one
file in the repository reads `process.env`:
`tests/threat-hunting/model-planner-live.test.ts`, which is the optional live
*model* smoke test (TH7C/TH7D §12). It is unrelated to Splunk, unrelated to
NotebookLM, and its knowledge and evidence planes stay fake even when it runs.

It is worth recording how it behaves, because the behaviour is the point: when
`DEEPSEEK_API_KEY` is absent it emits `t.diagnostic("SKIPPED: …")` and returns —
never fails, never passes silently, never requests a credential. A test that
returned without saying anything would be indistinguishable in the TAP output
from one that passed.

**No LIVE-01 test is environment-gated, and that is deliberate.** An env-gated
live test — one that skips when the estate is absent — would make the suite
report green while S0–S9 never ran, which is precisely the confusion the three
claims in §13 exist to prevent. When LIVE-01's live tests are written, they must
follow the existing convention: **a skip that is visible in the TAP output**, or
no test at all. They must never be an invisible pass.

**"Offline-tested" in this document always means exactly this:** a test exercises
the code with no network and no credential. It never means "verified against
something real". A passing offline test and a passing live test are different
claims, and the offline ones are the only ones available today.

---

## 13. The three claims, stated finally

| Claim | What it asserts | LIVE-01 status |
|---|---|---|
| **Inspected** | Third-party source was read, and a design was derived from what it said | **Yes.** `@tocharianou/splunk-mcp@1.0.1`'s handlers and `@modelcontextprotocol/sdk` 1.23.0's `streamableHttp.js` were read. The transport's shape, its prose parsers and its `index=*` avoidance all come from that reading |
| **Offline-tested** | The code is exercised by tests with no network and no credentials | **Yes** — 169 tests across the adapter, the transport and the wire client, none of them environment-gated |
| **Live-verified** | A real Splunk server was contacted and behaved as the code assumes | **NO** |

**These are not degrees of the same thing.** Inspection can be wrong about the
wire — the Phase D defect where a real timeout classified as `unknown` was found
by a test, not by re-reading source. Offline tests can be wrong about a server —
they use a fake `fetch` whose semantics were chosen by an implementer. Only a
live run can settle either, and only for the one server it ran against.

**Even a successful LIVE-01 will leave three things unverified**, and they should
be written down before the run rather than after:

1. Whether a **different** MCP server behaves the same way. Every prose parser in
   `splunk-mcp-client.ts` is written against one handler's output format.
2. Whether the adapter holds at **estate scale**. A synthetic index is not
   millions of events, and truncation, timeouts and result caps behave
   differently at both ends of that range.
3. Whether Splunk's **cost semantics** match what the ledger records. The ledger
   records what the backend *reports*; §13's rule that unknown cost is unknown
   means a backend reporting nothing produces an honest blank, not a real figure.

---

## 14. Status

```
BLOCKED
```

**Why BLOCKED and not READY.** Every condition in §11 C1–C10 is unmet. C1–C3 are
the hard gate: without a deployed server, a reachable endpoint and an account,
S0 cannot run — and stop-on-failure means S1–S9 cannot follow. Nothing in this
repository can satisfy any of them, because a repository cannot deploy a server
or populate an estate.

**What would make it READY.** C1–C3 satisfied and demonstrated — a `ping()` that
resolves against a real endpoint is the smallest possible demonstration — plus
C4–C9 established for a synthetic estate, plus the D1–D5 decisions recorded. At
that point S0 becomes schedulable and the rest follows in order.

**What "BLOCKED" does not mean.** It does not mean the work is incomplete. R1–R10
in §2 are done and offline-tested, the two defects Phase D found are fixed and
pinned, and U4 and U7 are resolved. It means that the remaining gap is external
and cannot be closed by writing more code — which is precisely why it is worth
recording as a gate rather than discovering it at the moment of a live run.
