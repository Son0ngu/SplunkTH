# The Splunk MCP evidence adapter

TH6A replaces `FakeSplunkProvider` with a live `SplunkMCPProvider` behind the
**same** `SplunkProvider` interface. Nothing above the provider changed.

This document states what was built, what it was tested against, and — the part
that matters most — **what has not been verified**.

---

## 1. Status: implemented / offline-tested / live-verified

§27 requires these three to be distinguishable. They are not synonyms.

| Claim | Status |
|---|---|
| Adapter implemented | **Yes** |
| Contract-tested against a scripted transport | **Yes** — 40 tests, no network |
| Driven through the real hunt loop | **Yes** — 29 tests, no network |
| **Concrete transport implemented** (LIVE-01 Phase D) | **Yes** — see §11 |
| **Transport tested over an injected `fetch`** | **Yes** — 103 tests, no network |
| **Verified against a live Splunk server** | **Yes for the supervised hunt surface, against BOTSv1.** `discoverIndexes`, `discoverSourcetypes`, `profileFields`, `runAggregateSearch` and `runEvidenceSearch`, plus the time contract, have run live. `estimateSearch`, `lookupDetection` and transport `ping` remain outside this claim. |

**The supervised hunt search path is live-verified; the remaining methods are
named rather than implied.** `scripts/live-splunk-smoke.ts` is opt-in (it prints `SKIPPED` and exits 0
when `SPLUNK_MCP_ENDPOINT` is unset, because a lab that is not running is not a
test failure) and it passed every check against a live BOTSv1 estate: the extent
survives `list_indexes` → `discoverIndexes`, `discoverSourcetypes("botsv1")`
returns 15 sourcetypes with counts, a seven-day window returns rows and **reports
the window it was asked for**, and the ground-truth hour returns **exactly
35,540**. Running it is what found defects D9 and D10, neither of which the
offline suite could see. Everything below that is *not* in that list is still
described rather than observed.

**What is live-verified is the search path and nothing more, and the rest is still
described rather than observed.** No MCP server binary, SDK, `.mcp.json` or
`SPLUNK_*` configuration lives in this repository: the lab is a separate box,
reached over an SSH tunnel, and the Splunk credential belongs to the MCP server —
this client is told an endpoint and nothing else, which is the whole point of the
split. Every response in every *test* is scripted or served by an injected
`fetch`, so the tests show the adapter is **correct against a described MCP
server**; `scripts/live-splunk-smoke.ts` is what observed a real one, and it
covers discovery, aggregates and the time contract only. §24's smoke test remains
skipped by default. On 2026-11-11, `scripts/live-bots-supervised.ts` additionally
drove the production browser API with a real DeepSeek planner through field
profiling, three aggregate searches and three approval-gated evidence searches.

The last two rows were added by LIVE-01 Phase D. They change what "described"
means — see §11 — but they do not move the last row, which is the one that
matters.

---

## 2. What the MCP inspection found (§21)

§21 says to inspect the actual tool schemas before coding, and not to assume
method names. The finding is the reason the whole design looks the way it does:

**Every plausible Splunk MCP surface exposes one generic search tool taking raw
SPL.**

```
search_splunk(search_query: string, earliest_time?, latest_time?, max_results?)
```

None exposes "profile this sourcetype's fields" or "run this aggregate" as a
distinct bounded operation. So an adapter built naively against the wire would
hold a capability equivalent to `search(spl)` — exactly what §2 forbids:

> Do NOT add a model-facing capability equivalent to `splunk_search(spl)`,
> `run_spl(spl)`, `execute_any_query(spl)`.

### The design conclusion

The MCP transport is injected as a **narrow interface named after the bounded
operation**, never after the MCP tool:

```ts
export interface SplunkMCPTransport {
  readonly serverId: string
  listIndexes(): Promise<readonly RawIndex[]>
  listSourcetypes(index: string, window: SearchWindow): Promise<readonly RawSourcetype[]>
  profileFields(index, sourcetype, window, fields): Promise<readonly RawFieldProfile[]>
  runBoundedQuery(query: BoundedQuery, signal?: AbortSignal): Promise<unknown>
  ping(signal?: AbortSignal): Promise<void>
}
```

`runRaw(spl)` is then **not expressible**: no method accepts arbitrary SPL as
its subject. Not undocumented, not guarded at runtime — absent from the type.

### Mapping: MCP tool → `SplunkProvider` method

| `SplunkProvider` method (§7–§12) | How the adapter serves it |
|---|---|
| `discoverIndexes()` | `listIndexes()`, filtered through the configured `discoveryIndexes` allowlist |
| `discoverSourcetypes()` | `listSourcetypes(index, window)` per allowed index, deduped |
| `profileFields(index, sourcetype)` | `profileFields(...)`; coverage computed from a real denominator |
| `runAggregateSearch(GuardedSearch)` | compiled SPL → `runBoundedQuery(BoundedQuery)` |
| `runEvidenceSearch(GuardedSearch)` | same, only under `allowRawEvidence` + the event cap |

The public `SplunkProvider` interface was **not widened** to mirror MCP. Where
the adapter needs more than the interface exposes — the coverage denominator —
it adds a *separate* `profileFieldCoverage()` rather than changing the contract.

### The time a search runs over, and where it is stated

TW-01 replaced the `overSeconds: number` in these signatures with a resolved
`SearchWindow`. The number could not be checked: it became `earliest=-<n>s
latest=now` in the SPL, which Splunk resolves against **its own** clock, so a
provider pointed at an estate whose data is not adjacent to wall-clock now searched
an empty period and returned zero rows for a reason that had nothing to do with the
question. Every composed query now renders an **absolute epoch pair** from one
resolved window — `renderWindow(window)` — and `latest=now` no longer appears in any
generated SPL.

Three measured facts govern this, all established against a live server and all
recorded in [QUERY-PIPELINE.md](QUERY-PIPELINE.md), *The time contract*:

- **An in-SPL time term WINS over the `search_splunk` job parameter.** A query
  carrying `earliest=… latest=…` returned 35 540 rows with and without a conflicting
  `earliest_time: "-24h"` job parameter — identical both times.
- **Job parameters accept epoch, and only epoch.** ISO and `MM/DD/YYYY:HH:MM:SS`
  are rejected there. So `#search` sends epoch, and it does so **for the case where
  the SPL carries no bound at all** — a foreign caller's `BoundedQuery`. That is a
  real case, and it is not the fix; the in-SPL term is, and saying otherwise would
  leave a future reader believing the transport is what bounds a search.
- **The `Time:` line the server echoes is the job parameter, not the executed
  window.** It printed `-24h → now` while the query was genuinely scanning August
  2016. It is never treated as evidence of what ran.
- **`output_fields` MUST NOT BE SENT, and this one cost a defect (D9).** The
  handler turns it into Splunk's `f=` parameter, and `f=` returns result objects
  with **no keys at all** as soon as it names a field the row does not have. The
  transport used to send a fixed four-field list, while every composed query
  projects a single column — so every field-reading search returned the right row
  *count* and no row *content*, and `discoverSourcetypes` read that as an empty
  index. Measured by holding the query fixed and varying only the list: omitted →
  15 rows printed; `["sourcetype"]` → 15 rows printed; `["sourcetype","host"]` →
  15 rows, all empty; `["host"]` → 15 rows, all empty. A repaired list would have
  to guess each query's projection from its SPL, and a guess that fails this way
  fails *silently*, so the argument is not sent at all.
- **The server abandons a search job after 60 seconds** (`search.js`: 60 polls at
  1 s) and no client setting moves that wall. A seven-day raw-event aggregate over
  BOTSv1's 33,413,777 events does not finish inside it — measured twice. So a
  seven-day *width* is legal while a seven-day *raw scan* is not affordable on
  this estate, and the ceiling bounds only the former. The failure is loud:
  `search-failed`, recorded by the caller and never read as `no-data`. This is also
  why the transport's request timeout is **10 minutes** and not 30 seconds: a
  client clock *below* the server's wall fires first and replaces the server's
  explanation with a client-side one — measured, the first live smoke run reported
  "the MCP call timed out after 30000ms without a response" while Splunk was still
  working. Raising it changes no search's duration, because nothing on this side
  moves a wall the server imposes; what it changes is *whose* diagnosis a caller
  reads when a search cannot finish.
- **The transport runs at most `budget.maxConcurrentSearches` searches at once.**
  That field stated a limit and was read by nobody: the guard's only use of it was
  a `< 1` sanity refusal, which counts nothing, so it was `1` at every call site
  and meant nothing. A ceiling on concurrency cannot be enforced by `QueryGuard`,
  which is shown one query at a time and has no view of what is in flight; it is
  enforced by the transport, the only component that issues searches. Not
  decorative: `SplunkMCPProvider.discoverSourcetypes()` fans out one search per
  allowlist member, and the profiling pass fans out one `profileFields` call per
  discovered sourcetype — fifteen concurrent jobs on BOTSv1, against a box with
  4 vCPU. The default hunt budget now states `2`, and the transport obeys it.

Consequently `meta.status` is no longer hard-coded `"success"` — that made
`search-failed` unrepresentable at this layer. `SearchResultMeta.outcome` carries
`complete`, `no-data`, `partial`, `search-failed`, `insufficient-environment` or
`unknown`, and a caller that catches a throw records the outcome instead of letting
an empty row set read as an estate with no events.

---

## 3. The boundary a refused query cannot cross (§4, §23)

§4 requires the runtime path `QueryIntent → QueryPlanner → SPLOptimizer →
QueryGuard → SplunkMCPProvider`, with **proof** that a search passed the guard —
"do not rely only on calling convention."

There are two chained type-level proofs, neither of which a caller can forge by
accident:

1. **`GuardedSearch`** (in `splunk-provider.ts`) has one constructor,
   `guardedSearch(spl, budget, guardStatus, window)`. `runAggregateSearch` and
   `runEvidenceSearch` accept nothing else.
2. **`BoundedQuery`** (in `mcp/transport.ts`) likewise. Its sole constructor
   `boundedQuery(spl, bounds, decision, intentId)` throws on `DENY` *and* on
   empty SPL, and it is the only way to produce the type `runBoundedQuery`
   accepts. `bounds.window` is the resolved `SearchWindow`, so the interval the
   query runs over travels with the proof rather than being re-derived from the
   text at the wire.

Both throw on `DENY`, so **a query the guard refused cannot be carried to the
wire** — `"DENY"` is not a member of either `guardStatus` union, and the
constructors reject it even where a caller has one in hand.

**What these proofs do not establish, stated because this section previously
claimed they established more.** It said "an unguarded execution is a **compile
error**" and that `HuntOrchestrator.execute()` is "the only constructor of a
`GuardedSearch` in the layer", re-checking `decision.status` "rather than trusting
a caller's claim that the guard was consulted." Neither holds:

- **Five call sites construct a `GuardedSearch` now**, not one. All five take the
  status from a real `QueryGuard.evaluate` call — `tools/register-threat-hunting-tools.ts`
  was the exception, at three sites passing the literal `"ALLOW"`, until **GUARD-01**
  routed it through `admitSearch`.
- **`guardedSearch` does not re-check anything.** It is
  `return { spl, budget, guardStatus }` — a record, not a verification. The type
  prevents *expressing a refusal*; it cannot prevent *asserting an approval*, and
  asserting one compiles. GUARD-01 fixed the three sites that asserted one; the
  type-level weakness it exposed is unchanged.
- So the property that holds is narrower and still worth having: **no refused
  query can reach the wire.** The stronger property — that no unguarded query can
  either — is now true of every call site in the repository, but by test and review
  at each site rather than by the compiler.

The `BoundedQuery` half was never affected, because the transport's own composed
queries route through `QueryGuard` before `boundedQuery` is called. The gap was on
the model-facing tool path; it is recorded as **GUARD-01** in
[docs/BACKLOG.md](../BACKLOG.md).

The regression tests for this live in `tests/threat-hunting/splunk-mcp-adapter.test.ts`:

- `has no runRaw / search / executeAnyQuery method` — structural, over
  `Object.getOwnPropertyNames`
- `exposes exactly the bounded contract, and nothing more` — an allowlist of
  every permitted member, so a *new* method fails the test
- `refuses to mint a query from a DENIED guard decision`
- `cannot be handed an unguarded search through the GuardedSearch path` — forges
  `guardStatus: "DENY" as unknown as "ALLOW"` to prove the cast does not save it
- `no MCP wire type escapes the adapter module` — asserts no `sid` or job
  identifier appears in serialized output

---

## 4. Metadata before evidence (§6)

Discovery is deliberately ordered metadata-only first:

```
discoverIndexes → discoverSourcetypes → profileFields → aggregates → evidence
```

A hunt never begins with raw-event retrieval. `discoveryIndexes` is **required
and non-empty**: an empty default would make discovery silently return nothing,
which reads as *"this estate has no indexes"* rather than *"you did not
configure this"* — the confusion §10 exists to prevent. The constructor throws.

`discoverSourcetypes("*")` is refused outright. No query carries `index=*`
unless `QueryBudget.allowAllIndexes` explicitly permits it, and the tests assert
that no `index=*` SPL ever reaches the transport under the default budget.

### Coverage means something explicit (§9, §10)

§10 forbids reporting `98% coverage` without knowing the population. So coverage
is never a bare number:

```ts
export interface FieldCoverageDetail {
  field: string
  coverage: number            // presentCount / population
  presentCount?: number       // the numerator, when the backend gave one
  population?: number         // the denominator — the point of the exercise
  coverageMeasured: boolean   // did a real denominator produce this?
  overSeconds: number         // the window it was measured over
}
```

When the backend supplies neither count, the field is reported with
`coverage: 0` **and** `coverageMeasured: false`, which says "not measured" —
never a fabricated fraction, and never a smooth zero that reads as a real
measurement.

---

## 5. Cost telemetry: unknown is not zero (§13)

§13: *"Do NOT invent byte-scan estimates when unavailable. Represent unknown
cost as unknown."*

Every execution-metadata field is optional, and **absent means UNKNOWN**:

```ts
execution?: {
  scannedBytes?: number   // only when the backend reported it
  totalRows?: number
  backendStatus?: "success" | "partial" | "failed" | "unknown"
  warnings?: readonly string[]
}
```

A backend that does not report bytes scanned leaves `scannedBytes` out entirely.
`QueryLedger.totalScannedBytes()` therefore cannot silently count an unmeasured
query as free — which matters, because "0 bytes scanned" and "not measured" are
two different statements to an investigator, and only one of them is true.

The distinction is asserted in `leaves scannedBytes absent when the backend did
not report it`.

---

## 6. The ledgers (§14, §15, §27)

### QueryLedger

Every attempt produces a record carrying the query id, hypothesis id, intent,
generated SPL, guard decision, execution status, timing, result summary, cost
metadata where available, and a timestamp.

**A failed MCP call still leaves an auditable record.** Execution is wrapped, so
`error` and `cancelled` are recorded with the adapter's normalized category:

| state | meaning |
|---|---|
| `not-run` | the guard refused it; nothing was attempted |
| `pending` | announced, execution outcome not yet known |
| `ok` | executed and returned |
| `error` | executed and failed — carries `failure.category` |
| `rewritten` | the guard narrowed the SPL; `executedSPL` differs |
| `cancelled` | stopped (§17) — neither success nor failure |

`pending` exists because the record is appended when the **guard** decides, and
the outcome is not known until later. A record that claimed `ok` at announcement
would already be wrong if the search then failed. This was a real defect found
during integration, not a hypothetical: see §8 below.

The ledger is **append-only**, with exactly one exception — `complete()` finishes
an announced attempt. The exception is principled: evidence must not be editable
after the fact, but a query record is a log of an *attempt* whose outcome is
unknown at announcement. The patch is restricted to execution fields, and a
second `complete()` is a no-op rather than an overwrite, so a late-arriving
result cannot silently replace a recorded outcome.

### EvidenceLedger

Findings preserve live provenance (§15):

```ts
provenance: live(`${splunk.sourceId}#${candidate.id}`, 1, observedAt)
```

For the MCP adapter, `sourceId` is `splunk-mcp:<transport.serverId>`, so a
report can name **which server** the evidence came from. Live facts are stored
as structured entries with stance, confidence, supporting values, sample
references and a finding string carrying the window — never as free-form model
text.

---

## 7. Failure model and secrets (§16, §19)

Six normalized classes, plus two:

```
auth · connection · timeout · rejected · execution · malformed · cancelled · unknown
```

`unknown` exists so an unclassifiable error is **never** silently filed as
`execution` — that would tell the loop a query ran and failed when we do not know
that, and the loop would escalate a stage for the wrong reason.

`recoverable` encodes the one bit the hunt loop branches on, and it is a
judgement about the **hunt**, not the network: `auth` is not recoverable (the
credential will still be wrong), `timeout` is (narrow and retry), `malformed` is
not (the same query produces the same garbage).

Classification checks `AbortError` **first**, because the MCP SDK raises it for
both a timeout and a caller cancellation, and those need different handling. With
no caller-abort flag, an abort is treated as a **recoverable timeout** — the safe
default for a hunt that could retry.

### Secrets never reach a ledger

`scrubMessage` strips six credential shapes before anything is stored: an
`Authorization` header (whole value, scheme included), a scheme-prefixed
credential, a labelled assignment (`token=`/`password=`/`session_key=`), a
JWT-shaped run (Splunk session keys are frequently JWTs whose `.` separators
defeat a plain base64 class), a bare long opaque run, and a URL-embedded
credential.

In practice there is a stronger guarantee for classified failures: the adapter
replaces the backend's prose with its **own normalized message**, so the raw
response never reaches the ledger at all — redacted or otherwise.

Nothing logs a Splunk token, session credential, cookie, or Authorization
header, and raw enterprise event payloads are not logged by default.

---

## 8. Defects found while integrating

Recorded because they were found by *driving* the adapter, and a contract test
would not have caught either.

**Every successful query was logged as `pending` forever.** `#recordQuery` mints
its own record id (`query-<candidate>-<n>`, so two rounds over the same candidate
stay distinguishable) and returns it — but the call site discarded the return
value, and every completion passed `candidate.id`, a different string. Since
`complete()` is a no-op on a miss, the ledger reported every attempt as
unfinished while the hunt itself ran perfectly. Fixed by threading the minted id
through.

**A failed execution would have been logged as `ok`.** `#recordQuery` originally
wrote `executionStatus: "ok"` *before* the search ran. Fixed by introducing
`pending`.

Both are the same lesson: a ledger that is written in the wrong order, or
addressed by the wrong key, fails **silently** — and a silent failure in an audit
trail is worse than no audit trail, because it is trusted.

---

## 9. What is NOT verified

Stated plainly, because §27 requires it and because the gap is the useful part:

- **A live Splunk server HAS now been contacted — for the search path only.**
  `scripts/live-splunk-smoke.ts` ran against **BOTSv1** on a lab MCP server and
  passed all six checks (§1): index extent surviving `list_indexes`, sourcetype
  discovery with counts, a seven-day `tstats` aggregate, a recorded window equal
  to the requested one, the ground-truth hour at exactly 35,540 events, and an
  eight-day request refused before anything reached the network. What that does
  **not** cover is the four remaining provider methods — `profileFields`,
  `estimateSearch`, `runEvidenceSearch`, `lookupDetection` — and the transport's
  `ping`, none of which the script calls. So the live run is evidence about three
  of the seven wire surfaces, not about all of them. §24's smoke test proper was
  skipped, and the script is a separate opt-in artefact for exactly that reason:
  a lab that is not running is not a test failure.
- **The MCP wire format is implemented against the specification, and has now
  been observed for the search tools — but not for the rest.** LIVE-01 Phase D
  (§11) removed one layer of description: the *transport* is no longer
  hypothetical, and the wire client implements the Streamable HTTP shape —
  handshake, `Mcp-Session-Id`, SSE framing — rather than assuming it. The live
  BOTSv1 run then confirmed the **server's own payloads** for `search_splunk` and
  the index/sourcetype listing tools: those real responses parse. What remains
  inferred from §2's inspection is the payload shape behind the four unexercised
  methods — and whether a **different** server's responses parse at all, since
  every prose parser here is written against one handler's output.
- **The generic-search hazard is contained, not eliminated.** A `BoundedQuery`
  still eventually reaches a generic search tool, because that is the only
  primitive MCP offers. The containment is the type narrowing and the guard, not
  the absence of the capability.
- **Cost estimation is whatever the backend reports.** No estimation is
  invented; where a backend reports nothing, the ledger says unknown.
- **No endpoint, credential, or variable name is configured.** The concrete
  transport takes its endpoint through its constructor. SplunkTH holds no Splunk
  credential and the client has no field for one; the external MCP server owns
  authenticating to Splunk. Deploying one is a separate step and is not
  authorised by this document. See §11.

---

## 10. Test inventory

| File | Tests | Covers |
|---|---|---|
| `splunk-mcp-adapter.test.ts` | 40 | the contract in isolation (§22, §23) |
| `live-adapter-integration.test.ts` | 29 | the real hunt loop (§14, §15, §17, §18) |
| `splunk-mcp-http-client.test.ts` | 103 | the wire client and concrete transport, over an injected `fetch` (§11) |
| `search-slots.test.ts` | 14 | the concurrency ceiling alone, plus three wiring tests in the file above that read the request log (see §11) |

None requires network access or credentials.

Run them with:

```sh
npm run typecheck
npm test
```

The TH6A suite stood at **231 tests, 0 failures**, against a pre-TH6A baseline of
162. LIVE-01 Phase D adds its http-client tests without touching either, and no
existing test was weakened to accommodate the adapter. Those three files now
stand at **172** (40 + 29 + 103); `search-slots.test.ts` adds 14 more beside them
for the concurrency ceiling, which is enforced in the transport and not in the
guard — the guard sees one query and no in-flight state, so it structurally
cannot count what is running.

---

## 11. The concrete transport (LIVE-01 Phase D)

Until Phase D, `SplunkMCPTransport` was a contract with no implementation, and
§2's schema was *described*. Two files now exist:

| File | Role |
|---|---|
| `src/threat-hunting/splunk/mcp/http-client.ts` | The MCP **wire** client: JSON-RPC 2.0 over Streamable HTTP. Knows framing, headers, timeouts and cancellation; knows nothing about Splunk. |
| `src/threat-hunting/splunk/mcp/splunk-mcp-client.ts` | `HttpSplunkMCPTransport`: composes bounded operations into guarded SPL and parses the server's prose back into the contract's types. Knows nothing about framing. |

The split mirrors the containment §2 argues for: the thing that speaks the wire
has no idea what a sourcetype is, and the thing that knows about sourcetypes has
no way to send an arbitrary request.

**What the containment buys, now that there is an implementation to check.** The
tests for this file assert on **observed requests**, not on return values — a
fixture records every call the transport makes. That distinction is load-bearing:
a test asserting only that `listSourcetypes()` returned rows would pass against
an implementation that ran `index=*` to get them. Asserting the composed SPL
names an explicit index, an explicit sourcetype, and a bounded window is what
makes the guard's presence checkable rather than assumed. Where the guard
refuses, the tests assert the refusal **and** that no `tools/call` was made and
the request counter never advanced — the guard is proven to sit *outside* the
wire, not inside a handler that forgot to run.

**Two defects were found by these tests and fixed.** Both were in error
classification, and both are recorded at the site of the fix:

1. A **real timeout classified as `unknown`**. The client enforces its own
   deadline — MCP offers no request-timeout header — so it produces no
   `AbortError`, only a message. The classifier's timeout branch keyed on the
   `AbortError` name and filed it as `unknown`. Because `timeout` is recoverable
   and `unknown` is not, the loop would have abandoned a hunt it could have
   salvaged.
2. A **pre-existing latent bug** in the `rejected` pattern: an unbounded
   `search.*(not found|error)` matched any message containing "search" then
   "error" — including every backend execution fault — which made the
   `execution` branch below it unreachable. A recoverable execution failure was
   being recorded as a non-recoverable rejection.

Neither was visible from a passing suite before Phase D. That is the argument for
the fixture observing requests: the adapter's 69 tests were green throughout both.

**What this section does not claim.** The transport is **implemented** and
**offline-tested**, and its **search path is now live-verified** against BOTSv1
(§1). What stays unverified: the server-side payload shapes behind
`profileFields`, `estimateSearch`, `runEvidenceSearch` and `lookupDetection`,
and every payload shape on any estate other than BOTSv1 — see §9. One specific
claim this section used to make is now answered for one estate and only one:
`tstats` **is** available on BOTSv1 (the live seven-day aggregate ran as
`| tstats count WHERE index=botsv1 … BY sourcetype` and returned fifteen rows in
seconds), which is why the script uses it — a seven-day **raw-event** aggregate
over 33.4 M events cannot finish inside the server's 60-second wall. Availability
on any other estate remains untested.
