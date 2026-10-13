# The evidence plane

> Authoritative. Answers **what exists in this enterprise, right now**, by
> observing it. Overrides the knowledge plane for execution.

Contract: `src/threat-hunting/splunk/splunk-provider.ts`
Offline implementation: `src/threat-hunting/splunk/fake-splunk-provider.ts`
Fixture it observes: `src/threat-hunting/splunk/synthetic-environment.ts`

---

## The contract

```ts
interface SplunkProvider {
  discoverIndexes(): Promise<readonly LiveIndex[]>
  discoverSourcetypes(): Promise<readonly LiveSourcetype[]>
  profileFields(sourcetype: string, index: string): Promise<readonly LiveFieldProfile[]>
  profileDataModels(): Promise<readonly LiveDataModelProfile[]>
  runSearch(search: GuardedSearch): Promise<SearchResult>
  runEvidenceSearch(search: GuardedSearch): Promise<SearchResult>
  lookupExistingDetections(concepts: readonly string[]): Promise<readonly ExistingDetection[]>
}
```

### There is deliberately no `search(spl: string)` (§8)

§8 is explicit: "Do NOT implement a generic `search(spl: string)` as the
model-facing capability." Two separate mechanisms enforce that:

1. **`GuardedSearch` is the only search input type.** It carries a `guardStatus`
   that does not admit `"DENY"`, so a refused query cannot be expressed as an
   executable search; the pipeline's constructor throws on `DENY` rather than
   passing the query through.
2. **No tool accepts SPL.** §17's eight typed tools do not include `splunk_search`
   or `run_any_spl`, and no field in any of them takes a query string. Three of
   them *do* run searches — `estimate_search`, `run_aggregate_search`,
   `run_evidence_search` — but from structured parameters, so the caller supplies
   intent rather than syntax.

**One qualification, recorded because this section previously stated the stronger
version and it is not true.** It said `GuardedSearch`'s constructor was the
orchestrator's `execute` alone, so "a query cannot reach this provider without
having passed `QueryGuard`". There are five constructors now, and for a time the
three search tools above were not among the four that evaluated the guard: they
marked their own query `"ALLOW"` and that status was passed to the transport
unchanged. **GUARD-01 fixed that** — the three tools now route through `admitSearch`,
which calls `QueryGuard.evaluate` and refuses on `DENY`, so the first mechanism above
holds for the pipeline and the model-facing tools alike. See
[docs/BACKLOG.md](../BACKLOG.md) and "Where the guard sits" in
[ARCHITECTURE.md](ARCHITECTURE.md). The second mechanism was never affected: the
containment that stops arbitrary SPL being expressed is intact, which is why this
was a missing second control rather than §8 being violated.

The guard is outside the LLM — §16 requires that, and a structural guarantee is
worth more than a prompt that says "please write efficient SPL".

`runSearch` and `runEvidenceSearch` are separate because they are bounded
differently: an aggregation returns counts, and an evidence search returns raw
events under `maxRawEvents` / `maxEvidenceSamples`. Collapsing them would mean
one of the two bounds is always wrong.

---

## Profile, not assumption

`profileFields` returns, per field: whether it exists, its **coverage** across
the sourcetype, and real sample values.

Coverage is the field that earns its keep. `MIN_GROUPBY_COVERAGE = 0.5` is the
floor below which a field is not usable for a GROUP BY — grouping on a field
present in 12% of events produces a distribution that describes the field's
sparsity, not the behaviour. The same field remains usable for **filtering**,
where sparse presence is a legitimate signal. One number, two different
consequences, and the mapper is where that distinction is made.

The verification ladder is ordered so that "as trustworthy as its weakest column"
is computable:

```
SEVERITY = { verified: 0, unverified: 1, mismatch: 2, absent: 3 }
worseOf(a, b) → a if SEVERITY[a] >= SEVERITY[b], else b
```

A `mismatch` mapping is still **usable** — it is degraded, not dead, and the
disagreement travels with it. Only `absent` disqualifies. That predicate is
exported as `isMappingUsable` rather than open-coded, because it had been written
twice with the two copies disagreeing.

---

## The synthetic enterprise

One shared fixture (`synthetic-environment.ts`) is consumed by **both** fakes.
That is the design decision that makes §10 real: the knowledge plane and the
evidence plane describe the *same* estate, so when they disagree, the
disagreement is about the estate rather than about two unrelated fixtures
drifting apart.

Everything in it is synthetic per §29 — no company indexes, no real detection
rules, no internal hostnames, no real IPs:

| Element | Value | Why it is safe |
|---|---|---|
| index | `endpoint` | generic name |
| sourcetype | `acme:process` | `acme` is the fixture's fictional vendor |
| hosts | `host-001`, `host-014`, `host-022` | enumerated, no hostname shape |
| users | `user-a`, `user-b`, `user-c` | enumerated |
| external IP | `192.0.2.10` | TEST-NET-1 (RFC 5737), reserved for documentation, never routable |

### What is planted in it, and why

The fixture is not a neutral corpus. Each planting exists to make a specific
failure reachable:

- **`host-014` and `host-022`** show the suspicious PowerShell download. A hunt
  that reports the hosts the *query returned* rather than the hosts that showed
  the *indicator* will also name `host-001`, which runs benign administrative
  scripts from `C:\ProgramData\Acme\Scheduled\`. That is the volume-versus-evidence
  trap, and it is only detectable because the benign producer is present.
- **`parent_process_name` at 12% coverage** — the §10 mismatch (see
  `KNOWLEDGE-PLANE.md`).
- **`signature_status` absent** — the §10 `absent` case.
- **`det-ps-download` ("Suspicious PowerShell Download")** — an existing detection
  that overlaps without covering. It is what makes §24's
  `partially-covered` verdict reachable, which is the verdict that requires a
  judgement rather than a lookup.

### Determinism

`runEvidenceSearch` sorts events most-recent-first before slicing, and
`extractValues` honours OR-groups so a query's host filter is read back
faithfully. Runs are reproducible: the same input produces the same
`DetectionCandidate` on every run, which is what lets the tests assert on
decisions rather than on SPL text.

---

## Replacing it with Splunk MCP

```ts
class SplunkMCPProvider implements SplunkProvider { … }
```

Same interface, no consumer changes (§28). Two things a real adapter must
preserve, because the offline loop depends on them:

1. **Coverage, not just existence.** A live adapter that returns field names
   without coverage loses the entire mismatch-detection path. Splunk exposes this
   through `| fieldsummary`, and the adapter is responsible for mapping it.
2. **Sample values.** `sampleValues.length === 0` is a mismatch signal in the
   verification ladder; an adapter that omits samples silently degrades every
   mapping it produces.

**Implemented in TH6A.** `SplunkMCPProvider` now satisfies this interface, and
both requirements above are met: coverage is carried with its explicit
denominator (`FieldCoverageDetail.coverageMeasured`), and sample values reach the
verification ladder unchanged. See [MCP-ADAPTER.md](MCP-ADAPTER.md) for the
transport boundary, the QueryGuard-before-execution proof, the ledger
integration, and the failure model.

Two properties of this plane that the adapter had to earn rather than inherit:

- **The guard is upstream of the adapter, not inside it.** A live query reaches
  the transport only inside a `BoundedQuery`, and `boundedQuery` — its sole
  constructor — throws on a `DENY`. So a query the guard *refused* cannot be
  carried to the wire.
- **Budget beats capability.** The transport receives the *harness's* bounds. If
  the server would accept a larger query, the harness still refuses it (§5).

**The qualification, because this section previously claimed more.** It said
"unguarded execution is a compile error." It is not. `BoundedQuery`'s constructor
throws on `"DENY"`, but it accepts `"ALLOW"` as a bare literal with nothing tying
it to a guard decision — so a caller can mark a query `ALLOW` without any guard
having looked at it, and it compiles. That is what
`tools/register-threat-hunting-tools.ts` did at three sites. The *type* prevents
expressing a refusal; it does not prevent asserting an approval. **GUARD-01 fixed
those three sites** — they now evaluate the guard before constructing the search —
but the type-level weakness it exposed is unchanged: the discipline is enforced by
test and review at each call site, not by the compiler. See
[docs/BACKLOG.md](../BACKLOG.md).

### Live status

**Offline-tested — and the Splunk search path is now live-verified, the rest is
not.** Every test in the offline suite runs against a scripted adapter; §24's
smoke test proper was skipped, not passed. Separately, and not by that route,
`scripts/live-splunk-smoke.ts` has been run against a real **BOTSv1** estate and
is green for `discoverIndexes`, `discoverSourcetypes`, `runAggregateSearch` and
the whole time contract — see
[MCP-ADAPTER.md §1](MCP-ADAPTER.md#1-status).

That is a narrower claim than it sounds, and the boundary is worth keeping
sharp: a green search path says nothing about `profileFields`,
`estimateSearch`, `runEvidenceSearch` or `lookupDetection`, which have never
touched a real server, nor about any other estate. Nothing in this plane may be
read as verified because the search path is — it is still evidence that the
integration is *correct against the described contract* first, and against one
real estate second, for three of its surfaces. The NotebookLM knowledge plane
has no live verification at all.


---

## What this plane is authoritative about, and what it is not (TH6C)

**For what exists in Splunk now, this plane is authoritative.** That is the whole
of §5's rule, and it means a live observation beats a documented claim regardless
of how confident the document is — resolved by **verification class**, never by
comparing numbers.

It is *not* authoritative about what the organisation intended. Documentation
answers that question, and it survives reconciliation intact. See
[RECONCILIATION.md](RECONCILIATION.md).

### Two absences that must not be conflated

**Zero coverage is absence, not sparse coverage.** `profileFields` returns a row
for every field a sourcetype *declares*, including ones no event carries, with
`coverage: 0`. That row is this plane saying *this name is declared and empty*,
which is a different claim from *present on 12% of events*. Treating the two
alike classified `CommandLine` — a field live positively does not have — as
"present but populated on 0%, usable for filtering", which is false in both
halves.

**An unavailable plane is not an empty one.** `FakeSplunkProvider` gained an
`unavailable` option, scoped to the environment-reading methods, purely so the
outage can be simulated at all. Testing the degraded path against a provider that
*answers and returns nothing* asserts a different claim from the one §21 makes,
and would have looked green while doing it.

### The capability this plane cannot yet certify

`SplunkProvider` exposes no data-model capability probe — its surface is
discovery, field profiling and three search entry points. So
`dataModelCapabilities` exists on the profile and **nothing populates it**, which
means every acceleration claim is unverified and the `tstats` gate refuses. That
is the honest state rather than a gap: the alternative would let the *absence* of
a probe stand in silently as the verdict, making "we verified and it is off"
indistinguishable from "we cannot verify".
