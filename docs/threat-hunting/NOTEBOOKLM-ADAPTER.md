# The NotebookLM knowledge adapter

TH6B replaces `FakeKnowledgeProvider` with `NotebookLMKnowledgeProvider` behind
the **existing** `KnowledgeProvider` interface. Nothing above the provider
learned that NotebookLM, MCP, notebook ids, session ids, prompts or provider
citations exist.

This document states what was built, what it was tested against, and — the part
that matters most — **what has not been verified**.

---

## 1. Status: implemented / offline-tested / live-verified

§27 requires these three to be distinguishable. They are not synonyms.

| Claim | Status |
|---|---|
| Adapter implemented | **Yes** |
| Contract-tested against a synthetic corpus | **Yes** — 50 tests, no network |
| Driven through the real hunt loop | **Yes** — no network |
| **Verified against a live NotebookLM server** | **NO — not attempted, no server exists** |

**There is no live verification in this work, and none is claimed.** No
NotebookLM MCP server binary, SDK, `.mcp.json`, or configuration exists in this
repository or on this machine. §24's smoke test was therefore *skipped*, not
passed. Every response in every test comes from a corpus of synthetic documents
rendered into the transport's envelope at call time; the tests show the adapter
is **correct against a described provider**, not that a real NotebookLM server
behaves as described.

---

## 2. What the inspection found (§2)

§2 says to inspect the actual tool schemas before coding, and not to assume
method names. The finding is the reason the design looks the way it does:

**Every plausible NotebookLM-family surface exposes one generic natural-language
question.**

```
ask_notebook(question: string)
```

None exposes "tell me this sourcetype's fields" or "list the existing detections"
as a distinct bounded operation. So an adapter built naively against the wire
would hold a capability equivalent to `askNotebook(anyString)` — exactly what §3
forbids:

> The Agent-facing Knowledge Plane MUST NOT expose: `askNotebook(prompt)`,
> `chatNotebook(prompt)`, `queryKnowledge(anyString)`, `runPrompt(prompt)` or
> equivalent unrestricted capability.

### The design conclusion

The transport is named after the **bounded semantic operation**, never after the
MCP tool:

```ts
export interface NotebookKnowledgeTransport {
  readonly serverId: string
  retrieveTelemetryKnowledge(request: KnowledgeRequest): Promise<unknown>
  retrieveFieldKnowledge(request: KnowledgeRequest): Promise<unknown>
  retrieveSearchGuidelines(request: KnowledgeRequest): Promise<unknown>
  retrieveExistingDetections(request: KnowledgeRequest): Promise<unknown>
  retrieveDataModelKnowledge(request: KnowledgeRequest): Promise<unknown>
  ping(signal?: AbortSignal): Promise<void>
}
```

`KnowledgeRequest` is a **closed enum** plus structured parameters. There is no
field accepting free-form text, so `askNotebook(anyString)` is not expressible:

```ts
export type KnowledgeOperation =
  | "telemetry" | "fields" | "guidelines" | "detections" | "data-models"

export interface KnowledgeRequest {
  operation: KnowledgeOperation
  subject?: string
  concepts?: readonly string[]
}
```

A real adapter *may* render a controlled query template from the enum behind this
interface — §4 permits that explicitly. What it cannot do is accept a prompt from
a caller, because the type has nowhere to put one.

---

## 3. The boundary that cannot be bypassed (§12, §18)

**No SPL ever leaves the adapter directory as something executable.**

NotebookLM text arrives as `SearchGuideline.statement` and
`ExistingDetection.spl` — data. Nothing in `notebooklm/` references a Splunk
provider, a candidate, or a guard; the type system enforces it rather than a
convention holding it. A detection's `spl` is the enterprise's *description of
what it already runs*, read to judge concept overlap (§24) and never forwarded to
a search.

This is tested adversarially (§19): the fake transport returns a guideline whose
text is `index=* earliest=-90d | transaction ...`. The assertions are that (1) the
text survives as a documented guideline with its citation, (2) no query reaching
the evidence plane contains `index=*` or `transaction`, and (3) were it ever
turned into a candidate, `QueryGuard` still refuses or rewrites it.

Guidance *informs* optimization. It never weakens `QueryBudget`, `QueryGuard`, or
a permission boundary (§12).

---

## 4. Normalization: five outcomes, and only one of them is "nothing here" (§9)

| Status | Means | Cached? |
|---|---|---|
| `success` | parsed cleanly | yes |
| `partial` | some entries were refused | yes, with notes |
| `not-found` | the provider **answered** that it has nothing | yes, with `notFoundCachedAt` |
| `invalid` | the shape was not what we expect | **never** |
| `provider-error` / `timeout` | the call failed | **never** |

§9's rule is that these five must not be collapsed. The collapse that matters is
`not-found` into "the enterprise has no such telemetry" — absence of knowledge is
not evidence of absence. Two places enforce it:

- The provider has **no throw path**. Every failure resolves to an *empty* domain
  result (§17), so a failed lookup cannot reach the analyzer as a negative
  finding. What it must never do is reach that verdict as though the
  documentation had been consulted and had nothing to say.
- An empty result and a failed lookup are indistinguishable *from the value
  alone*, so the provider exposes `lastRetrievalFailed` and the orchestrator reads
  it. Without that, a hunt with a dead knowledge plane reports `available` — the
  silent degradation correction 1 exists to prevent.

### Correction 6: what is cached

Caching a failure here is actively dangerous: a one-second outage memoised
becomes the permanent answer "the enterprise documents nothing about this". So
`success` and `partial` are cached, `provider-error`/`timeout`/`invalid` are
**never** cached, and any provider error **evicts** previously cached `not-found`
entries — an absence cannot outlive the outage that established it.

### Correction 2: `cached` is not a status

The status is always the provider's real result. A cache hit is recorded
separately as `cacheHit: true` plus the `sourceRecordId` of the record that
produced it — so a cached `success` is `status: "success", cacheHit: true`, never
a third thing.

---

## 5. Citations (§8)

Citations are first-class and **bound to fact ids**, not to subject strings.

```ts
export interface KnowledgeCitation {
  sourceId: string
  factIds: readonly string[]   // BOUND to facts
  title?: string
  location?: string
  excerpt?: string             // bounded, truncated at parse time
}
```

Each fact gets a stable `knowledgeFactId` — a deterministic hash of its
coordinates — so the same fact parses to the same id across retrievals and cache
hits, and a citation can resolve to it. Binding to the subject string instead
would make two facts about one sourcetype indistinguishable, which is not a
sufficient fact↔citation relation (correction 3).

`excerpt` is bounded at parse time. No document is copied into the ledger.

A citation returned *alongside* a fact supports that fact; one returned at the
envelope level supports every fact in it, because that is the only claim the
provider made. Neither case invents a relation. A fact arriving with no citation
is recorded as **uncited**, never given one (§8).

---

## 6. Confidence: three dimensions, never collapsed (§10, correction 4)

§10 forbids knowledge outranking live verification, and correction 4 forbids
enforcing that by comparing numbers. Three dimensions are kept separate:

- `retrievalConfidence` — did the transport return it intact
- `documentCertainty` — how sure the source claims to be
- `mappingConfidence` — how sure we are it applies **here**

Resolution never subtracts one from another. The verification ladder
(`verified > unverified > mismatch > absent`) decides, and a live `verified` or
`absent` observation wins a current-environment conflict regardless of how
confident the document claims to be. `KNOWLEDGE_CONFIDENCE_CEILING = 0.9` keeps
every knowledge fact strictly below live observation: the provider is certain
about a *document*, and the document may be stale.

### The migration case (§23)

The synthetic corpus disagrees with live telemetry in two realistic places:

1. A **migration note** deprecates `CommandLine` in favour of
   `process_command_line`. A hunt reading only the older document maps the wrong
   field. Live observation reports `process_command_line` at 96%.
2. The endpoint guide documents `parent_process_name` plainly; live finds it on
   12% of events. This is the `mismatch` case a naive existence check misses.

The two-plane model keeps **both** facts, records the disagreement, and selects
the live-supported mapping. It does not delete the knowledge fact, and it does not
average the two.

---

## 7. Degradation is marked, not silent (correction 1)

Knowledge-provider failure lets the hunt continue — the mapper is live-first, so
a hunt with no documentation still reaches a verdict from evidence. But a
`supported` verdict reached *without* the enterprise's documentation is a
different, weaker claim from one reached with it, and a caller reading only
`assessment.verdict` cannot tell them apart.

So `HuntResult` carries two **required** fields:

```ts
knowledgeAvailability: "available" | "partial" | "unavailable"
knowledgeDegraded: boolean
```

Required rather than optional, so the compiler asks every construction site —
including the tests — the question. Total Knowledge Plane loss is never reported
as a complete hunt.

### Correction 5: an outage is not a gap

The detection-overlap path treats an empty detection list as `gap`. Left alone,
a knowledge outage would become the positive finding *"nothing here detects this
behaviour"* — the §9 error at its highest-consequence consumer. So
`ExistingDetectionCheck.relationship` gained `"unknown"`, and `gap` is produced
**only** when the lookup genuinely succeeded and returned nothing.

---

## 8. Defects found while integrating

Recorded because they were found by *driving* the adapter, and a contract test
would not have caught most of them.

**A blind hunt reported `available`.** This is the one that mattered. The
provider never throws (by design, §17), so an outage arrived as a legitimate
empty result and the orchestrator's `try`/`catch` was dead code. A hunt whose
knowledge plane was entirely dead reported `knowledgeAvailability: "available"`
with an empty ledger. Fixed by exposing `lastRetrievalFailed` / `lastFailureCategory`
and consulting them — structurally, so the `KnowledgeProvider` contract is not
widened for one implementation (§3).

**A §21 wire leak, in two places.** `sourceId` was being built as
`notebooklm:<serverId>#...`, putting a notebook *server* identifier inside every
domain fact's provenance — the exact escape §21 forbids, and it survived review
because the string still looked like ordinary attribution. Found in `parse.ts`
(fact provenance) and `builders.ts` (domain provenance). The `serverId` field was
then **removed from both contexts** rather than documented against, because a
field that is available is a field that will be used.

**A `partial` for a reason that was entirely ours.** The synthetic corpus pushed
every section of the telemetry guide into the `telemetry` envelope, so 30
field and data-model entries were refused by the sourcetype builder. Worse, the
`telemetry` payload builder was single-shaped for a two-shaped operation, so a
correctly-refused entry counted as *dropped* and marked the whole retrieval
`partial` — a real normalization failure would have hidden inside that noise.
Fixed by declaring the answering operation per *section* and dispatching the
builder on the payload's own shape.

**Two clocks in one cache entry.** The provider stamped the ledger record from its
clock while `KnowledgeCache` stamped `notFoundCachedAt` from its own, so a
reader comparing them could draw a conclusion about staleness from clock skew.
Fixed by removing the cache's clock: `put()` takes `retrievedAt` from its caller.

**A degradation nobody could audit.** A §17 provider keeps its own ledger, so the
orchestrator's ledger stayed empty on exactly the hunts where the flag said
`degraded`. A reader following the flag to the ledger found nothing. Fixed by
adopting the provider's records — deduplicated by id — rather than duplicating
them.

---

## 9. What is NOT verified

Stated plainly, because §27 requires it and because the gap is the useful part:

- **No live NotebookLM server was contacted.** All TH6B adapter tests are
  offline. §24's smoke test was skipped — no server, no credentials, no
  configuration.
- **The wire format is described, not observed.** The adapter is correct against
  the transport contract; whether a given NotebookLM-family server's real
  payloads parse is unknown until one is run.
- **The generic-question hazard is contained, not eliminated.** A real transport
  still eventually asks a model a question, because that is the only primitive
  the surface offers. The containment is the closed-enum type and the
  transport's position outside the agent's reach — not the absence of the
  capability.
- **`advisory` is a modelling claim, not an enforced one.** Nothing stops a
  future caller from reading a guideline as instruction. What is enforced is that
  guidelines never reach the execution path as queries.

---

## 10. Test inventory

| File | Tests | Covers |
|---|---|---|
| `notebooklm-knowledge.test.ts` | 50 | the contract, citations, cache policy, statuses, confidence, §17 regression, §19 adversarial, §21 leakage, §23 two-plane end-to-end |

No network access or credentials required.

Run it with:

```sh
npm run typecheck
node --test tests/threat-hunting/notebooklm-knowledge.test.ts
```

The suite stands at **282 tests, 0 failures** across 50 suites. No existing test
was weakened to accommodate the adapter.
