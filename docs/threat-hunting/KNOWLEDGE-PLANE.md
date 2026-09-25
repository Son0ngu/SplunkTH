# The knowledge plane

> Advisory. Answers **where the telemetry could be** and **how others search
> it**. Never authoritative about what this enterprise actually has.

Contract: `src/threat-hunting/knowledge/knowledge-provider.ts`
Offline implementation: `src/threat-hunting/knowledge/fake-knowledge-provider.ts`
Fixture it is backed by: `src/threat-hunting/splunk/synthetic-environment.ts`

---

## The contract

```ts
interface KnowledgeProvider {
  readonly sourceId: string
  lookupTelemetry(concepts: readonly string[]): Promise<KnowledgeTelemetryLookup>
  lookupFields(subject: string): Promise<readonly FieldKnowledge[]>
  lookupSearchGuidelines(topic?: string): Promise<readonly SearchGuideline[]>
  lookupExistingDetections(concepts: readonly string[]): Promise<readonly ExistingDetection[]>
  lookupDataModels(subject?: string): Promise<readonly DataModelKnowledge[]>
}
```

Every returned item carries `Provenance` with `source: "knowledge"` and an
`observedAt` — the date the knowledge was last reviewed. That date is what makes
*"this runbook predates the agent rollout"* a statement the system can make.

Five separate lookups rather than one `lookup(question)`. A single opaque call
would return an untyped blob and lose the distinction §2 forbids merging; the
split also means a caller that needs only index names does not pay for the
detection corpus.

`lookupFields(subject)` returns only fields **of** that subject. Returning the
whole dictionary would let the mapper resolve a `process_command_line` claim while
working on a FILE concept, which is how a field from one sourcetype ends up in
another sourcetype's mapping.

`lookupExistingDetections(concepts)` matches on ANY shared concept rather than
exact equality — deliberately, because §24's interesting case is partial overlap,
which needs a judgement rather than a lookup.

---

## What the fake deliberately gets wrong

A fake that is right everywhere makes the §10 disagreement path untestable. So
the synthetic enterprise's documentation is wrong in two specific ways:

### `parent_process_name` — the coverage mismatch

| | |
|---|---|
| Knowledge says | a field of `Endpoint.Processes`, confidence **0.9** |
| Live observation | present on `acme:process` at **12%** coverage |
| Detected by | a **coverage** check |
| Would a naive check catch it? | **No.** The field exists, so an existence check passes. |

This is the interesting kind of disagreement: not a field that is missing, but a
field that is present and mostly empty. A query filtered on it silently drops 88%
of the events it should have examined, and nothing in the result set says so.

### `signature_status` — the absent field

| | |
|---|---|
| Knowledge says | documented in the telemetry dictionary |
| Live observation | does not exist at all |
| Detected by | an existence check |
| Mapped? | **No** — excluded from `fieldMapping` and recorded as a disagreement |

A documented field that does not exist is worse than a missing one: it invites a
query that returns zero rows for a reason that has nothing to do with the
behaviour.

Both are surfaced in `TelemetryMappingResult.disagreements` and both are asserted
in `tests/threat-hunting/domain-model.test.ts` (§11) and
`tests/threat-hunting/synthetic-hunt.test.ts` (§25).

---

## How a disagreement is represented

```ts
interface Disagreement {
  subject: string        // the field, index or model in dispute
  knowledgeSays: string  // what the documentation asserted
  liveSays: string       // what observation produced
  resolvedBy: "live-splunk"
  reason: string         // why live won, in report-ready prose
}
```

`resolvePreference` returns `{ value, provenance, disagreement }` — the value to
**use**, plus the record of what was displaced. It never mutates the losing fact.

Two properties follow, both tested:

1. **Live wins for execution.** `provenance.source === "live-splunk"`.
2. **The knowledge fact survives.** `disagreement.knowledgeSays` still holds it,
   with its original (older) date.

`TelemetryMapping` keeps `disagreement` as the head of `disagreements` for
one-line callers, but the full array is what the report consumes — §10's `absent`
case would otherwise be swallowed behind a coverage mismatch on a different field
of the same concept.

---

## Degradation

A knowledge provider that fails must not stop the hunt, and must not do so
silently. Both halves are load-bearing.

The pipeline degrades to **evidence-only** rather than crashing, which is the
realistic state of a NotebookLM integration on a bad day. This is tested: a hunt
with no knowledge plane still maps what the live profile can certify and still
reports, honestly, which concepts it could not resolve.

But a `supported` verdict reached without the enterprise's documentation is a
different, weaker claim from one reached with it, so the degradation is **marked**:

```ts
knowledgeAvailability: "available" | "partial" | "unavailable"
knowledgeDegraded: boolean
```

Both are required fields on `HuntResult`. Total Knowledge Plane loss is never
reported as a complete hunt.

There is a second degradation the flag alone cannot express. An empty detection
list means "no existing rule covers this" — a **gap** — but an *outage* on that
same lookup produces the same empty list. Reading an outage as a gap turns a
knowledge failure into the positive finding "nothing here detects this
behaviour". So a failed or unavailable `lookupExistingDetections` yields
`relationship: "unknown"`, and `gap` is produced only when the lookup genuinely
succeeded and returned nothing.

---

## Replacing it with NotebookLM

```ts
class NotebookLMKnowledgeProvider implements KnowledgeProvider { … }
```

**Implemented in TH6B**, behind this same interface and without widening it. No
consumer changed. See [NOTEBOOKLM-ADAPTER.md](NOTEBOOKLM-ADAPTER.md) for the full
account; the short version:

- The transport is named after the **bounded semantic operation**, never after an
  MCP tool, so `askNotebook(anyString)` is not expressible in the type system —
  §3's prohibition is enforced structurally rather than by review.
- The provider has **no throw path**. Every failure resolves to an empty domain
  result, so a knowledge outage cannot reach the analyzer as a negative finding
  (§17). It reports its own failures so the orchestrator can mark the hunt
  degraded.
- `not-found` and `provider-error` are distinct. Absence of knowledge is not
  evidence of absence (§9).
- Citations are bound to stable fact ids (§8), and knowledge confidence never
  reaches live-observation confidence (§10).
- Guidance is advisory. NotebookLM may inform optimization; it cannot weaken
  `QueryBudget`, `QueryGuard` or a permission boundary (§12), and no SPL text
  from it reaches the execution path (§18).

**Verified against a live NotebookLM server: NO.** No server binary, SDK or
configuration exists in this environment, so §24's smoke test was skipped and
every test response comes from a synthetic corpus of documents. This is
offline-tested, not live-verified.

The one requirement the interface imposes that a naive adapter would fail is
**`observedAt` on every fact** — a knowledge source that cannot say when it was
last reviewed cannot support the staleness reporting this plane exists for.

---

## Health comes from the ledger, not from the provider (TH6C §1)

Availability is **derived from this batch's `KnowledgeLedger` records**, not read
off the provider object. An earlier revision exposed degradation through
properties such as `lastRetrievalFailed` and `lastFailureCategory` that are not
part of `KnowledgeProvider` at all — a hidden duck-typed coupling between the
orchestrator and one implementation's internals.

The semantics, per required operation:

| status | verdict |
|---|---|
| `success`, `partial` | answered |
| `not-found` | **answered nothing — an ANSWER, not a failure** |
| `provider-error`, `timeout`, `invalid` | failed |

`available` requires every required operation answered; a failure on a
**non-required** operation does not degrade the hunt. `not-found` is the
distinction that matters most: an enterprise documenting nothing about a concept
is not an enterprise with a broken knowledge plane, and conflating them reports
a working source as an outage.

**The trap this had to avoid.** `NotebookLMKnowledgeProvider` never sets
`hypothesisId`, so deriving availability via `forHypothesis(id)` would see *zero*
provider failures and report `available` for a completely dead plane. Batch ids
are therefore captured locally from `KnowledgeLedger.record`'s return value.

**Nothing here is live-verified.** See
[RECONCILIATION.md](RECONCILIATION.md) for how this plane's claims are held
against the evidence plane's observations.

