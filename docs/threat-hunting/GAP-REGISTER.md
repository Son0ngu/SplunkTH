# The gap register

The register is PEAK's **Act**-phase deliverable: the accumulated record of what
the enterprise cannot see, derived from hunts that already ran.

It lives in [src/threat-hunting/program/gap-register.ts](../../src/threat-hunting/program/gap-register.ts)
and is used through `HuntProgram.gaps()`. The layer it belongs to is described in
[HUNT-PROGRAM.md](HUNT-PROGRAM.md).

## The one sentence this module exists for

> The pipeline can already **detect** a gap. It has never been able to say a gap
> **recurred**.

Every ledger is built inside the runner and dies with it. `ReconciliationEngine`
emits an `EnvironmentDriftReport` with seven named categories,
`TelemetryMappingResult` carries `unmappedConcepts`, and `ReductionWarning`
reports truncation — all of it computed per hunt, consumed by that hunt, and
discarded.

So this is an **accumulation problem, not a detection problem**. Nothing here
decides whether something is a gap. Every member of `GapKind` is a reading of a
value the pipeline already produced and already explained in prose. The module's
entire content is the derivation table below, plus the identity function that
makes two sightings of one gap the same record.

## The derivation table

| Already computed by the pipeline | `GapKind` |
|---|---|
| `TelemetryMappingResult.unmappedConcepts[].concept` | `telemetry-gap` |
| `ReconciliationState === "knowledge-only"` | `telemetry-gap` |
| `ReconciliationState === "schema-drift"` | `documentation-drift` |
| `ReconciliationState === "conflict"` | `documentation-drift` |
| `ReconciliationState === "knowledge-stale"` | `documentation-drift` |
| `ReconciliationState === "coverage-drift"` | `coverage-gap` |
| `ExistingDetectionCheck.relationship === "gap"` | `detection-gap` |
| `finalStatus === "insufficient-environment"` | `visibility-gap` |
| `evidenceAvailability === "unavailable"` | `visibility-gap` |
| `knowledgeAvailability === "unavailable"` | `knowledge-gap` |
| a `ReductionWarning` truncation code | `bounding-gap` |
| a `GapSourceAvailability` flag that is `false` | `bounding-gap` |

Two entries are not in the original brief's table and are here on purpose:

- **`knowledge-stale`** — a document that predates the observation is out of
  date, which is what `documentation-drift` means. Leaving it out would let a
  program report a stale runbook as clean.
- **A `false` `GapSourceAvailability` flag** — see *The record is part of the
  finding* below.

Both maps over unions (`RECONCILIATION_GAP_KINDS`, `BOUNDING_WARNING_CODES`) are
written as `Record`s rather than chains of `if`s, so **adding a state or a warning
code is a compile error here** rather than a silent omission.

## What is deliberately not a gap

Five exclusions, each of which would be the easy mistake.

**`live-only` is NOT a gap.** [reconciliation/types.ts](../../src/threat-hunting/reconciliation/types.ts)
states it outright: *"Observed live with no documentation. NOT an error (§7)."* An
undocumented sourcetype that is visibly present is a documentation **backlog
item**, not blindness — the enterprise can see it perfectly well. A register that
counted it would report a working sensor as a missing one.

**`aligned` is not a gap.** Obviously — but it is listed because the tempting
implementation is `state !== "aligned"`, and that one line would silently absorb
`live-only` and `unresolved` along with the real findings.

**`unresolved` is not classified here.** The state means neither plane answered,
so the record does not say *which* one was silent. Choosing `knowledge-gap` or
`visibility-gap` from it would be a guess. The outage case is already covered at
execution level by the availability rules above, which know which plane failed;
the per-subject case is left alone rather than guessed at.

**`no-rows` is not a gap.** A search that returned nothing is *"we looked and saw
nothing"*, which is a result. Only truncation is a gap, because only truncation
means the hunt saw part of the picture.

**`negative-unestablished` is a gap, and it is the mirror of `no-rows`.** It is the
code an empty reduction carries when the *run* did not establish a negative — the
response could not be read, the server clipped the set, the estate lacks what the
query needs, the search never completed, or the transport's own count and the rows
that reached the reducer disagree. `no-rows` is not a gap because the search could
speak; this one is a gap because it could not, and filing it as a non-gap would say
a hunt saw the estate when all it saw was a run it could not account for.

Which of the two codes an empty reduction carries is decided by
`accountsForEmptyResult(outcome, rowsInHand)`, and **the second argument is
load-bearing** (TW-08/D13). `no-rows` — the code that means *"we looked and the
estate was quiet"* — is only reachable when the run accounts for its own emptiness,
and a `complete` run does that only when a row actually arrived to report the zero.
A bare `| stats count` over a quiet window returns one `{count: 0}` row under the
`complete` outcome, which is a genuine negative; the same `complete` with no row at
all is the transport and the reduction disagreeing. Reading either off the row
count alone files one as the other.

The pair is also why `BOUNDING_WARNING_CODES` is written out in full rather than
tested as `code !== "no-rows"`. That map is typed over the warning-code union, so
adding `negative-unestablished` was a compile error until it was given an answer —
which is exactly the tripwire it was built to be.

**`TelemetryMappingResult.disagreements` is not counted.** Those are the mapper's
own inline knowledge/live conflicts, and TH6C's reconciliation records supersede
them. Counting both would report one problem twice, under two ids, and make a
single drift look like a recurrence.

## Why recurrence is counted by identity, not by time

```ts
gapId(kind, subject)   // `<kind>:<subject>` — stable across hunts
```

Identity has to be a function of **what** the gap is about rather than of **when**
it was found. Otherwise every hunt mints a fresh record and
`occurrences.length` is always one — which is exactly the number this module
exists to compute honestly.

A gap seen in five hunts is **one record with five occurrences**, not five
records. `occurrences` carries the hunt id, the snapshot id, the timestamp, the
pipeline's own sentence, and the attestation ids for each sighting, sorted oldest
first. `firstSeenAt` and `lastSeenAt` bracket the whole history.

This is also why `HuntProgram.record()` refuses a duplicate `huntId`: two records
for one hunt would count as a recurrence, which is the one number here that
matters.

## The record is part of the finding

A `false` flag in `GapSourceAvailability` means the corresponding reading is
**UNKNOWN** for that hunt, not that it was empty. The register reports each one as
`bounding-gap:record-source:<name>`:

| Flag | Why it is `false` | What is unknown |
|---|---|---|
| `mapping` | the controller path returns a `HuntOutcome`, which computes no `TelemetryMappingResult` | the unmapped-concept reading |
| `reconciliation` | no reconciliation records were copied into the bundle | the reconciliation state |
| `overlap` | no existing-detection check ran for this hunt | the detection-overlap reading |
| `reduction` | no reduced result was carried, so truncation is unrecorded | the truncation reading |

These collapse to **at most four records however many hunts are in the store**,
because `gapId` is stable: "eleven hunts ran without a mapping source" is one
actionable finding, not eleven.

`bounding-gap` is the only `GapKind` that is about the **hunt** rather than about
the enterprise. A result that was truncated is a place where the hunt saw but did
not see all of it, and a program that treated that as a footnote would report "no
evidence of X" from a query that had been cut off. The `record-source:` prefix
keeps these from ever colliding with a warning code.

## The record shape

```ts
export interface GapRecord {
  id: string                  // `<kind>:<subject>` — what makes recurrence countable
  kind: GapKind
  subject: string
  concept?: string            // present only when the gap is about a concept
  occurrences: readonly GapOccurrence[]
  firstSeenAt: string
  lastSeenAt: string
  detail: string              // the pipeline's own sentence, verbatim
  remedy?: string             // only where a source states one; never invented
  attestationIds: readonly string[]   // §26 walk-back
  status: "open" | "closed"
}
```

`detail` is the **earliest** sighting's sentence, carried verbatim. This module
writes no prose of its own beyond joining the pipeline's own sentences; it never
re-words a finding.

`remedy` comes from a source's own `resolutionReason` or `recommendation` where
one exists. It is never composed here, because a remedy is advice and advice this
layer invented would be interpretation — which belongs to the layer below.

`status` is the **only authored field**, and it is authored by a human through
`HuntProgram.setGapDisposition`. It is a decision, not a finding, which is why it
cannot be derived and must be stored. Everything else in the record is computed.

## Purity, and why the register is not persisted

`accumulateGaps(executions, dispositions)` is a pure function of the executions it
is handed. It reads no file, holds no state, and has no `now`.

That is what makes the register **derived rather than stored**. Persisting it
would be persisting a cache: a second copy of a derived value that can disagree
with the thing it was derived from. Executions are facts, the register is a
reading of them, and the only hand-authored state is the disposition. See
[program/store.ts](../../src/threat-hunting/program/store.ts) for why that
distinction is load-bearing rather than tidy.

## How a gap closes

A gap closes when the thing that produced it stops producing it — the concept
maps, the coverage rises, the runner starts exposing its reduction warnings. That
is a property of the **next** accumulation, not of an edit: nothing rewrites a
past occurrence, because rewriting one would change what the register derives and
therefore rewrite history.

The human disposition is the other way, and it is the only one that is a
decision: `setGapDisposition(gapId, "closed")` records that someone has judged it
handled. `setGapDisposition` refuses an id the register does not carry, because a
disposition is a decision about a finding the program actually made, and
recording one for a gap nothing produced would invent it.

## Where a gap goes next

`HuntProgram.proposeFromGap(gapId, author)` turns a gap into a `HuntBacklogItem`
with `source: "gap"`, `requiredConcepts: [concept ?? subject]`, and a hypothesis
about the **enterprise** — *"this concept is observable in this environment"* —
because that is the claim a gap actually puts in doubt. Priority comes from the
recurrence count.

That is PEAK's loop, closed. It is available on day one because the register is
derived, not authored.
