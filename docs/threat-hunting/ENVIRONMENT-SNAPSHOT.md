# Environment snapshots

> What the system believed about the environment, frozen at the moment a hunt
> resolved, and still resolvable afterwards.
>
> Store: `src/threat-hunting/reconciliation/snapshot.ts`
> Link: `HuntResult.snapshotId`, `DetectionCandidate.snapshotId`

---

## §14 is an audit claim, not a feature

> *"DetectionCandidate generated on Monday must remain traceable to Monday's
> environment state."*

That is unimplementable if "the environment state" is a mutable thing the system
keeps updating, because Tuesday's retrieval then silently rewrites the answer to
*"what did we know on Monday?"*. So a snapshot is **immutable**, and a new
reconciliation creates a **new** one. The old one is never updated, never
deleted, and never displaced.

The scenario the brief uses to test this — §27, knowledge later converges on what
live said — therefore produces a second snapshot *beside* the first. Monday's
candidate still resolves to Monday's, and Monday's record still says what Monday's
belief was. Nothing converging later revises an earlier record.

### Enforced structurally, not by convention

`InMemorySnapshotStore` has `record`, `get`, `forHypothesis`, `all` and `length`.
There is **no `update`, no `delete`, no `set`, no `remove`, no `replace`**, and a
test asserts the prototype surface does not grow one. A store *with* an `update`
would be rewritten at the first convenient moment, and the moment would look
reasonable each time. `all()` returns a copy, because `readonly` is erased at
runtime and handing out the live array would let a caller bypass every invariant
above.

---

## §13: ids, not payloads

> *"Do NOT duplicate full fact payloads unnecessarily. Use IDs/references where
> practical."*

The four ledgers already hold the facts. Copying them into the snapshot would
create a second copy that could disagree with the first — which is the failure
§13's rule prevents.

```ts
interface EnvironmentSnapshot {
  id: string                      // snap-<n>, minted by the store
  createdAt: string
  hypothesisId: string
  knowledgeAvailability: KnowledgeAvailability
  evidenceAvailability: EvidenceAvailability
  knowledgeRecordIds: readonly string[]
  reconciliationRecordIds: readonly string[]
  queryRecordIds: readonly string[]
  evidenceRecordIds: readonly string[]
  scope: { indexes: readonly string[]; lookbackSeconds: number }
  planningBoundSeconds?: number
  environment: ReconciledEnvironment
}
```

Every fact-bearing field is an array of **strings**. A test asserts that shape
rather than trusting this paragraph.

### The one apparent exception

`environment` holds the `ReconciledEnvironment` itself. It is a *reference* to
the same immutable object the hunt used, not a copy of anything — that object
contains no more than the two original planes the ledgers already hold. Keeping
it makes the snapshot self-describing for a reader asking *"what did the system
believe when this candidate was built?"* without forcing them to replay a
reconciliation.

---

## Why both plane availabilities are on the snapshot

`knowledgeAvailability` and `evidenceAvailability` are recorded per snapshot
rather than inferred from record counts, because a snapshot that says only *what
was believed* and not *how much of the environment could be read* cannot
distinguish:

- "the two planes agree everywhere", from
- "we could only read one of them".

Both are stored on the snapshot and both survive `JSON.stringify`. A hunt that
ran blind, serialized to a queue or an API response, carries the fact that it ran
blind — which is the requirement, because the consumer of that JSON is exactly
who needs to know.

---

## When it is written, and why not earlier

**Once per `run()`, on every exit path.** Two exits exist: the §22
insufficient-environment path and the normal one.

### Why not at reconciliation time

§13 asks the snapshot to name the query and evidence records as well as the
knowledge and reconciliation ones, and those only exist once the hunt has run.
Appending at reconciliation time would freeze `queryRecordIds: []` **forever** —
the store deliberately has no update method — and §26's walk from a candidate
down to its queries would terminate in an empty array. That was a real bug, and
it is why the append moved to the end.

The same ordering applies to the reconciliation records' `evidenceFactIds`: the
engine reconciles at step 4b, before any query runs, so filing the records there
resolved every evidence side against an empty ledger. The records are now filed
once the evidence exists — see `#fileReconciliations` in
`src/threat-hunting/hunt-orchestrator.ts`.

**§14 is not weakened by the delay.** What must be frozen is the environment
state the hunt reconciled against, and the `ReconciledEnvironment` captured
before any query ran is that state. A later verification cannot reach back and
change it.

### Why it is a method rather than a copy at each return

An earlier revision appended the snapshot only on the normal exit, so the one
result §22 exists to produce — *"we could not read the environment"* — was the one
result carrying no record of **which planes failed**. A snapshot saying
`inconclusive` without saying what was unreadable is an audit trail that explains
nothing. Extracting `#recordSnapshot` makes that omission impossible to
reintroduce at one exit and not the other.

---

## §26: the walk it makes possible

The snapshot is the second hop of the cross-link, and §26's requirement is that
the whole walk needs **no transcript parsing**:

```
DetectionCandidate
  → Hypothesis                 (candidate.hypothesisId)
  → EnvironmentSnapshot        (candidate.snapshotId)
  → ReconciliationRecord(s)    (snapshot.reconciliationRecordIds)
  → KnowledgeFact(s)           (record.knowledgeFactIds)
  → EvidenceFact(s)            (record.evidenceFactIds)
  → QueryRecord(s)             (snapshot.queryRecordIds)
```

Every id must **resolve**. A reference that does not resolve is worse than no
reference: it reads as a complete audit trail while leading nowhere.

### Two ways this silently broke, both worth knowing about

The evidence half of that walk was blank, and the failure was invisible because a
**lookup miss and a genuinely absent fact are both an empty list**. Two
independent causes:

1. **Wrong id space.** The join was keyed by the query ledger's own record id
   (`#recordQuery` mints `query-<candidate>-<n>`), while the evidence reducer is
   handed `candidate.id` and stores *that* on every entry. Matching the record's
   `id` against an entry's `queryId` never hits.
2. **Built too early.** The map was constructed at reconciliation time, before
   the search loop had appended a single evidence entry, so even a correct key
   would have found an empty ledger.

The engine now emits the coordinate it looked up on each record
(`ReconciliationRecord.coordinate`), so the key that is read and the key that is
recorded are one expression rather than two that must agree; and the records are
filed where the evidence exists.

**The tests that existed could not see either failure.** They asserted the
knowledge side populated — which it did. The regression tests added afterwards
assert the evidence ids exist *and resolve*, and that a `knowledge-only` subject
carries none while a `live-only` field carries one. Both were confirmed to fail
against each cause before being kept.

---

## A snapshot is not a cache

It is never consulted to answer a later hunt's question. A new hunt reconciles
against the *current* planes and writes a *new* snapshot; the old one is read only
to explain a past decision. That is the whole point of §14: the audit link does
not depend on the system's current belief, and a store that updated in place
would pass every other test in this repository and fail that one.
