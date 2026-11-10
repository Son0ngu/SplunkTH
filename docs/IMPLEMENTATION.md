# Implementation status — generic harness core (M0–M4)

This document records what is **actually built and running**, as distinct from
what the design documents in `design/` specify. Where the two differ, the
difference is called out below rather than smoothed over.

Scope: this document covers the **provider-independent generic harness core**.
The core is **closed** — no core file was modified to accommodate the domain work
that followed it.

The **Splunk threat-hunting specialization** is now also implemented, as a
separate vertical slice under `src/threat-hunting/`. It is documented in
`docs/threat-hunting/` (ARCHITECTURE, KNOWLEDGE-PLANE, EVIDENCE-PLANE,
QUERY-PIPELINE, SAFETY) rather than here, because its concerns — the two planes,
the query pipeline, the guard — do not belong in a document about provider
abstraction. The slice now runs from TH0 through TH6C, plus TH7, DET-01, PEAK-01
and PEAK-02; the layers built after TH6C each have their own document, linked from
`docs/threat-hunting/ARCHITECTURE.md`. **Neither the Splunk nor the NotebookLM
adapter has been live-verified** (§28): both are implemented behind the existing
provider interfaces and offline-tested, and the specialization runs entirely
against deterministic fakes.

---

## How to run it

Requires **Node.js ≥ 24.2** (Node 26 is what this was developed and tested on).
There are **zero runtime dependencies**: TypeScript is stripped natively by Node,
so the only devDependencies are `typescript` and `@types/node`.

```bash
npm run typecheck    # tsc --noEmit, strict + noUncheckedIndexedAccess
npm test             # node --test, the whole offline suite
npm start            # the CLI
npm run live:deepseek  # opt-in live smoke test; skips without a credential
```

The CLI:

```bash
node src/cli/main.ts --help
node src/cli/main.ts --profile ask "explain what src/ does"
node src/cli/main.ts --provider fake --prompt "hello"   # no network, no key
```

---

## What is built

### Layers, and where the boundaries actually are

```
CLI (src/cli/)                     ← the ONLY place that writes to a terminal
  ↓ AgentEvent
SessionManager (src/core/session)  ← transcript commit point (L4)
  ↓
AgentLoop (src/core/agent-loop)    ← turns, retries, transitions; no wire types
  ↓ ProviderRequest/Event
Provider adapter (src/providers/)  ← the ONLY place that knows wire JSON (I1)
  ↓ tool_use
ToolRuntime (src/core/tool-runtime) ← batching, one result per call (T1/T3/T4)
  ↓
PermissionCoordinator (src/permissions/coordinator) ← the only I/O in permissions
  ↓ PermissionFacts (pure data)
PermissionEngine (src/permissions/engine)           ← absolutely pure, no node:fs
```

Each boundary in that diagram is enforced by a test that reads the source, not
by convention:

| Invariant | Enforced by |
|---|---|
| PermissionEngine imports no I/O module, transitively | `tests/permission-engine-purity.test.ts` |
| No core module writes to the console (I3) | `tests/cli-events.test.ts` |
| No wire type escapes the adapter (I1) | `tests/deepseek-provider.test.ts` |
| Writing outside the workspace is DENIED for every profile | `tests/permission-boundary.test.ts` |
| One tool_result per tool_use, always | `tests/tool-runtime.test.ts` |
| `assistant(tool_use)` precedes its `tool_result`, which precedes the turn that consumed it | `tests/transcript-order.test.ts` |
| Containment judges the canonical destination; the two rules differ in exactly one case | `tests/write-boundary-canonical.test.ts` |
| An adapter cannot nominate its own canonical path | `tests/adapter-trust-boundary.test.ts` |

### The transcript invariant

The transcript is append-only and is never re-sorted, so an out-of-order commit
is not a state that can be repaired afterwards — it has to be impossible. Three
things hold it in place:

1. **One definition.** `firstTranscriptOrderViolation` (`src/types/message.ts`)
   is the rule: for each tool_use, the `ToolUseBlock` must precede its
   `ToolResultBlock`, and that result must precede any later `AssistantMessage`
   produced from the request that consumed it. It is pure, so the producer, the
   storage layer and every test check against the same code.
2. **One enforcement point.** `Transcript.append` throws `TranscriptOrderError`
   on a `tool_result` whose `tool_use` was never committed, or on a second answer
   to the same call. A failed append leaves no trace — the transcript is never
   half-written.
3. **One causal model.** `TurnResult.committedMessages` is the sequence the loop
   already maintains in `history` for the next provider request.
   `SessionManager` commits from it, so the wire request and the persisted
   transcript derive from the same model rather than from two that can drift.

### Modules

- **`src/types/`** — `json`, `message`, `provider`, `tools`, `permission`,
  `agent`, `assembly`, `events`. Types only; no behaviour except small pure
  helpers (`canonicalJson`, `estimateTokens`, narrowing functions).
- **`src/permissions/`** — `engine` (pure decision), `rules` (precedence),
  `constraints` (hard DENYs), `profiles` (five profiles as data),
  `coordinator` (validation + canonicalization + fail-closed), `approval`
  (resolvers, never auto-approve), `path-safety`, `command`.
- **`src/core/`** — `tool-runtime`, `agent-loop`, `session`, `transcript`,
  `context-assembler`, `tool-registry`, `file-state`.
- **`src/providers/`** — `fake` (first-class, used by the whole offline suite),
  `deepseek` (the one network adapter), `index` (selection by id).
- **`src/tools/`** — `Read`, `Write`, `Edit`, `Glob`, `Grep`, `Bash`.
- **`src/cli/`** — `main` (argument parsing, wiring, event rendering),
  `prompt-render` (permission prompt text).
- **`src/util/`** — `glob`, `walk`, `redact`.

### Test suite

**1210 tests across 268 suites, all offline and deterministic** — no network, no
credentials, no Splunk and no NotebookLM. The figure was 162 across 21 files when TH5 closed,
split 106 in the generic harness core and 56 in the threat-hunting
specialization. The core has not moved since, because no generic test has been
modified, skipped or weakened; every milestone after TH5 (TH6A–TH6C, TH7, DET-01,
PEAK-01, PEAK-02, GUARD-01 and DET-01-02) added tests rather than changing
those.

The central core test is `tests/multi-turn.test.ts`: it drives `FakeProvider →
AgentLoop → ToolRuntime → PermissionCoordinator → Read → tool_result → the NEXT
provider request → final answer`, and asserts that the `tool_result` genuinely
reaches the second request (not merely that a result was produced).

The central domain test is `tests/threat-hunting/synthetic-hunt.test.ts`: the
§25 offline end-to-end hunt, which drives a threat input through the whole
lifecycle and asserts on **decisions** rather than on SPL text. The TH5-era
suites alongside it are `efficiency.test.ts` (§26 cases A–H) and
`domain-model.test.ts` (provenance, the hypothesis lifecycle, mapping trust,
stage escalation, the ledger, and the §21 null-result distinction). Everything
added after TH5 lives under `tests/threat-hunting/`.

---

## Design decisions taken during implementation

The instruction was not to reopen architecture, and not to invent it silently.
These are the places where the design as written could not be implemented
literally, with the minimum correction and the reason.

### 1. `WorkspaceWriteBoundary` judges the canonical **destination**

The design (`design/PERMISSIONS.md` §7) describes `isInside(anchor, workspaceRoot)`
where `anchor = canonicalParentPath ?? canonicalPath`. Implemented literally that
**falsely denies a write to a file directly inside the workspace root**:
`<ws>/file.txt` and `<ws>` have the same length, so a strictly-inside check fails
on the boundary case.

Correction: `isInsideOrEqual` (`src/permissions/path-safety.ts`), which handles
equality with the root explicitly and compares `sep`-split path COMPONENTS, never
string prefixes — so `/repo-evil` is not inside `/repo` (§14.3).

**The anchor has since moved, and the reason is worth stating precisely.** The
first implementation anchored on `resource.resolvedPath`, justified in an earlier
version of this document by "resolvedPath already has symlinks resolved in every
existing ancestor" — described as symlink escape defence. **That justification
does not survive testing, and the claim has been withdrawn.**

`resolvedPath` resolves symlinks in existing ancestors but appends a
non-existent tail verbatim, which reads like an escape. It is not one: the climb
in `canonicalizeFileAccess` stops at the deepest EXISTING component, and
`exists()` is a `statSync` that FOLLOWS symlinks, so a symlinked directory is
always either the component the climb realpaths or one above it. Across 18 path
shapes — existing targets, missing targets, deep missing tails, directory
targets, `..` escapes, symlinks at every depth, absolute links — the old anchor
and the new one **disagree on exactly one**: a symlink loop, where the old rule
allowed the write and the new rule denies it.

So the containment decision now asks for the canonical destination directly
(`canonicalContainmentTarget`). Three things follow:

- The decision no longer depends on a field shared with glob matching, whose
  contract describes the tool's REQUEST rather than the resolved destination.
  That field happens to be canonical today; a security decision should not rest
  on another feature's implementation detail.
- An unresolvable destination (a loop: `ELOOP`) returns `undefined`, and the
  boundary FAILS CLOSED. This is the single measured behavioural difference, and
  it is stricter, never looser.
- `canonicalParentPath` is deliberately NOT used as a fallback: it is derived
  from `dirname(resolvedPath)`, which skips the final component.

`tests/write-boundary-canonical.test.ts` pins all of the above, including a test
that asserts the two rules disagree in exactly the one case — so this paragraph
is enforced rather than merely claimed. The adversarial half of the boundary
(an adapter may not nominate its own canonical path) is in
`tests/adapter-trust-boundary.test.ts`.

This remains the change that alters a *safety-relevant* judgement rather than
merely a mechanism, so it is the one worth reviewing most closely.

### 2. `match.tool` is rejected at compile time, not ignored

`design/PERMISSIONS.md` §8.2 shows rules matching on a tool name, while §8.5 and
invariant P11 forbid tool names as a security input. Rather than silently ignore
a rule an author wrote — which would leave them believing a rule is in force —
`validateRule` **throws** when `match.tool` is set.

### 3. `readOnlyOnly` derives from `resources`, never from the hint

§10.1 gives every profile a `readOnlyOnly` allow rule, and §5.3/P11 say the
`readOnly` field is a display hint that must never authorize anything. These
conflict if the rule matches the *hint*. `isReadOnlyFactSet` derives read-only
status from `facts.resources` via `isMutating`, so the hint cannot authorize a
write. Proven by `tests/permission-engine-purity.test.ts`.

**Corrected by PERM-01.** Read-only alone was not enough, and `readOnlyOnly` was
silently covering raw-evidence retrieval. `isMutating` is true only for a
filesystem non-read resource, so every `splunk-search` fact set was "read-only",
and every profile's `readOnlyOnly` allow rule (specificity 2) outranked its
empty-match ask/deny rule (specificity 0) — §18's `evidence -> ASK` was ALLOWED
under all five profiles. The gate is now `isUnattendedSafe` =
`isReadOnlyFactSet` **and** no resource for which `requiresApproval` holds
(`splunk-search` + `operation === "evidence"`). `isMutating` is unchanged, and
`tests/splunk-resource-kind.test.ts` case C still pins it. See
[BACKLOG.md](BACKLOG.md) PERM-01.

### 4. Adapters declare requested paths; the coordinator computes canonical ones

The design's `PermissionFacts` carries `resolvedPath` and `canonicalPath` on each
resource. If an adapter could supply those, it could **assert its way inside the
workspace** — the trust boundary would be decorative.

Correction: adapters return `RequestedPermissionFacts`, whose resources carry
only `requestedPath`. `PermissionCoordinator.toFacts()` computes `resolvedPath`,
`canonicalPath` and `canonicalParentPath`. A tool cannot nominate its own
canonical path.

### 5. `ToolDescriptor<I>` is not constrained to `JsonValue`

A TypeScript interface gets no implicit index signature, so
`ToolDescriptor<I extends JsonValue>` rejects every interface-shaped input type —
including all six built-ins. Relaxed to `ToolDescriptor<I = JsonValue>` and given
an `AnyToolDescriptor = ToolDescriptor<any>` alias for the registry, which
genuinely cannot know each tool's shape when dispatching parsed JSON. This is a
typing concession, not a safety one: validation happens in `validateInput`, and
`AnyToolDescriptor` is used only at the dispatch boundary.

### 6. `stop_reason: "stop"` with tool calls present maps to `TOOL_USE`

DeepSeek can report `finish_reason: "stop"` on a message that carried tool calls.
Invariant L2 says `turnCount` rises only on a tool_use, so the **presence of the
calls** decides the mapping, not the finish reason.

---

## Known gaps and deferred work

These are real and deliberate; none is a placeholder pretending to be finished.

1. **~~Transcription order of a tool_result message~~ — FIXED.** This was a real
   defect and is recorded here rather than deleted, because the failure mode is
   worth remembering. `SessionManager` committed assistant turns as they streamed
   past (inside the event callback) and appended `result.toolResultMessages` only
   after `loop.run` resolved, so the persisted transcript read `assistant`,
   `assistant`, `tool_result` — the model's answer stored ahead of the answer it
   answered. The wire request was always correct, which is what made it easy to
   miss.

   The fix is an ownership change, not a re-sort. `TurnResult` now carries
   `committedMessages`: the causal sequence the loop already maintained in
   `history` for the next request. `SessionManager` commits from that stream in
   order, together with the caller's prompt, instead of deriving commit order
   from the event stream. **The transcript and the provider request now derive
   from one causal model** rather than from two representations that could drift.
   The invariant is defined once (`firstTranscriptOrderViolation` in
   `src/types/message.ts`), enforced at the commit point (`Transcript.append`
   throws `TranscriptOrderError`), and pinned by T1–T6 in
   `tests/transcript-order.test.ts`. Reverting `src/core/session.ts` alone fails
   all seven of those tests.

2. **`ContextAssembler` constructs three things rather than harvesting them.**
   The system prompt, the `tool_result` user messages, and the (empty) compaction
   range are built by the assembler. There are no `Attachment` or
   `CompactSummary` entry kinds in the MVP transcript, so a later attachment
   feature needs a transcript kind it does not yet have.

3. **`CompactionEngine` is not implemented.** `CONTEXT_TOO_LONG` is classified as
   a COMPACT signal, but the loop has no compaction path, so a context overflow
   surfaces as an error rather than a summarization. `AgentLoop.run` takes a
   `purpose` parameter that is always `"conversation"` at present, kept so the
   call site need not change when compaction lands. **Deferred deliberately; it
   does not block the Splunk specialisation.**

4. **No persistent rule store.** Approvals are per-session in memory. The default
   resolver is `DenyAllApprovalResolver`; nothing auto-approves.

5. **`GitStatus` / `GitDiff` tools are absent.** Deliberate: `Bash` covers them,
   and a tool that shells out to git adds a process-spawn path for little gain.
   Worth revisiting if the permission layer ever wants to see git invocations as
   structured facts.

6. **Live provider compatibility is PARTLY verified, and the split matters.** The
   generic harness's own network adapter — DeepSeek, M4 — has still never called
   the live API, so *that* claim remains unverified (see below). The
   threat-hunting evidence adapter is a different matter and is now partly
   live-verified against a real Splunk server; see gap 7.

Threat-hunting specialization — gaps, all deliberate:

7. **No LIVE MCP — except the Splunk search path, which now has been run live.**
   Both adapters are implemented behind the existing provider
   interfaces — `SplunkMCPProvider` (TH6A) and `NotebookLMKnowledgeProvider`
   (TH6B) — and no consumer changed. The NotebookLM side has still never touched
   a real backend: no server binary, SDK or configuration exists, so its §24
   smoke test was skipped rather than passed. The **Splunk** side is no longer in
   that position. `scripts/live-splunk-smoke.ts` was run against **BOTSv1** on a
   lab MCP server and passed all six checks — index extent, sourcetype discovery
   with counts, a seven-day `tstats` aggregate, the recorded window equalling the
   requested one, the ground-truth hour at exactly **35,540** events, and an
   eight-day request refused before it reached the network. See
   `docs/threat-hunting/MCP-ADAPTER.md` §1, which records the status as
   **PARTLY — the search path, against BOTSv1**.

   That "partly" is load-bearing, and the four methods it excludes are named
   rather than implied: `profileFields`, `estimateSearch`, `runEvidenceSearch` and
   `lookupDetection` have scripted and injected-fetch tests only. The transport's
   `ping` has no verification statement at all. A green search path does not
   exercise their wire assumptions, so they remain **offline-tested, not
   live-verified**, and `NotebookLMKnowledgeProvider` remains so in its entirety.
   The two requirements a real evidence adapter must not lose are documented in
   `docs/threat-hunting/EVIDENCE-PLANE.md`: coverage (not just existence) and
   sample values, since both feed the §10 mismatch detection.

8. **TH6C reconciles two planes that are both synthetic here.** The
   `ReconciliationEngine` is deterministic and fully tested, but every
   reconciliation it has performed in this repo was between
   `FakeKnowledgeProvider` and `FakeSplunkProvider`. That is enough to prove the
   POLICY — the state vocabulary, the execution gate, the retention bound, the
   snapshot immutability — and not enough to prove it against a real enterprise's
   drift. Two requirements are unimplementable as literally written against the
   current provider surface, and both were resolved with the user by adding
   explicit vocabulary rather than inferring a relation from evidence:

   - **§8's rename link is DECLARED, not inferred.** No rename/supersede relation
     existed on the knowledge plane, so `FieldKnowledge` gained `renamedTo`. A
     reconciler that correlated "documented name absent + similarly-named field
     present" would be inferring a relation from evidence, which §16's spirit
     argues against.
   - **§10's acceleration claim has no probe.** `SplunkProvider` exposes no
     data-model capability probe, so `SplunkEnvironmentProfile.dataModelCapabilities`
     was added and **nothing populates it**. Every acceleration claim is therefore
     unverified and the `tstats` gate refuses — the honest state, and visible in
     the type rather than implied by an absence.

   See `docs/threat-hunting/RECONCILIATION.md`.

9. **`ThreatInterpreter` is rule-based, not model-based.** It recognises the
   patterns it was written for and reports an `uncertainty` note for everything
   else rather than silently producing an empty behaviour. This is honest but
   narrow: a threat description outside its vocabulary produces a thin
   hypothesis. Replacing it with an LLM is a natural later step, and the
   `ThreatBehavior` contract is where it would plug in.

10. **`DetectionCandidate` is never deployed.** Its `status` is `candidate` and
   nothing writes it to a detection store, by design (§22).

11. **One synthetic enterprise.** The fixture describes a single small estate.
    Scale-dependent behaviour — a hunt over hundreds of indexes, or a budget that
    genuinely binds on volume — is therefore not exercised. The §26 G test works
    around this by setting a tight budget, because the fixture has only nine
    distinct rows and a budget-sized cap would never have bound.

---

## Milestone status

| Milestone | Status | Note |
|---|---|---|
| M0 — scaffold, types, purity boundaries | **complete** | strict typecheck clean; the generic core suite has been green and unmodified since |
| M1 — FakeProvider + AgentLoop | **complete** | text and tool-call scripts, retries, transitions |
| M2 — tool runtime + permissions | **complete** | Read/Write/Edit/Glob/Grep/Bash, fail-closed coordinator |
| M3 — multi-turn lifecycle | **complete** | the deterministic end-to-end test passes |
| M4 — DeepSeek adapter | **implemented, NOT verified live** | see below |

The threat-hunting specialization (separate slice, `docs/threat-hunting/`):

| Milestone | Status | Note |
|---|---|---|
| TH0 — types, provenance, threat input | **complete** | §3, §4 |
| TH1 — two planes: knowledge + evidence providers | **complete** | §7, §8, §10 |
| TH2 — mapping, intent, planner, optimizer, guard | **complete** | §11–§16 |
| TH3 — reducer, ledger, analyzer | **complete** | §19–§21 |
| TH4 — detection builder + overlap analysis | **complete** | §22–§24 |
| TH5 — synthetic E2E, efficiency tests, docs | **complete** | §25, §26, §30 |
| TH6A — Splunk MCP evidence adapter | **complete; search path live-verified against BOTSv1** | §28; [MCP-ADAPTER.md](threat-hunting/MCP-ADAPTER.md) §1 — four methods remain offline-only |
| TH6B — NotebookLM knowledge adapter | **complete, offline-tested** | §28 |
| TH6C — knowledge/evidence reconciliation | **complete, offline-tested** | only synthetic planes exist |
| TH7A — action protocol + controller state machine | **complete, offline-tested** | §2, §6 |
| TH7B — scripted planner, offline E2E | **complete, offline-tested** | §7, §23 |
| TH7C — structured model planner adapter | **complete, offline-tested — no live call made** | §3–§11 |
| TH7D — adversarial, budget, loop, degraded-plane, cancellation closure | **complete, offline-tested** | §13–§36 |
| DET-01 — detection engineering pipeline (IR → compile → validate → backtest → proposal → human decision) | **complete, offline-tested** | [DET-01-COMPLETION.md](milestones/DET-01-COMPLETION.md) · tag `v0.4.0-det-01` |
| PEAK-01 — the hunt program layer (backlog, gap register, metrics, report) | **complete, offline-tested** | [HUNT-PROGRAM.md](threat-hunting/HUNT-PROGRAM.md) |
| PEAK-02 — baseline / EDA hunting | **complete, offline-tested** | [BASELINE-HUNT.md](threat-hunting/BASELINE-HUNT.md) |
| LIVE-01 Phase D — the MCP HTTP client | **complete, offline-tested** | [LIVE-01-RUNTIME-DECISION.md](LIVE-01-RUNTIME-DECISION.md) §8 — hand-written over Node built-ins, so the zero-dependency invariant survives |
| Live verification against a Splunk server | **PARTLY — the search path, against BOTSv1** | [MCP-ADAPTER.md](threat-hunting/MCP-ADAPTER.md) §1. `scripts/live-splunk-smoke.ts` green on six checks; `profileFields`, `estimateSearch`, `runEvidenceSearch`, `lookupDetection` and transport `ping` not exercised |
| Live verification against a NotebookLM server | **not started — no server available** | LIVE-02; the §24 smoke test was skipped, not passed |
| LIVE-01 S0–S9 (the full probe suite) | **never executed** | §24, §27; unschedulable while C1–C3 (deployed server, reachable endpoint, credential) are unmet |

**M4 is deliberately not marked complete.** The adapter is written against the
public DeepSeek API contract, verified from the official documentation rather
than from memory, and covered by 13 offline tests that assert the request body,
the SSE reassembly of fragmented tool calls, the error vocabulary, and that the
API key never leaves the `Authorization` header. What has **not** happened is a
call to the live API: no `DEEPSEEK_API_KEY` was present in the environment, so
`npm run live:deepseek` reported SKIPPED.

Per the task's own instruction — *do not mark M4 complete if live/tool-call
compatibility has not been verified* — M4 stays open until someone runs:

```bash
DEEPSEEK_API_KEY=... npm run live:deepseek
```

That script checks a text completion, a real tool call, the streaming shape, and
key hygiene. It prints no credential and dumps no request payload.

---

## Secret handling

- Configuration is **environment-only**: `DEEPSEEK_API_KEY`, `DEEPSEEK_MODEL`,
  `DEEPSEEK_BASE_URL`. `.env.example` lists them with **empty values**; no `.env`
  is committed.
- The key is used in exactly one place — the `Authorization` header in
  `src/providers/deepseek.ts`. It is never placed in a URL, never logged, and
  never included in an error message (asserted by test).
- `src/util/redact.ts` is the single chokepoint for anything the CLI writes.
  `redactSecrets` handles `Authorization` headers, bare bearer tokens, provider
  key shapes, `api_key=`-style assignments, cookies, and PEM blocks. It is
  deliberately over-eager, and 12 tests cover both directions — including a guard
  against over-redacting ordinary output.
- A missing key produces an error naming the **variable**, never a value, and
  exits with code 2 before any UI starts.

---

## Deviations from the suggested commit sequence

The work was committed in the suggested five steps. One structural note: the
`read` tool's `resultSizeLimit` (512 KiB) and its line limit (default 200, max
5000) are independent constraints, and either can bind first. That matters when
testing truncation — a tall file hits the *line* limit long before the byte
limit, so the size-limit test uses a wide file instead. This is documented in the
test rather than in the design docs, since it is a property of the tool's two
parameters interacting, not of the specification.
