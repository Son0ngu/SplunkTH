# Implementation status — generic harness core (M0–M4)

This document records what is **actually built and running**, as distinct from
what the design documents in `design/` specify. Where the two differ, the
difference is called out below rather than smoothed over.

Scope: this is the **provider-independent generic harness core**. The Splunk
threat-hunting specialization (MCP integration, query planning, detection
building) is **not implemented** — that is a separate, later milestone and no
Splunk domain code exists in this repository.

---

## How to run it

Requires **Node.js ≥ 23.6** (Node 26 is what this was developed and tested on).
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

67 tests across 9 files, all offline and deterministic. The central one is
`tests/multi-turn.test.ts`: it drives `FakeProvider → AgentLoop → ToolRuntime →
PermissionCoordinator → Read → tool_result → the NEXT provider request → final
answer`, and asserts that the `tool_result` genuinely reaches the second request
(not merely that a result was produced).

---

## Design decisions taken during implementation

The instruction was not to reopen architecture, and not to invent it silently.
These are the places where the design as written could not be implemented
literally, with the minimum correction and the reason.

### 1. `WorkspaceWriteBoundary` anchors on the resolved **target**

`design/PERMISSIONS.md` §7 describes `isInside(anchor, workspaceRoot)` where
`anchor = canonicalParentPath ?? canonicalPath`. Implemented literally that
**falsely denies a write to a file directly inside the workspace root**:
`<ws>/file.txt` and `<ws>` have the same length, so a strictly-inside check
fails on the boundary case.

Correction: `isInsideOrEqual` (`src/permissions/path-safety.ts`), anchored on
`resource.resolvedPath`. This subsumes the original intent and adds symlink
escape defence, because `resolvedPath` already has symlinks resolved in every
existing ancestor. `isInside` is kept as the strict form and is used where a
component boundary genuinely must exclude equality.

This is the one change that alters a *safety-relevant* message rather than merely
a mechanism, so it is the one worth reviewing most closely.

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

1. **Transcription order of a tool_result message.** `SessionManager` commits
   assistant turns as they stream past and appends the tool_result message after
   `loop.run` resolves. The transcript therefore reads `assistant`, `assistant`,
   `tool_result` — not causally interleaved. **The wire request is correct** (the
   second provider request carries the pairing properly); only the persisted
   transcript order is off. `tests/multi-turn.test.ts` pins the current
   behaviour with a comment, so a fix is a deliberate change rather than a silent
   drift. Real fix: have the loop hand back commit points, or have the manager
   interleave tool_result messages as they complete.

2. **`ContextAssembler` constructs three things rather than harvesting them.**
   The system prompt, the `tool_result` user messages, and the (empty) compaction
   range are built by the assembler. There are no `Attachment` or
   `CompactSummary` entry kinds in the MVP transcript, so a later attachment
   feature needs a transcript kind it does not yet have.

3. **`CompactionEngine` is not implemented.** `CONTEXT_TOO_LONG` is classified as
   a COMPACT signal, but the loop has no compaction path, so a context overflow
   surfaces as an error rather than a summarization. `AgentLoop.run` takes a
   `purpose` parameter that is always `"conversation"` at present, kept so the
   call site need not change when compaction lands.

4. **No persistent rule store.** Approvals are per-session in memory. The default
   resolver is `DenyAllApprovalResolver`; nothing auto-approves.

5. **`GitStatus` / `GitDiff` tools are absent.** Deliberate: `Bash` covers them,
   and a tool that shells out to git adds a process-spawn path for little gain.
   Worth revisiting if the permission layer ever wants to see git invocations as
   structured facts.

6. **Live provider compatibility is UNVERIFIED.** See below.

---

## Milestone status

| Milestone | Status | Note |
|---|---|---|
| M0 — scaffold, types, purity boundaries | **complete** | 67 offline tests green, strict typecheck clean |
| M1 — FakeProvider + AgentLoop | **complete** | text and tool-call scripts, retries, transitions |
| M2 — tool runtime + permissions | **complete** | Read/Write/Edit/Glob/Grep/Bash, fail-closed coordinator |
| M3 — multi-turn lifecycle | **complete** | the deterministic end-to-end test passes |
| M4 — DeepSeek adapter | **implemented, NOT verified live** | see below |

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
