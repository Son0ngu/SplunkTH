# LIVE-01 Phase B — Runtime Decision

> **Status: DECISION DOCUMENT ONLY. No code, no dependency, no configuration and
> no environment variable is added by this document.** It records what was
> discovered, what the options cost, and which decisions are still open.

Predecessors: [LIVE-01-PLAN.md](LIVE-01-PLAN.md) (the smoke-test plan) and the
Phase A discovery (this document's §1, which is its output). The BACKLOG entry
states the intent.

**Nothing here is live-verified.** No Splunk server has been contacted. Phase A
established that LIVE-01 is blocked by missing environment; Phase B decides what
would have to be true for that block to lift.

---

## 1. What Phase A established

Read-only discovery, no code written:

- **No server is installed.** Nothing on `PATH`, no npm global, no Python
  package (`mcp`, `splunklib` absent).
- **No credentials, no configuration.** No `.env` in the repository; no
  `SPLUNK_*` or `MCP_*` variables set in this environment.
- **No estate.** No Splunk instance host is configured anywhere.
- **Third-party implementations exist and are discoverable on npm.** No
  first-party one: `@splunk/mcp-server` returns 404.
- **The wire is one generic search tool.** Confirmed against a real
  implementation, not just described — see §2. This is the assumption
  `MCP-ADAPTER.md` §2's entire design rests on, and it held.

---

## 2. Comparison of available implementations

Three candidates, all third-party, all Apache-2.0 or ISC. Facts below are from
registry metadata and from unpacking each tarball **without installing it**.

| | `splunk-mcp` | `@tocharianou/splunk-mcp` | `@iflow-mcp/rsfl-splunk-mcp-server` |
|---|---|---|---|
| Version | 0.4.1 | 1.0.1 | 1.0.0 |
| License | Apache-2.0 | Apache-2.0 | ISC |
| Last publish | 2026-01-07 | **2026-08-26** | 2026-03-16 |
| Transport | **stdio only** | **stdio + HTTP** (`MCP_TRANSPORT`) | stdio |
| `@modelcontextprotocol/sdk` | `^1.25.1` | `1.23.0` (pinned) | **`^0.4.0`** (far behind) |
| Other runtime deps | `axios`, `dotenv`, `zod` | `axios`, `express` 5, `@types/express`, `dotenv`, `zod`, **`tiktoken`** | **`splunk-sdk`** |
| Tool count | 11 | 6 | not extracted |
| Est. install weight | ~4 packages | ~8 packages, incl. Express + a tokenizer | light, but old SDK |

### Maintenance

`@tocharianou/splunk-mcp` is the most recently published (2026-08-26) and the
only candidate whose SDK pin is near current. `splunk-mcp` is eight months
stale. `@iflow-mcp/rsfl-splunk-mcp-server` sits on `@modelcontextprotocol/sdk`
`^0.4.0` while the current release is `1.31.0` — roughly thirty minor versions
behind, which for a wire-protocol library is a real incompatibility risk.

**All three are single-maintainer projects with no security review.** Because
the architecture below keeps them outside the trust boundary, this is a
deployment concern rather than a security one — but it is why §6 rejects
depending on any of them at build time.

### Transport

Only `@tocharianou/splunk-mcp` offers HTTP, selected at **runtime** by
`MCP_TRANSPORT ?? 'stdio'`:

```js
const transport = process.env.MCP_TRANSPORT ?? 'stdio';
if (transport === 'http') { /* Express + StreamableHTTPServerTransport on MCP_HTTP_PORT ?? 3008 */ }
else { const stdioTransport = new StdioServerTransport(); await server.connect(stdioTransport); }
```

This is the fact that shapes §3: the same binary serves both topologies, so the
architecture can change without changing the server.

### Dependency impact

`SplunkTH` today has **zero runtime dependencies** — `package.json` lists only
`@types/node` and `typescript` as devDependencies, and that is a load-bearing
property, not an accident.

Both viable candidates are Node packages, which creates a specific hazard:
**installing one would put a process inside this repository's own
`node_modules` that holds a generic `search_spl(sql)` capability.** §4's
containment requirement exists to make that a deliberate containment rather than
an accident of packaging.

### Security implications

Two findings that matter more than the packaging:

1. **None of these servers enforces read-only, scoping, or `index=*`
   restriction.** Phase A confirmed `search_splunk` passes `search_query`
   straight through with only `max_results` (default 100) and time defaults.
   Every restriction the guard provides is enforced by *our* `QueryGuard`
   upstream; a naive client pointed at one of these would happily run
   `index=*`.
2. **Token-shaped configuration is `SPLUNK_TOKEN` (Bearer) or
   `SPLUNK_USERNAME`/`SPLUNK_PASSWORD` (basic), against the REST API on port
   `8089`** — the management port, not a search port. These are *the
   implementations'* names, belonging to whichever one is chosen. They are
   recorded here as findings, **not adopted as this repository's variable
   names** — see §5.

---

## 3. Runtime architecture decision

Three options were considered.

| Option | Verdict |
|---|---|
| **A. Embedded stdio child process** — `SplunkTH` spawns the server as a child, speaks stdio | **Rejected** |
| **B. External MCP service** — the server is deployed independently; the client speaks HTTP to a URL | **RECOMMENDED** |
| **C. In-process library** — import the server's internals and call functions directly | **Rejected** |

### Why B

- **It keeps the generic capability out of this repository.** The server holds
  `search_splunk(search_query)`. Deployed externally, that capability lives on a
  host the operator controls, behind its own network boundary and its own
  `SPLUNK_TOKEN`. Embedded as a child process (A) or imported in-process (C), a
  process holding `search(spl)` runs inside `SplunkTH`'s own tree — and C is
  worse still, because importing the internals **bypasses the narrow transport
  entirely**, defeating the single containment `MCP-ADAPTER.md` §3 was built
  around.
- **stdio-child auth handling is worse, and the OS has no mechanism to help.**
  A child inherits the parent's environment, which pushes toward passing the
  Splunk credential through the process environment. The operating system offers
  no restriction that stops a child process from reading a shared environment
  (§4).
- **No process lifetime coupling.** A stdio server dies with its parent; an
  external service survives a `SplunkTH` restart, and its health is observable
  without starting a hunt.
- **The choice is not forced by the server.** Because `@tocharianou/splunk-mcp`
  already serves HTTP, B needs no stdio→HTTP shim. **It does need patches, and an
  earlier version of this line said "without patching anything", which the live
  work disproved.** `1.0.1` as published cannot serve any spec-compliant MCP
  client over HTTP: `handleRequest` drops `parsedBody` after `express.json()` has
  drained the stream (every POST is `-32700`), a set `sessionIdGenerator` selects
  the SDK's stateful mode, and `app.listen(port, …)` binds **every** interface
  while the process holds the Splunk admin credential. The deployment patches all
  three; see [BACKLOG.md](BACKLOG.md) for the table and the security note. The
  decision between A and B is unchanged — B still avoids the shim — but "no
  patching" was wrong and is corrected here rather than quietly deleted.

### The one advantage A has, stated honestly

A stdio child process needs **no new inbound network surface** — no port
opened, no service to secure. An external HTTP service exposes an endpoint that
must itself be protected. That is a real cost of B, and it is why §4 requires the
HTTP endpoint to be loopback-bound or network-restricted: the transport becomes
the attack surface the process boundary removed.

### What this decision does NOT require

No MCP server is to be installed, deployed, or depended on by this repository at
this time. §3 chooses a *shape*; §6 explains why actualising it is deferred.

---

## 4. Minimal LIVE-01 environment contract

What must exist for the smoke tests in [LIVE-01-PLAN.md](LIVE-01-PLAN.md) §3 to
run at all.

### Required components

| Component | Required | Notes |
|---|---|---|
| A Splunk instance | **Yes** | Enterprise or Cloud; reachable from the MCP server, not necessarily from `SplunkTH` |
| A chosen MCP server, deployed | **Yes** | Serves `search_splunk` and discovery tools |
| Network path `SplunkTH` → MCP server | **Yes** | HTTP; loopback or restricted |
| A read-only, index-scoped Splunk account | **Yes** | The primary control — see below |
| Real telemetry with independent ground truth | **Yes** | LIVE-01-PLAN S3 compares a coverage figure against a number obtained another way |
| A real `discoveryIndexes` allowlist | **Yes** | Non-empty, or `SplunkMCPProvider`'s constructor throws |

### Credential ownership

**The single most important line in this document.**

- **The MCP server owns the Splunk credential. `SplunkTH` never holds one.**
  The operator configures the server with `SPLUNK_TOKEN` (or username/password);
  `SplunkTH` only knows the server's URL.
- This is what makes §3-B worth its cost: `SplunkTH`'s configuration contains no
  Splunk secret, so a compromise of `SplunkTH` does not yield Splunk access. A
  token in a stdio child's environment would be reachable by every process
  sharing that environment.
- **This does not remove the credential-handling invariants, it reduces their
  surface.** `redactSecrets` remains the chokepoint for anything the CLI writes,
  because server responses can still carry credential-shaped strings that must
  never reach a ledger record.

### Read-only requirements

Read-only is **entirely a property of the Splunk account.** Phase A confirmed no
candidate enforces it. Therefore:

- The account's role is scoped to exactly the indexes in `discoveryIndexes`,
  with search capability and **no** `admin`, `edit_*`, `list_*`-beyond-read, or
  index-management capabilities.
- **Do not use an admin account.** Beyond the obvious risk, an admin account
  makes LIVE-01's S1 index-scope check pass *vacuously* — it would report every
  index as visible and prove nothing about the allowlist.
- The account must be unable to create saved searches, alerts, or indexes, so a
  misconfigured run cannot modify an estate.

### No invented secrets

- **This document creates no `.env` entry and invents no variable name.** The
  names in §2 (`SPLUNK_TOKEN` etc.) belong to the third-party implementations.
  Adopting them is a consequence of choosing one and must be done deliberately,
  with empty values, at that point.
- `.env.example`'s existing placeholder —
  `SPLUNK_MCP_<NAME_FROM_THE_CHOSEN_IMPLEMENTATION>=` — stays the honest
  placeholder until an implementation is chosen.
- No credential is printed, logged, or placed in a ledger record; a missing
  credential produces an error naming the variable, never a value.

---

## 5. Repository changes required later

Ordered. §5.1 and §5.2's *client* question have since been answered by Phase D —
see §8 — but nothing else in this section is done, and this document does not do
it.

### 5.1 Dependencies — the decision that most needs deliberation

Options, none without cost:

| Approach | Cost |
|---|---|
| Depend on the server as a package | **Breaks the zero-runtime-dependency invariant**, and puts a `search(spl)` capability in `node_modules` — violating the spirit of `MCP-ADAPTER.md` §3 even if the narrow transport is respected in code |
| Write a minimal MCP client over HTTP + JSON | Adds a client implementation to maintain; the MCP handshake and streaming transport are non-trivial |
| Write a minimal client using only Node's built-ins (`fetch`, `JSON`) | Keeps the zero-dependency invariant; the most work, and the most likely to be subtly wrong about the protocol |

**Recommendation: keep the server out of `package.json` entirely (consistent
with §3-B), and decide the client separately.** The containment principle is that
the capability must not be reachable from this repository's code — so the
server should not be a dependency of this repository at all. Whether the
*client* is hand-written or built on `@modelcontextprotocol/sdk` is then a
separate, smaller question.

### 5.2 Transport implementation

- A concrete `SplunkMCPTransport` client, named after bounded operations
  (`listIndexes`, `listSourcetypes`, `profileFields`, `runBoundedQuery`, `ping`)
  — never after MCP tools.
- Each method normalizes an MCP response into the `Raw*` shapes in
  `src/threat-hunting/splunk/mcp/transport.ts`, returning `unknown` from
  `runBoundedQuery` so no wire type escapes.
- **The wire has six tools; the transport has five methods.** The mapping is not
  one-to-one: `listIndexes()` and `listSourcetypes()` both normalize from
  `get_indexes_and_sourcetypes` / `list_indexes`, and `profileFields` has no
  dedicated tool — it must be built from an aggregation through
  `runBoundedQuery`. That gap is a real implementation question, not a detail.

**This is now built — see §8.** The prediction above about the mapping gap held:
`profileFields` is synthesized from guarded bounded aggregates, one for the
denominator plus one per field, and it is the reason the count of queries on the
wire is N+1 rather than 1.

### 5.3 Configuration

- The server URL and `discoveryIndexes` allowlist, configured
  **programmatically** as `SplunkMCPProvider` already requires.
- Whatever variable name the chosen client uses for the server URL — **not
  proposed here.**
- **No Splunk credential in `SplunkTH` configuration** (§4).

**As built (§8):** the server URL is supplied through the client constructor,
and **no environment variable name was invented** — §4's rule and §20's hold.
`SplunkTH` holds no Splunk credential, and the client has no field in which one
could be placed.

### 5.4 Tests

- Contract tests against a **scripted** transport, mirroring the 40 existing
  adapter tests — these need no network.
- The smoke tests S0–S9 from [LIVE-01-PLAN.md](LIVE-01-PLAN.md), which require
  the live environment.
- A regression proving the live path still passes through `QueryGuard` and that
  `index=*` never reaches the transport (S9).
- An honest skip convention: if the environment is absent, a live test must
  report **SKIPPED** in the TAP output rather than passing silently. `grep -rn
  "process.env" tests/` currently returns zero hits, so the repository has no
  such convention yet — TH7's planned `DEEPSEEK_API_KEY` skip would establish it.

**As built (§8):** the convention now exists, and it was TH7 that established it.
`tests/threat-hunting/model-planner-live.test.ts` reads
`process.env.DEEPSEEK_API_KEY` and, when it is absent, emits
`t.diagnostic("SKIPPED: …")` and returns — so the live test reports **SKIPPED** in
the TAP output rather than passing silently. LIVE-01's own smoke tests have not
been written against it, because they still have no environment to skip *from*.

---

## 6. Unresolved decisions

Each blocks something specific. None is a detail.

| # | Decision | Blocks |
|---|---|---|
| **U1** | Which server implementation, if any | Everything. `@tocharianou/splunk-mcp` is the current best candidate (newest, HTTP-capable, near-current SDK) but is unvetted third-party code. |
| **U2** | Whether `SplunkTH` speaks MCP directly or the server runs behind a thin shim | The §3-B decision is reachable either way; a shim would keep MCP out of this repository's dependency graph but adds a component to operate. |
| **U3** | Whether the MCP server should be given MCP's newer OAuth-style auth instead of a static `SPLUNK_TOKEN` | Credential lifetime and rotation. Not decidable without knowing the deployment. |
| **U4** | Whether `profileFields()` can be served at all | **Resolved on paper and in code.** There is no dedicated profiling tool, so it must be synthesized from an aggregation — Phase D has done exactly that, over guarded bounded queries. What remains open is not *whether* it can be served but whether `tstats` is available and reliable on a real estate: the denominator now provably comes from the guarded path, and cannot be obtained live until one exists. See [LIVE-01-PROFILE-FEASIBILITY.md](LIVE-01-PROFILE-FEASIBILITY.md) §8. |
| **U5** | Which indexes, and what independent ground truth S3 checks coverage against | S1 and S3 cannot be evaluated without it. |
| **U6** | Whether a live probe would actually populate `dataModelCapabilities` and unblock the TH6C §10 `tstats` gate | BACKLOG says the gate is unreachable today. Whether LIVE-01 unblocks it depends on U4's answer. |
| **U7** | The client's dependency approach (§5.1) | Whether the zero-runtime-dependency invariant survives LIVE-01. |

---

## 7. Recommendation

**Proceed with §3-B (external MCP service, HTTP), with the Splunk credential
owned by the server and never held by `SplunkTH`** — and treat the client as the
only thing this repository owns.

For the server, `@tocharianou/splunk-mcp` is the best current candidate on
maintenance, transport and SDK recency, **subject to U1's vetting** — it is
single-maintainer, unreviewed, and would be positioned to receive a Splunk
credential with broad read access.

**Resolve U4 before scheduling any live run.** If `profileFields` cannot obtain
a denominator, LIVE-01's most important smoke test degrades from "verify §10's
coverage guarantee" to "confirm it is unreachable" — which is a useful finding,
but a different one, and it changes what the plan should assert. *(Phase D has
since built the denominator path — §8 — so what U4 now blocks is the live
confirmation, not the design.)*

---

## 8. Status after Phase D

Phase D implemented the concrete transport this document called for and named no
variable, added no dependency, and chose no server. §3's decision (§3-B, external
MCP service over HTTP, credential owned by the server) is unchanged and was not
re-opened.

| File | Role |
|---|---|
| `src/threat-hunting/splunk/mcp/http-client.ts` | MCP wire client — JSON-RPC 2.0 over Streamable HTTP. No Splunk knowledge. |
| `src/threat-hunting/splunk/mcp/splunk-mcp-client.ts` | `HttpSplunkMCPTransport` — the bounded-operation surface. No framing knowledge. |
| `tests/threat-hunting/splunk-mcp-http-client.test.ts` | 100 offline tests over an injected `fetch`. |

**§5.1's client question is answered the third way**, and it is worth recording
because it was the option this document rated "the most work, and the most likely
to be subtly wrong about the protocol": the client is **hand-written over Node's
built-ins** (`fetch`, `JSON`), so the zero-runtime-dependency invariant survives
LIVE-01. `@modelcontextprotocol/sdk` was not added. The risk this document named
was real — the handshake, the `Accept` header contract, `Mcp-Session-Id`, SSE
framing and cancellation were each a place to be subtly wrong — and the answer to
it was tests rather than a dependency: 100 of them, asserting on the requests
actually sent.

**The claims, kept apart (§27).**

- **Implemented:** yes. Both files compile under `tsc --noEmit`.
- **Offline-tested:** yes. No network in any test.
- **Live-verified:** **NO.** No server deployed, no endpoint configured, no
  credential used, S0–S9 not run. §6's U1–U3, U5–U7 stand exactly as written.

**And the closing statement above is now half-true, which is why it is being
amended rather than left to mislead.** The design is done; the deployment is not.
No dependency was added, no variable was named, no server was deployed, and no
live verification is claimed.
