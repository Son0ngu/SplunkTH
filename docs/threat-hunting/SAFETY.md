# Safety, honesty and scope

> What this system refuses to do, and why each refusal is structural rather than
> aspirational.

---

## The four claims that must not be made falsely

Every safety property in this specialization reduces to one of these. Each is
enforced by a mechanism, not by a prompt.

### 1. "This query is safe to run"

**Enforced by:** `GuardedSearch` is the only search input type, and `"DENY"` is not
a member of its `guardStatus` — so a query the guard refused cannot be expressed as
an executable search. The pipeline's constructor, `HuntOrchestrator.execute`, takes
the status from a real `QueryGuard.evaluate` call and throws on `DENY` (§16).

The model cannot express arbitrary SPL: no tool takes a query string, and a `DENY`
on the pipeline path is a thrown error rather than a hint the caller may ignore.

**The claim this section previously made and no longer could.** It said
`HuntOrchestrator.execute` is the only constructor of a `GuardedSearch`, that "the
model cannot express an unguarded search", and that "there is no model-facing
search tool." The first two were false: there are five constructors, and three
model-facing tools do run searches. For a time those three marked their own query
`"ALLOW"` without calling `QueryGuard.evaluate`, so the guard's independent check was
absent on that path, and the module had no tests. **GUARD-01 fixed that** — the three
tools now evaluate the guard through `admitSearch` and refuse on `DENY`, and the
module has its first 13 tests. What never changed is the narrower claim the third
sentence got wrong by phrasing: the tools take structured parameters, so no arbitrary
SPL can be expressed, and the permission layer still sees the indexes they name.
The record is in [docs/BACKLOG.md](../BACKLOG.md).

### 2. "The behaviour is present in this enterprise"

**Enforced by:** the analyzer attributes findings to indicators and hosts, not to
volume (§21).

Volume never supports. `host-001` runs benign administrative PowerShell on a
schedule, so a hunt that counted returned hosts would name it alongside `host-014`
and `host-022` — which is exactly why the benign producer is planted in the
fixture. Support also requires the indicator on at least
`minDistinctHostsForSupport` (default 2) hosts: one host is as consistent with a
user installing software as with the described behaviour.

### 3. "We looked and it was not there"

**Enforced by:** the null-result branch reads coverage *before* it reports a
verdict (§21).

```
no rows + coverage insufficient → inconclusive
no rows + coverage usable       → refuted
```

**This is the most important branch in the codebase.** "We looked and it was not
there" and "we could not look" both produce an empty result set, and an
assessment that conflates them reports a negative finding it has not earned.
The distinction is invisible from the outside — both produce an unsupported
verdict and no detection — which is why it has a dedicated test.

A real defect was found here during this build: `#coverageInsufficient` returned
`""` when the mapper had certified no concept, and `join("; ")` on an empty array
produces an empty string. Since the caller tests it with `if (coverageInsufficient)`,
the empty string read as *"coverage was fine"* — so every hunt where nothing
mapped reported **refuted** rather than **inconclusive**. The function now never
returns an empty string, and `tests/threat-hunting/domain-model.test.ts` pins it.

### 4. "This detection is ready"

**Enforced by:** `DetectionCandidate.status === "candidate"` (§22).

§22: "Do NOT call it production-ready." The type says `candidate`; nothing in
this repository deploys it anywhere.

---

## A detection is not a hunt query (§23)

The failure §23 names: taking the SPL that worked during the hunt, renaming it,
and calling it a rule.

```
search index=endpoint sourcetype=acme:process process_name=powershell.exe
```

That fires on **every** PowerShell execution in the enterprise. It is a hunt
query — appropriate for asking "is this here?", useless as an alert.

`DetectionBuilder` therefore **constructs** a rule rather than copying one, and:

- it refuses to build at all with no supporting evidence (returns `undefined`
  rather than throwing, so the caller must handle the refusal);
- it refuses when the overlap analysis reports `covered` or `duplicate-risk` —
  both mean "do not generate" (§24);
- the candidate must name a **discriminating condition**, not merely a process.
  For the synthetic scenario that is `process_command_line` matching
  `DownloadString|DownloadFile|Invoke-WebRequest|IEX`;
- `huntVersusDetection.whyNotIdentical` must say something specific, and
  `isCopiedHuntQuery()` checks that the detection is not the hunt query with
  whitespace normalised.

The candidate also states its **known false positives**, its **assumptions** and
its **validation plan** with success criteria and a proposed lookback. A rule
that cannot say what will fire it wrongly has been extracted, not designed.

---

## Scope boundaries (explicit, not implied)

| Not done | Why |
|---|---|
| Live NotebookLM MCP | §28 — offline-first; a live provider would make the loop untestable |
| Live Splunk MCP | §28 — same reason |
| Fetching, scraping or running a PoC | §4 — PoC text comes from the analyst. With `SPLUNKTH_POC_LOOKUP=on` (off by default) a lab kit's research reads NVD, the GitHub advisory database, the CVE Program record and at most three patches a public reference names, from fixed hosts with URLs built by code (`planning/poc-research.ts`); a reference tagged as an exploit is shown, never fetched. Each lookup tells those services which CVE this organisation is looking at, unlike enriching every CVE (`HUONG-PHAT-TRIEN.md` §3); only the CVE id and a public `owner/repo/commit` leave |
| Merging knowledge and evidence into one retrieval | §2 — "Never merge the two concepts into one untyped RAG blob" |
| `search(spl)` as a model-facing capability | §8, §17 |
| `splunk_search` / `run_any_spl` tools | §17 |
| Auto-rewriting every query to `tstats` | §14 — four admission gates instead |
| Calling a candidate production-ready | §22 |
| Modifying the generic core | §0 — the core is closed |

---

## Data handling

**No real enterprise data is in this repository**, and none is required to run
it (§29).

| Category | Policy |
|---|---|
| Indexes | `endpoint` etc. — generic names only |
| Sourcetypes | `acme:*` — the fixture's fictional vendor |
| Hosts | `host-001`, `host-014`, `host-022` — enumerated, no hostname shape |
| Users | `user-a`, `user-b`, `user-c` |
| IPs | `192.0.2.10` — TEST-NET-1 (RFC 5737), reserved for documentation, never routable |
| Detection rules | invented for the fixture |
| Credentials | none; the offline loop needs no API key |

The `research/` directory is git-ignored and must never be published. `.env` is
git-ignored; `.env.example` carries **empty values only**. No credential value,
`Authorization` header or raw confidential payload is ever printed in logs,
errors, reports or console output — `src/util/redact.ts` is the single chokepoint
for anything the CLI writes.

---

## What "deterministic" buys

The same threat input produces the same `DetectionCandidate` on every run. That
is not a nicety — it is what makes it possible to assert on **decisions** rather
than on SPL text.

`tests/threat-hunting/synthetic-hunt.test.ts` asserts which concepts were
examined, which stage ran, what the guard returned, whether the candidate's own
`huntVersusDetection` explains the difference, and whether the rule names a
discriminating condition. Asserting on the SPL string instead would be brittle
*and* would pass against a pipeline that produced the right string for the wrong
reason.
