# MVP — what runs today, and what was verified live

**Date:** 2026-11-09
**Branch:** `splunkth/th7-autonomous-hunt`
**Live estate checked:** `splunk@192.168.237.131`, Splunk 10.4.1 (container
`splunk/splunk:10.4.1`), index `botsv1` — 33,413,777 events,
2016-08-01 → 2016-08-29. The MCP server is
`@tocharianou/splunk-mcp` on `127.0.0.1:3008/mcp`, reached through an SSH
tunnel.

---

## 1. What the MVP is

A deterministic threat-hunting and detection-engineering CLI:

| Command | What it does |
|---|---|
| `--hunt-run <threat.json>` | controller → builder → IR → validator → compiler → disjoint backtest → proposal file |
| `--program record\|report --store <file>` | one hunt into a program store; the derived register, metrics and report read back |
| `--baseline --index <i> --concept <c>` | one bounded estate profile, with outlier reasons |
| `/data-collect <field>` | which index/sourcetype exposes a field, with coverage and samples |
| `/data-all` | every index, its sourcetypes, and the accelerated data models the knowledge plane documents |

The model never supplies SPL. There is no publish/deploy path. A proposal
stops at `awaiting-human`; only a named reviewer's decision produces an
approved artifact.

## 2. Run the MVP offline

```bash
npm install          # dev dependencies only; zero runtime dependencies
npm run typecheck    # tsc --noEmit
npm test             # offline, deterministic
npm run mvp:demo     # the whole product in one run, synthetic estate
```

`npm run mvp:demo` exercises data-all, data-collect, baseline, one hunt to a
proposal, and a program record + report. It writes artifacts to a temporary
directory and says `OFFLINE / SYNTHETIC` at the top. Nothing is contacted.

The same commands are available individually:

```bash
node src/cli/main.ts --hunt-run threat.json --provider fake \
  --no-exclusions-justification "why this rule has no in-query exclusion"
node src/cli/main.ts --program report --store program.json
node src/cli/main.ts --baseline --index endpoint --concept "process creation"
```

## 3. Run the data commands against a live estate

There is no synthetic fallback for these. They require an MCP endpoint:

```bash
# .env
SPLUNK_MCP_ENDPOINT=http://127.0.0.1:3008/mcp
SPLUNK_MCP_INDEXES=botsv1
SPLUNK_MCP_ESTATE_WINDOW=2016-08-01T00:00:00Z,2016-08-29T05:58:59Z
```

```bash
node --env-file-if-exists=.env scripts/data-all.ts
node --env-file-if-exists=.env scripts/data-collect.ts process_name --index botsv1
```

`/data-collect` and `/data-all` are the Claude Code project commands that run
the same scripts.

## 4. Verified live (2026-11-09)

`SPLUNK_MCP_ENDPOINT=… node scripts/live-splunk-smoke.ts` — **all checks
passed** against BOTSv1:

| Surface | Result |
|---|---|
| `ping` (`splunk_health_check`) | ok |
| `listIndexes` / `discoverIndexes` | `botsv1`, 33,413,777 events, extent 2016-08-01 → 2016-08-29 survives into `LiveIndex` |
| `discoverSourcetypes` | 15 names with counts; the empty-count defect stays fixed |
| `runAggregateSearch` over 7 days | 7,171,970 events, 15 rows, outcome `complete` |
| The reported window | equals the requested window exactly |
| Ground-truth hour 2016-08-01 00:00–01:00 | **35,540** events, the measured figure |
| QueryGuard | an 8-day window is refused before anything reaches the network |
| `data-all` live | index + 15 sourcetypes listed; accelerated models correctly reported UNKNOWN (no knowledge provider) |

The seven-day **ceiling** and the **absolute window** contract are real against a
live server, not only against the fake.

## 5. Live path — fixed, and where it still stops

The four gaps from the first audit were fixed on 2026-11-09:

1. **Raw sourcetypes are discovered with `| metadata type=sourcetypes`**, with
   `totalCount` and `lastTime`; the tstats names that raw search cannot match are
   gone from discovery.
2. **Fields are discovered with `fieldsummary`** and their coverage is measured
   from the returned count over the measured population, with bounded sample
   values. Raw fields (`Image`, `CommandLine`, `new_process_name`, `dest`) now
   profile at their real coverage.
3. **Role matching is case-insensitive and prefers the populated spelling**;
   `coversConcepts` on `SourcetypeKnowledge` lets the enterprise name its own
   layout (`WinEventLog` carries process creation), and the mapper uses the
   observed field names (`new_process_name`, `Process_Command_Line`,
   `ComputerName`).
4. **Profiling and query windows anchor at the sourcetype's last event** when the
   estate's end does not reach it, and raw-evidence projections are emitted as a
   PIPED, deduped `| fields` command. The aggregate/evidence entity extraction
   now uses the intent's physical group-by columns rather than the synthetic
   `host_name` vocabulary.

With those, `scripts/live-bots-hunt.ts` runs the whole loop against BOTSv1:
discovery, field profiling, mapping, a real aggregate (hundreds of events), a
real evidence retrieval, and a verdict. The verdicts for the hypotheses tried
were **`inconclusive`**, not `supported`: the analyzer requires a distinguishing
indicator (download/concealment marker, populated file surface, or credential
marker) on at least two hosts, and the tested BOTSv1 hypotheses did not meet
that bar. **No proposal was written, and none was fabricated.** That is the
analyzer working as designed.

The remaining work is a product decision, not a plumbing defect: choose a
BOTSv1 scenario whose indicator genuinely appears across hosts, or configure a
lab analyzer with a documented single-host threshold. The offline proposal path
is unchanged and fully tested.

## 6. Verified / unverified, stated plainly

| Claim | Status |
|---|---|
| Offline suite | **1210 tests / 268 suites, 0 fail**; typecheck exit 0 |
| Hunt → proposal, program, baseline | verified offline, end-to-end |
| Splunk MCP wire: ping, indexes, sourcetypes, aggregate, time contract, guard | **verified live against BOTSv1** |
| Splunk MCP: raw field discovery and coverage | **verified live** (BOTSv1 `WinEventLog`, 200 fields) |
| Live autonomous hunt reaches aggregate + evidence | **verified live** |
| Live autonomous hunt supported → proposal | **NO** — the tested hypotheses end `inconclusive`; no proposal is written |
| Live NotebookLM / knowledge plane | **NO** — adapter implemented and offline-tested only |
| Live DeepSeek model planner | **NO** — no key exercised |

## 7. Next milestone

1. Pick or configure a BOTSv1 scenario whose distinguishing indicator is
   genuinely distributed across hosts, or record a lab decision for a
   single-host threshold; then the live proposal/backtest path is the same one
   the synthetic demo exercises.
2. The frontend can be built now against the offline, tested product; the live
   data commands and the live hunt script are the integration points.

Until then, the MVP is the offline product above; the live wire and live
discovery are verified, the live *supported* hunt is not.
