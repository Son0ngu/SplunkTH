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

## 5. Live gaps found by the final audit

These block a live BOTSv1 hunt. They are findings, not regressions:

1. **`profileFields` cannot discover raw fields.** With no field list
   configured, it returns nothing; with a list, its tstats numerator sees only
   indexed fields (`host`, `source`, `sourcetype`). Raw extracted fields
   (`dest`, `src`, `Image`, `CommandLine`) report 0 coverage. Live field
   mapping therefore has no usable coverage reading.
2. **tstats sourcetype names are not raw-search sourcetype names.** Discovery
   reports `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`; raw search
   matches `sourcetype=XmlWinEventLog` (the full name lives in `source`). A hunt
   built on the discovered name returns 0 rows. `| metadata type=sourcetypes`
   returns the raw names and is the better discovery source.
3. **Concept → sourcetype is a fixed candidate list.** The mapper resolves
   `process creation` only against `acme:process`, `process`,
   `endpoint:process`. A real estate's names need an enterprise mapping
   mechanism — the knowledge plane does not currently carry a concept
   association.
4. **Role matching is case-sensitive.** Candidates are lowercase (`image`,
   `command_line`); BOTS fields are capitalized (`Image`, `CommandLine`). The
   observed spelling must win, matched case-insensitively.

None of these is a silent failure: the hunt reports `inconclusive` /
`insufficient-environment` rather than a false `refuted`. But a live BOTS hunt
is not yet possible.

## 6. Verified / unverified, stated plainly

| Claim | Status |
|---|---|
| Offline suite | **1205 tests / 265 suites, 0 fail**; typecheck exit 0 |
| Hunt → proposal, program, baseline | verified offline, end-to-end |
| Splunk MCP wire: ping, indexes, sourcetypes, aggregate, time contract, guard | **verified live against BOTSv1** |
| Splunk MCP: `profileFields` usable live | **NO** — see §5.1 |
| Splunk raw evidence through a mapped hunt | **NO** — §5.1–5.2 |
| Live NotebookLM / knowledge plane | **NO** — adapter implemented and offline-tested only |
| Live DeepSeek model planner | **NO** — no key exercised |

## 7. Next milestone to a live hunt

1. Discover raw sourcetypes with `| metadata type=sourcetypes`.
2. Discover field names with `search … | fieldsummary maxvals=0 | fields field`,
   then measure coverage with one raw
   `… | stats count as total, count(f1) as f1, …` over the same window.
3. Match role candidates case-insensitively and use the observed spelling.
4. Carry concept → index/sourcetype associations in the knowledge plane, so an
   enterprise names its own layout instead of the mapper guessing.
5. Re-run a live hunt on BOTSv1 and record the proposal's backtest.

Until then, the MVP is the offline product above; the live wire is verified, the
live hunt is not.
