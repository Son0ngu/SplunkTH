# Usage — every feature and how to use it

This document lists everything SplunkTH does and the exact way to use it from
the web UI, the command line and the REST API.

- [1. Configuration](#1-configuration)
- [2. Web UI](#2-web-ui)
- [3. Running a hunt](#3-running-a-hunt)
- [4. Command line](#4-command-line)
- [5. REST API](#5-rest-api)
- [6. Knowledge packs](#6-knowledge-packs)
- [7. Artifacts on disk](#7-artifacts-on-disk)
- [8. npm scripts](#8-npm-scripts)
- [9. Troubleshooting](#9-troubleshooting)

## 1. Configuration

Copy `.env.example` to `.env`. `.env` is git-ignored.

| Variable | Required | Meaning |
|---|---|---|
| `DEEPSEEK_API_KEY` | yes | Key for the planner model |
| `DEEPSEEK_MODEL` | no | Model id; adapter default otherwise |
| `DEEPSEEK_BASE_URL` | no | OpenAI-compatible base URL |
| `SPLUNK_MCP_ENDPOINT` | yes | Splunk MCP URL. `http://` only for loopback; remote must be `https://` |
| `SPLUNK_MCP_INDEXES` | yes | Comma-separated index allowlist. Wildcards are refused |
| `SPLUNK_MCP_ESTATE_WINDOW` | no | `earliest,latest` ISO instants for data whose "now" is not the wall clock |
| `SPLUNKTH_KNOWLEDGE_PACK` | no | Path to your estate's knowledge pack ([section 6](#6-knowledge-packs)) |
| `SPLUNKTH_UI_PORT` | no | UI port, default `4718` |
| `SPLUNKTH_UI_TOKEN` | no | Fixed UI token (16+ characters); random per run otherwise |

The Splunk credential belongs to the MCP server. SplunkTH is only told an
endpoint. If that server listens on the Splunk host's loopback, forward it:

```bash
ssh -N -L 127.0.0.1:3008:127.0.0.1:3008 user@splunk-host
```

## 2. Web UI

Start it with `npm run frontend` and open `http://127.0.0.1:4718/`.
`Ctrl/⌘+K` opens the navigation palette; the button at the top right switches
between the dark and light themes.

| Screen | Use it to |
|---|---|
| **Overview** | See readiness, run counts, the review queue, seven-day activity and recent runs |
| **Agent hunts** | Submit a threat brief, watch the live trace, cancel a run, hand a run to the program |
| **Decision queue** | Approve, scope-approve, send back or deny a plan or an exact guarded query |
| **Proposals** | Read a detection proposal's rule, validation and backtest; record a review |
| **Program** | Read executions, candidates, the gap register and the report; record a program hunt |
| **Data plane** | Discover live indexes and sourcetypes; find which sourcetypes carry a field |
| **Baseline** | Run one bounded behavioural profile and read its outliers |
| **System status** | Check evidence, model and knowledge readiness and the active limits |

### Agent hunts

1. Fill in **Threat ID**, **Source type**, **Investigation title** and **Threat
   context**. Describe behaviour and the question; do not write SPL.
2. Press **Start agent hunt**. The run is durable from that moment: closing the
   tab does not stop it.
3. The run pauses at `awaiting-plan-approval`. Follow **Review SOC decision**.
4. Watch the trace. The chips filter it into Planner, Permission, Query and
   Analysis events. Each query line shows the exact guard-approved SPL.
5. When the run ends, the result shows the verdict. An inconclusive run shows
   what was checked, the evidence and its limits, why it was not proven, and
   the next SOC action.

### Decision queue

Each card shows the reason, indexes, lookback, remaining budget, risk flags, the
exact guarded SPL and a request digest. Enter an operator id and a comment, then
choose:

| Button | Effect |
|---|---|
| Approve plan / Allow exact query once | Authorises this one request |
| Allow matching scope | Authorises later requests with the same scope in this run |
| Request revision | Returns a plan; add SOC context to get a new one |
| Deny | Refuses the request; the run records the denial |

A decision made against an out-of-date run revision is refused and the queue
reloads.

### Proposals

Open a proposal to see the rule, its validation result, the backtest over a
window disjoint from the hunt's own, and the existing-detection reading. Record
`approve`, `reject` or `needs-work` with a reviewer id. A review is immutable for
that proposal digest. Nothing is deployed.

## 3. Running a hunt

A threat document is JSON:

```json
{
  "id": "intel-2026-014",
  "kind": "threat-intelligence",
  "title": "High-volume vulnerability scanning against public web applications",
  "text": "Hunt HTTP telemetry for external sources with abnormally high request volume, broad URI coverage or repeated requests to administrative paths."
}
```

`kind` is one of `threat-intelligence`, `cve`, `poc`, `idea`, `existing-rule`.

### What the agent may do

The planner chooses one action per turn from a closed set:

| Action | Purpose |
|---|---|
| `FORM_HYPOTHESIS` | State the falsifiable claim, its observables and benign alternatives |
| `REFINE_HYPOTHESIS` | Revise the claim; the earlier wording is kept |
| `LOOKUP_KNOWLEDGE` | Ask the knowledge plane about telemetry, fields, detections |
| `VERIFY_TELEMETRY` | Profile live sourcetypes and fields for the needed concepts |
| `RUN_AGGREGATE_SEARCH` | Count by a dimension; results arrive ranked with outlier statistics |
| `RUN_EVIDENCE_SEARCH` | Retrieve a bounded raw sample for entities an aggregate surfaced |
| `CONCLUDE_HUNT` | Propose a conclusion; refused unless the analyzer's verdict carries it |

Two optional arguments make discovery possible on an unfamiliar estate:

- `candidateEntityIds` on an aggregate narrows it to an entity already
  surfaced, so the agent can group that entity by a second dimension.
- `windowEndOffsetSeconds` ends the window that many seconds before the
  estate's newest event, so the agent can sweep earlier slices.

Telemetry concepts the interpreter recognises: process creation, network
connection, http request, payload download, file creation, authentication,
credential access, account modification.

### Limits of one hunt

| Limit | Value |
|---|---|
| Search window | 7 days per search (hard ceiling) |
| Planner turns | 24 |
| Aggregate searches | 10 |
| Evidence searches | 4 |
| Total searches | 12 |
| Aggregate rows | 250 |
| Raw events per evidence search | 10 |
| Planner call timeout | 90 seconds |

### Verdicts

| Verdict | Meaning |
|---|---|
| `supported` | A distinguishing property of the behaviour was observed in raw evidence |
| `refuted` | Usable telemetry was searched and showed nothing, or everything was benign |
| `inconclusive` | Evidence was ambiguous, or the planner stopped without a finding |
| `insufficient-environment` | The estate lacks the telemetry needed to answer |

## 4. Command line

`npm start -- <options>` runs `src/cli/main.ts` with `.env` loaded.

### Autonomous hunt

```bash
npm start -- --hunt-run threat.json --proposal-out .splunkth/proposals/out.json
npm start -- --hunt-run threat.json \
  --no-exclusions-justification "Reviewed: no benign producer is known"
```

### Review a proposal

```bash
npm start -- --review .splunkth/proposals/out.json --reviewer alice
```

Needs an interactive terminal. It prints the approved detection and stores
nothing else.

### Hunting program

```bash
npm start -- --program report --store .splunkth/program.json
npm start -- --program record --store .splunkth/program.json --threat threat.json
```

### Baseline profile

```bash
npm start -- --baseline --index your_index --concept "process creation"
npm start -- --baseline --index your_index --concept "process creation" \
  --sourcetype WinEventLog --entity-field ComputerName \
  --value-field new_process_name --lookback-days 7
```

### Data discovery

```bash
node --env-file-if-exists=.env scripts/data-all.ts            # indexes and sourcetypes
node --env-file-if-exists=.env scripts/data-collect.ts c_ip   # where a field appears
```

### Interactive agent

```bash
npm start                                   # interactive session
npm start -- --prompt "summarise src/core"  # one turn, then exit
npm start -- --hunt --profile soc-hunt      # adds the eight hunt tools
```

| Option | Meaning |
|---|---|
| `--profile <name>` | `ask`, `allow-edits`, `plan`, `deny-prompts`, `trusted`, `soc-hunt` |
| `--model <id>` / `--provider <id>` | Model and provider (default provider `deepseek`) |
| `--cwd <dir>` | Workspace root |
| `--max-turns <n>` | Cap for scripted runs |
| `--hunt` | Register `knowledge_lookup`, `discover_telemetry`, `profile_fields`, `estimate_search`, `run_aggregate_search`, `run_evidence_search`, `get_existing_detection`, `run_hunt` |

Built-in tools: `read`, `write`, `edit`, `glob`, `grep`, `bash`, each subject to
the permission engine.

## 5. REST API

All routes are on loopback and require the page token in the
`x-splunkth-token` header (the UI reads it from its own meta tag). Bodies are
JSON, capped at 1 MiB.

| Method and path | Purpose |
|---|---|
| `GET /api/status` | Evidence, model, knowledge readiness; version |
| `GET /api/hunts` | Run history |
| `POST /api/hunts` | Start a hunt; returns `202` and a `runId` |
| `GET /api/hunts/:runId` | One run's state |
| `GET /api/hunts/:runId/events?after=n` | Sequenced event stream |
| `POST /api/hunts/:runId/cancel` | Cancel a run |
| `POST /api/hunts/:runId/context` | Add SOC context and replan |
| `POST /api/hunts/:runId/replan` | Same as context, for a returned plan |
| `POST /api/hunts/:runId/program` | Record a finished run into the program |
| `GET /api/approvals?status=pending` | Decision queue |
| `GET /api/approvals/:id` | One approval request |
| `POST /api/approvals/:id/decision` | `allow-once`, `allow-scope`, `request-revision`, `deny` |
| `GET /api/proposals` | Proposal list |
| `GET /api/proposal?name=…` | One proposal document |
| `POST /api/reviews` | Record a proposal review |
| `GET /api/program` | Program report |
| `POST /api/program/record` | Hunt a threat and record it in the program |
| `POST /api/baselines` | Run a baseline profile |
| `GET /api/data/all` | Indexes and sourcetypes |
| `GET /api/data/collect?field=…` | Where a field appears |

Mutations carry `expectedRevision` and an `idempotencyKey`. A `409` means the
run changed; refetch before deciding again.

## 6. Knowledge packs

A knowledge pack tells the agent how one estate is laid out. It is advisory:
live telemetry always wins, and a disagreement is recorded.

Set `SPLUNKTH_KNOWLEDGE_PACK` to a JSON file:

```json
{
  "sourceId": "my-estate-pack",
  "indexes": [{ "name": "web", "description": "Edge proxies", "provenance": { "source": "knowledge", "sourceId": "wiki#web", "confidence": 0.9 } }],
  "sourcetypes": [
    { "name": "nginx:access", "index": "web", "coversConcepts": ["http request"], "provenance": { "source": "knowledge", "sourceId": "wiki#nginx", "confidence": 0.9 } }
  ],
  "fields": [
    { "name": "client_ip", "of": "nginx:access", "type": "string", "provenance": { "source": "knowledge", "sourceId": "wiki#nginx.client_ip", "confidence": 0.9 } }
  ],
  "existingDetectionsKnown": false
}
```

`coversConcepts` is what lets the mapper pick the right sourcetype. Use the
provenance shape found in `src/threat-hunting/knowledge/botsv1-knowledge.ts`,
which is also a complete worked example.

Without a pack, the shipped BOTSv1 lab pack is used only when
`SPLUNK_MCP_INDEXES` is exactly `botsv1`. Any other estate runs with knowledge
`unavailable`: the agent then relies on live profiling and on generic sourcetype
names such as `…:process` or `…_proxy`.

## 7. Artifacts on disk

Everything lives under `.splunkth/` in the project root, which is git-ignored.

| Path | Contents |
|---|---|
| `runs/<runId>/run.json` | Run state and result |
| `runs/<runId>/events.ndjson` | Append-only trace |
| `runs/<runId>/checkpoint.json` | Resume point |
| `runs/<runId>/approvals/` | Approval requests and decisions |
| `proposals/` | Detection proposals |
| `reviews/` | Immutable review decisions |
| `program.json` | Program executions and gaps |
| `live-acceptance/` | Output of `npm run live:bots-supervised` |

To clear local history, stop the server and delete `.splunkth/runs/`.

## 8. npm scripts

| Script | Purpose |
|---|---|
| `npm run frontend` (alias `mvp`) | Start the UI and REST API |
| `npm start` | CLI |
| `npm test` | Deterministic test suite |
| `npm run typecheck` (alias `build`) | TypeScript check |
| `npm run live:splunk` | MCP adapter smoke test against a real estate |
| `npm run live:deepseek` | Model provider smoke test |
| `npm run test:live:model` | Live model planner over test doubles |
| `npm run live:bots-supervised` | Full supervised hunt; `LIVE_BOTS_SCENARIO=web-recon` selects the web hunt |

## 9. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `ECONNREFUSED 127.0.0.1:3008` | No tunnel to the MCP server. Start the `ssh -L` forward |
| Evidence pill shows `MCP UNREACHABLE` | Same, or the MCP server is down on the Splunk host |
| Every search returns 0 on old data | `SPLUNK_MCP_ESTATE_WINDOW` is unset, so windows end at the wall clock |
| `planner-error` or `repeated-invalid-actions` | The model returned nothing, timed out, or wrapped its JSON in prose. Retry; check the provider |
| `time-range-insane` | The planner asked for more than 7 days in one search |
| Verdict `insufficient-environment` | No sourcetype carries the needed concept. Add a knowledge pack or collect the telemetry |
| `inconclusive` with searches left | The planner concluded early; rerun, or add SOC context and replan |
