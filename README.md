# SplunkTH

SplunkTH is an AI agent that hunts threats on a live Splunk estate. You give it
a threat description, not a query. A model plans the investigation one action
at a time; deterministic code validates every action, builds and guards every
search, runs it through Splunk MCP, and records an auditable result. A person
approves the plan, any raw-evidence retrieval, and any finding or detection the
hunt proposes.

The runtime has no synthetic data path. Missing Splunk or model configuration
is a setup error; missing estate knowledge is recorded as `unavailable`. Test
doubles live under `tests/support/` and cannot be selected from the CLI, the
REST API or the console.

## How a hunt runs

```mermaid
flowchart LR
  A[Threat brief] --> B[Plan: the brief<br/>as questions]
  B --> C{SOC approves<br/>the plan}
  C --> D[Time profile:<br/>when was each source busy]
  D --> E[Rank actors in the busy period<br/>volume · variety · length]
  E --> F[Leave the dominant one out,<br/>rank again]
  F --> G[Describe the outlier,<br/>follow its values into other sources]
  G --> H{SOC approves<br/>raw evidence}
  H --> I[Proposed findings<br/>one per entity, with its measurements]
  I --> J{Analyst confirms<br/>or rejects}
```

Nothing in that loop names a dataset, a sourcetype or a tool signature. The
agent reads the estate it is given: every live sourcetype and the fields its
events carry, the days each source was busiest, and how each entity stands
against the median of its own population. See [docs/DESIGN.md](docs/DESIGN.md).

## Quick start

Requirements: Node.js 24.2+, a planner model (DeepSeek or any OpenAI-compatible
server, local or hosted), a reachable Splunk MCP endpoint with an explicit index
allowlist, and PostgreSQL for accounts and the cross-hunt graph.

```bash
cp .env.example .env            # fill in the values below
npm install
npm run typecheck && npm test
npm run user:create -- admin "SOC Administrator" "admin,soc-manager"
npm run frontend                # http://127.0.0.1:4718/
```

```dotenv
# planner: DeepSeek, or any OpenAI-compatible server (MODEL_* wins when set)
DEEPSEEK_API_KEY=...
# MODEL_BASE_URL=http://127.0.0.1:8000/v1
SPLUNK_MCP_ENDPOINT=http://127.0.0.1:3008/mcp
SPLUNK_MCP_INDEXES=your_index
# historical or lab data whose "now" is not the wall clock:
SPLUNK_MCP_ESTATE_WINDOW=2016-08-01T00:00:00Z,2016-08-29T05:59:00Z
SPLUNKTH_AUTH=local
SPLUNKTH_DATABASE_URL=postgres://splunkth:...@127.0.0.1:5432/splunkth
```

If the MCP server listens only on the Splunk host's loopback, forward it:

```bash
ssh -N -L 127.0.0.1:3008:127.0.0.1:3008 user@splunk-host
```

## Features

| Area | What it does |
|---|---|
| Agent hunt | Threat brief → plan of questions → guarded, approved investigation → summary and verdict |
| Estate-driven discovery | Every live sourcetype and its fields can be asked; the agent is shown the sources relevant to the brief and opens others on request |
| Time profile | Events per day of each source over the whole history; the busiest days become leads the hunt must look at |
| Measurements | Volume, variety of several fields, first and last seen, longest value, all ranked against the population median |
| Exclusion and description | Rank again without a dominant actor; describe every field of an entity's events |
| Value pivot | Follow an address, host or file from one source into another whose fields are named differently |
| Routine behaviour | The analyst orders a check of one entity for a daily routine (three days, a week, a month); a clean routine is proposed as known benign, a daily contact with the outside never is |
| Whitelist | Rules analysts write over addresses, ranges and exact values, and approved routines: the entity stays ranked and listed with a label, and the hunt does not investigate it by itself |
| Investigation ledger | Every entity a hunt measured, past the dozen its summary shows; an analyst orders the investigation of the next ones (fields, hours, presence in other sources: aggregates only) |
| Lessons | How a finding an analyst confirmed was reached, shown as hints to later hunts of the same kind of brief |
| Proposed findings | The planner names up to five entities, each with the searches that measured it; code reads the numbers and lists every measured outlier it did not name; an analyst confirms or rejects each |
| Hunt summary | Searches, events, sources, period, plan coverage, measurements, entities and evidence, for every run |
| Exploit intel | An advisory, writeup, patch or PoC read as text into the values exploitation leaves in logs; an analyst keeps or drops each, and a hunt starts from the kept values, with per-value seed coverage (`observed`, `searched, not observed`, `unknown`) |
| Lab runs | A person's replay of a set in an isolated lab, tied to its events by a marker; a lab check searches the lab index for the marker and each kept value |
| Lab kits | Off by default (`SPLUNKTH_POC_LAB`). For one CVE and a target with its version, a model may write a benign reproducer; code checks its quotes, the affected version and a deny-list, and a second person approves the exact files before they can be downloaded. The server never runs it |
| Approval modes | Manual, plan, or auto accept; a new index, an unusual query and a detection proposal always wait for a person |
| Query guard | Bounded window, named index, row and raw-event caps on every search |
| Hunt graph | Live 3D graph of a hunt; selected hunts and all hunts combined, with a chosen entity limit kept by priority |
| Export | A hunt as `.txt`, `.json` or `.xlsx` |
| Accounts and roles | Local accounts, revocable sessions, CSRF; administrators create accounts and define roles from a closed capability set |
| Detection proposal | Validated, backtested on a disjoint window, overlap-checked, reviewed by a person |
| Hunting program | Executions, findings, gap register, metrics |
| Data plane and baseline | Live index, sourcetype and field discovery; one bounded behavioural profile |
| Evaluation | `npm run eval` scores hunts against scenarios with known answers |

Every feature, with the exact screen, command and API route, is in
[docs/USAGE.md](docs/USAGE.md).

## Documentation

| Document | Contents |
|---|---|
| [docs/USAGE.md](docs/USAGE.md) | Every feature and how to use it: console, CLI, REST API, configuration |
| [docs/DESIGN.md](docs/DESIGN.md) | Architecture, the hunt loop, trust boundaries, data, interface |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Measured state, known limits, next steps |
| [docs/FRONTEND.md](docs/FRONTEND.md) | Console contract |
| [docs/spec/README.md](docs/spec/README.md) | Implementation spec: task cards, REST contract, PostgreSQL schema |
| [docs/README.md](docs/README.md) | Index of every document, including the design records |

## Safety boundaries

- The model never writes or sees SPL. It names an action from a closed set and
  semantic arguments; one builder produces every query, and every query passes
  the guard.
- Every search has a guard decision, an absolute window and a budget.
- Raw evidence is capped, approved by a person, and reduced before the model
  sees it.
- A failed, empty or partial search is reported as exactly that, never as a
  negative finding.
- A finding the evidence rules do not carry stays a proposal; only a person
  confirms it, and the decision never rewrites the verdict.
- There is no publish, deploy, enable or schedule route anywhere.
- The server never runs a PoC, a container or a lab kit. A kit's scan is
  best-effort and proves nothing; the person who approves it is the control.
- The console binds to loopback, requires a per-run token, signs in local
  accounts with revocable sessions, and checks a capability on every route.

## Tests

```bash
npm test                         # deterministic; no network, no model, no Splunk
npm run test:db                  # the same, plus the PostgreSQL tests
npm run eval -- eval/scenarios/botsv1 --repeat 2   # live: score hunts on known answers
npm run live:splunk              # live: MCP adapter against a real estate
```

Licensed under MIT.
