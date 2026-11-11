# SplunkTH

SplunkTH is an AI agent that hunts threats on a live Splunk estate. You give it
a threat description, not a query. A model plans the investigation one action at
a time; deterministic code validates every action, enforces scope and budgets,
runs guarded searches through Splunk MCP, and records an auditable verdict. A
human approves the plan, any raw-evidence retrieval, and any detection it
proposes.

The runtime has no synthetic data path. Missing Splunk or model configuration is
a setup error; missing estate knowledge is recorded as `unavailable`. Test
doubles live under `tests/support/` and cannot be selected from the CLI, the
REST API or the UI.

## How a hunt runs

```mermaid
flowchart LR
  A[Threat brief] --> B[Model proposes a plan]
  B --> C{SOC approves plan}
  C --> D[Profile live telemetry]
  D --> E[Sweep history<br/>rank entities]
  E --> F[Drill into the outlier]
  F --> G{SOC approves<br/>raw evidence}
  G --> H[Analyzer verdict]
  H --> I[Detection proposal]
  I --> J{Human review}
```

The agent finds its subject from the data: it ranks every entity against the
median of its own population, drills into the one that stands out, and sweeps
earlier time slices when the estate holds more history than one search window.
Nothing in that loop names a dataset, a sourcetype or a tool signature. See
[docs/DESIGN.md](docs/DESIGN.md).

## Quick start

Requirements: Node.js 24.2+, a DeepSeek-compatible API key, a reachable Splunk
MCP endpoint, and an explicit index allowlist.

```bash
cp .env.example .env      # then fill in the values below
npm install
npm run typecheck && npm test
npm run frontend          # http://127.0.0.1:4718/
```

```dotenv
DEEPSEEK_API_KEY=...
SPLUNK_MCP_ENDPOINT=http://127.0.0.1:3008/mcp
SPLUNK_MCP_INDEXES=your_index
# historical or lab data whose "now" is not the wall clock:
SPLUNK_MCP_ESTATE_WINDOW=2016-08-01T00:00:00Z,2016-08-29T05:59:00Z
# your estate's reviewed knowledge pack (optional):
SPLUNKTH_KNOWLEDGE_PACK=./my-estate-pack.json
```

If the MCP server listens only on the Splunk host's loopback, forward it first:

```bash
ssh -N -L 127.0.0.1:3008:127.0.0.1:3008 user@splunk-host
```

## Features

| Area | What it does |
|---|---|
| Agent hunt | Threat brief → planned, approved, guarded investigation → verdict |
| Outlier discovery | Ranks entities by ratio to the population median; no signatures needed |
| Drill-down | Profiles one entity by a second dimension before touching raw events |
| History sweep | Walks earlier time slices beyond the 7-day search ceiling |
| Query guard | Bounded window, named index, row and raw-event caps on every search |
| SOC decision queue | Plan, scope-expansion and raw-evidence approvals; immutable, revision-checked |
| Evidence analysis | `supported` / `refuted` / `inconclusive` / `insufficient-environment` |
| Detection proposal | Validated, backtested on a disjoint window, overlap-checked |
| Human review | Approve, reject or return a proposal; decisions are immutable |
| Hunting program | Executions, findings, gap register, metrics |
| Baseline | One bounded behavioural profile of an index (exclusive-value outliers) |
| Data plane | Live index, sourcetype and field discovery |
| Knowledge packs | Per-estate reviewed layout as a JSON file |
| Interactive agent | Coding-agent CLI with a permission engine and optional hunt tools |

Every feature, with the exact command, screen and API route, is in
[docs/USAGE.md](docs/USAGE.md).

## Documentation

| Document | Contents |
|---|---|
| [docs/USAGE.md](docs/USAGE.md) | Every feature and how to use it: UI, CLI, REST API, configuration |
| [docs/DESIGN.md](docs/DESIGN.md) | Architecture, the hunt loop, trust boundaries, UI design system |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Known limits and where the project goes next |
| [docs/FRONTEND.md](docs/FRONTEND.md) | UI contract |
| [docs/README.md](docs/README.md) | Index of the detailed design records |

## Safety boundaries

- The model never writes or sees SPL. It names an action and semantic arguments.
- Every search has a guard decision, an absolute window and a budget.
- Raw evidence is capped, approved by a person, and reduced before the model sees it.
- A failed or partial search never becomes a negative finding.
- There is no publish, deploy, enable or schedule route anywhere.
- The UI server binds to loopback, requires a per-run token, and redacts output.

## Tests

```bash
npm test                    # deterministic; no network, no model, no Splunk
npm run live:splunk         # opt-in: MCP adapter against a real estate
npm run live:deepseek       # opt-in: model provider smoke test
npm run live:bots-supervised  # opt-in: full supervised hunt through the REST API
```

Licensed under MIT.
