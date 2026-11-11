# AI Agent Threat Hunting MVP

**Updated:** 2026-11-11

## Product boundary

The MVP investigates a human-authored threat brief against a configured live
Splunk estate. DeepSeek plans with a closed action vocabulary. SplunkTH owns all
query construction, admission, execution, evidence reduction, termination,
detection validation and review artifacts.

Production behavior is fail-closed:

- no Splunk endpoint → run refused;
- no explicit index allowlist → run refused;
- no model key → planner refused;
- no reviewed knowledge pack → knowledge `unavailable` and overlap `unknown`;
- failed/partial evidence → never treated as no threat;
- no human reviewer → no decision;
- changed proposal digest → old approval does not apply.

## Acceptance criteria

1. `/api/status` reports current evidence health and model configuration without
   exposing endpoints or credentials.
2. A hunt uses DeepSeek plus live/injected Splunk only; no runtime route accepts
   `fake` or falls back to a fixture.
3. Every run writes a redacted artifact under `.splunkth/runs/`.
4. Concurrent proposal allocation produces distinct names.
5. Concurrent program mutations preserve every distinct execution.
6. Domain failures return their diagnostic lines as structured partial/failed
   results; the browser does not discard them.
7. Review decisions persist under `.splunkth/reviews/`, name the reviewer, carry
   the proposal digest and cannot be overwritten.
8. The UI renders unavailable/unknown separately from zero and never hard-codes
   a green test or integration status.
9. The server binds loopback, requires a strong per-run token and accepts no
   browser-controlled filesystem path.
10. There is no route that publishes, deploys, schedules or enables a detection.

## Runtime artifacts

| Artifact | Purpose |
|---|---|
| `runs/*.json` | threat, planner, completion, verdict, proposal link, redacted trace |
| `proposals/*.json` | validated rule, backtest, overlap and open questions |
| `reviews/*.review.json` | immutable human decision and reviewed proposal digest |
| `program.json` | executions, backlog, proposal summaries and gap dispositions |

## Knowledge policy

BOTSv1 currently has a reviewed static lab pack. Any other estate uses
`UnavailableKnowledgeProvider`; this is deliberate. Live evidence can still be
investigated, while documentation-dependent claims remain degraded/unknown.

## Verification

```bash
npm run typecheck
npm test
node --check frontend/js/api.js
node --check frontend/js/app.js
node --check frontend/js/ui.js
node --check frontend/js/views.js
```

Live verification remains opt-in because it consumes external resources:

```bash
npm run live:splunk
npm run live:deepseek
npm run live:bots-supervised
```

The supervised release gate passed against the live BOTSv1 lab on 2026-11-11.
It used the same loopback APIs as the browser, a real DeepSeek planner and the
Splunk MCP endpoint over an SSH tunnel. The run profiled 13 sourcetypes, executed
three aggregate and three raw-evidence searches, required an exact SOC decision
before every evidence search, and persisted the redacted trace. Its
`inconclusive` verdict is an investigation result—not an execution failure—the
artifact records the SPL, result counts, coverage limits and planner rationale.
