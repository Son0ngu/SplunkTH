# Evaluation scenarios

A scenario is one JSON file: a hunt brief and what a correct hunt arrives at.
`npm run eval -- <directory>` runs every `*.json` in a directory several times
against the configured model and Splunk and prints how often the hunt was right.

Scenario files are specific to a dataset by nature: the brief may be general,
the expected entity never is. That is why they live here and not in `src/`. The
`botsv1/` directory holds the owner's lab scenarios for the public BOTSv1
dataset; add a directory per estate you can check answers on.

```json
{
  "id": "web-scan",
  "threat": {
    "id": "web-scan",
    "kind": "threat-intelligence",
    "title": "High-volume scanning of a public web application",
    "text": "Hunt HTTP telemetry for an external source with abnormally high request volume and broad URI coverage."
  },
  "expect": {
    "verdict": "supported",
    "findingAnyOf": ["203.0.113.7"],
    "entity": { "field": "src_ip", "value": "203.0.113.7" },
    "maxPlannerTurns": 12
  }
}
```

| Field | Meaning |
|---|---|
| `expect.verdict` | The status the hunt must settle on. |
| `expect.findingAnyOf` | Optional. The hunt's finding must name an entity that contains one of these values (case is ignored). |
| `expect.entity` | Optional. An entity the hunt must have read raw events for; `field` narrows it. |
| `expect.maxPlannerTurns` | Optional. The most planner turns a passing run may take. |

The brief must not contain the answer. Results are written to
`.splunkth/eval/<timestamp>.json`.
