# Roadmap

Where SplunkTH stands, what limits it today, and what comes next. Items are
ordered by how much they limit a real hunt.

This page covers the hunting engine's near-term work. The long-term direction
(threat intelligence, SOC Tier 1/2 monitoring, on-prem AI, access control,
ChatOps) is planned in [HUONG-PHAT-TRIEN.md](HUONG-PHAT-TRIEN.md), in Vietnamese.

## Where it stands

- The full supervised path works end to end: brief, plan approval, guarded
  searches, evidence approval, verdict, proposal, review.
- Discovery is generic. On the BOTSv1 lab, a planner that reads only the
  ranking statistics found a web scanner hidden two weeks before the newest
  data and reached `supported`, with no dataset-specific rule involved.
- The same flow driven by the live model has not yet completed a full run: the
  model provider used in testing returned network errors, timeouts and
  malformed output. The model did choose the right telemetry and drill down
  unprompted in the turns that succeeded.

## Known limits

| Limit | Effect |
|---|---|
| Verdict rules are per concept and partly keyword-based | A behaviour whose markers are not listed ends `inconclusive` even when the outlier is obvious |
| No detection for HTTP hunts | The builder produces a rule with no mapped field, so no proposal is written |
| Threat interpretation is a keyword table | A brief in unfamiliar wording maps to no concept |
| Eight telemetry concepts | DNS, cloud audit, email and EDR-specific behaviour have no concept |
| Aggregates only count | No distinct-count, rate, error ratio or time bucketing |
| One knowledge pack format, hand-written | Onboarding an estate means writing JSON by hand |
| Strict decode with a flaky model | A model that wraps JSON in prose costs turns |
| Single user, loopback only | No shared deployment, no authentication beyond the page token |

## Next

### 1. Generic verdicts

Replace the per-concept marker lists with evidence the data provides: an
entity's breadth against its peers' (from drill-down results), values exclusive
to one entity (the baseline ranker already computes this), and timing shape.
Keep the rule that volume alone never supports a hypothesis.

### 2. Richer aggregates

Add `dc()` (distinct count), a time-bucketed count and a ratio (for example
error share) as closed, guard-checked aggregate shapes. This makes "broad
coverage", "bursts" and "error-heavy" expressible without free-form SPL.

### 3. Model-assisted interpretation

Let the model propose telemetry concepts from the brief, validated against the
closed concept list, instead of the keyword table. Add concepts for DNS, cloud
audit and email.

### 4. Detections for every concept

Make the detection builder emit a field-bearing rule for HTTP and network
hunts, so a supported web hunt produces a reviewable proposal.

### 5. Estate onboarding

Generate a draft knowledge pack from live profiling (sourcetypes, fields,
coverage) for a person to review, and add a UI screen for it.

### 6. Planner resilience

Use provider-side JSON schema enforcement where available, retry transient
provider failures with backoff, and record model latency per turn.

### 7. Program and reporting

Trend the gap register over time, export a hunt report, and link a program
execution back to its run trace.

### 8. Deployment

Multi-user authentication and roles for the decision queue, an audit export,
and a packaged service. Until then SplunkTH is a single-analyst local tool.

## Not planned

- Automatic deployment, scheduling or enabling of detections.
- Model-written SPL.
- Any synthetic or sample data path in the runtime.
