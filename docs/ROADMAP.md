# Roadmap

Where SplunkTH stands, what limits it today, and what comes next. Items are
ordered by how much they limit a real hunt.

This page covers the hunting engine and the console. The long-term direction
(threat intelligence, SOC Tier 1/2 monitoring, on-prem AI, ChatOps) is planned
in [HUONG-PHAT-TRIEN.md](HUONG-PHAT-TRIEN.md), in Vietnamese, and cut into task
cards in [spec/](spec/README.md).

## Where it stands

- The supervised path works end to end on a live estate: brief, plan,
  approvals by mode, guarded searches, summary, proposed finding, analyst
  decision, detection proposal, review.
- Discovery is generic: estate sources, time profile, ranking against the
  population, exclusion, description and value pivots work on any sourcetype
  and field the estate reports.
- The console has local accounts, roles defined by administrators, a hunt
  summary per run, a live hunt graph with a chosen entity limit, and export.

### Measured

`npm run eval -- eval/scenarios/botsv1` scores six lab scenarios with known
answers. The last two rounds on 2026-11-12 (BOTSv1, DeepSeek through a
third-party proxy):

| Round | Runs | Right entity | Every check passed |
|---|---|---|---|
| Before the hunt plan and the new measures | 6 (1 each) | 4 | 4 |
| After | 12 (2 each) | 7 | 3 |

| Scenario | Right entity, last round |
|---|---|
| Web scanning | 2 of 2 |
| Password attack on a CMS login | 2 of 2 (first time this brute-force source was found) |
| Mass file changes over SMB | 1 of 2 |
| Removable media and a script chain | 1 of 2 |
| Rare DNS then a download | 1 of 2 |
| Upload then execution | 0 of 2 |

Most runs that named the right entity still ended `inconclusive`: the planner's
proposal was not carried by the evidence rules, so it waits for an analyst.
Four of twelve runs were cut short by the model provider (network errors or
empty replies). Results vary between runs of the same scenario; one run proves
little.

## Known limits

| Limit | Effect |
|---|---|
| The model measures a neighbour of what the brief asks | A hunt about password diversity ranks path variety and names the scanner |
| A small population cannot be ranked | With fewer than five actors the evidence rules carry nothing; the result rests on an analyst |
| The model provider is unreliable | Failures and empty replies end runs; local models are untested at scale |
| Multi-stage briefs need several sources in order | No ordered timeline per host yet; linkage by a shared value is too easy to satisfy |
| Fields with special names | Values inside JSON objects (`answers{}.name`) are reachable only when discovery lists them |
| No detection for most concepts | The builder produces few field-bearing rules outside process telemetry |
| Single process, loopback | One console per host; no packaged service |

## Next

### 1. Hunt plan that measures what it asks

Turn each plan question into a required measurement (field, filter, measure)
that the validator checks a search against, so a search that measures a
neighbour does not answer the question.

### 2. Ordered stages

An aggregate shape for "A then B on the same host": first time per host and
stage across two sources, so chains (upload then execution, document then
script, lookup then download) are measured, not inferred.

### 3. Small populations

Compare an actor with its own history (another period of the same source) when
there are too few peers, so a lone brute-force source can be measured.

### 4. Model resilience and choice

Retry with backoff on provider failure, record latency per turn, and run the
evaluation against a local model to see what it can carry.

### 5. Telemetry catalogue

Field profiles are now kept in PostgreSQL for a day (`telemetry_catalogue`).
Still to do: value kinds, a background refresh, and a catalogue that keeps
estates with hundreds of sourcetypes usable without profiling at hunt time.

### 6. Detections and program

Field-bearing detection rules for every concept, and program trends over time.

### 7. Platform

Audit log, per-run grants of indexes, and the threat intelligence and
monitoring phases of the spec.

## Not planned

- Automatic deployment, scheduling or enabling of detections.
- Model-written SPL.
- Any synthetic or sample data path in the runtime. A lab kit's events come
  from a person running its reproducer in an isolated lab and loading the
  target's logs into the lab index; the runtime never reads them as estate data.
