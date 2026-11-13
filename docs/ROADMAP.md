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

**TH8, 2026-11-14.** Fifteen scenarios that had never been run, one run each,
at the default budget of 15 searches, same lab and model. The baseline is the
unchanged `main` from the command line; the TH8 round was started from the
console's form, on a console with no database, so no memory between hunts.
Three hunts of that round ended `supported` on the wrong entity, each carried
by the rule that a value found in two sources links two stages; that rule was
removed, and those three and the one hunt a dropped connection left unfinished
were run again on the final commit.

| Outcome | Baseline (`main`) | TH8 round | With the four reruns |
|---|---|---|---|
| Expected entity named, expected verdict | 4 | 7 | 7 |
| Expected entity named, verdict `inconclusive` (a person decides) | 4 | 2 | 3 |
| Expected entity among the suspects or the ledger, not named | 0 | 3 | 2 |
| No finding, or a wrong one | 1 | 2 | 3 |
| Did not finish (planner or provider) | 6 | 1 | 0 |
| Of the rows above: verdict `supported` while no named entity is in the answer key | 1 | 3 | 0 |
| Planner calls without an answer | 80 of 286 | 9 of 253 | |
| Planner actions refused | 14 | 4 | |

What the numbers say: hunts now finish (the empty replies were the output
limit, and a refused action is now shown to the planner), and web and DNS
briefs about volume and breadth are carried by measurement. Briefs about a
chain of stages, about something rare, and about a process started on one day
of a month of endpoint events are not: they end `inconclusive`, with or without
a proposal. One of the seven passes (a web shell) was carried in the round by
the link rule that the final commit no longer has. The table and the
screenshots of every run are in `proofs/README.md`.

Two fixes came after the reruns and were not followed by another round (the
owner limited the last round to the hunts the first one got wrong): the
isolation check's choice of fields (`14a342a`), which only a hunt under an
`isolated` whitelist rule reaches, and the rule that values searched together
are alternatives (`e856b7a`), which only a search given several values of one
field reaches. Both were then run once through the console on a database-backed
instance; `proofs/README.md` has the screenshots.

## Known limits

| Limit | Effect |
|---|---|
| The model measures a neighbour of what the brief asks | A hunt about password diversity ranks path variety and names the scanner |
| A small population cannot be ranked | With fewer than five actors the evidence rules carry nothing; the result rests on an analyst |
| The model provider is unreliable | Empty replies were the output limit being spent on reasoning (found in TH8: the limit is now 16,384 tokens and an empty reply says how it ended), and are asked for again inside the call. A dropped connection or a busy server is waited out and asked again (2, 5 and 12 seconds) inside the call; an outage longer than that still ends a run after four failed turns. Local models are untested at scale |
| A population whose median is 1 | Where most groups have one event, anything with ten is ten times the median. Each ranking keeps its 25 strongest as entities and the ledger keeps the rest; a robust statistic (a percentile, a deviation from the median) is not built |
| The planner names more entities than the brief asks for | Each named entity is a proposal a person decides. A finding on an address on the other side of the estate than the brief places the actor is refused; one on an attribute of the actor (a path, a header) is not |
| A name in a whitelist rule matches in any field | An address or range labels only address fields. An account or host name labels the same text wherever it appears, a field a client writes freely included; rules whose members name a field role are not built |
| A whitelist rule's isolation is checked in one window | Once per rule and source, over the window of the ranking that first met a member, and for address members only. Everything else is labelled *unverified*, by name |
| A clipped result is not reported as `partial` | The MCP client's check for the server's "limit reached" note never matches (a multi-line flag is missing; older than TH8). Rankings carry their population's own statistics and the rarity check compares the row count with the cap, so nothing reads a clipped result as complete today; turning the flag on needs each consumer reviewed (a sample of fields, a detection backtest) |
| A brief about something rare cannot say so | A brief reads to volume, breadth, length and linkage. "A one-off download among routine ones" has no dimension of its own and was read to volume, so the busiest destination was carried and the one-off was not. Rarity is measured (`measure: "rare"`, checked against the window before) and never carries a verdict by itself |
| A claim about stages is not carried by the rules | A value found in the sources of two stages is recorded as a link and may be proposed as a finding; it no longer gives `supported`, because it shows no order of events and an address or a host is in every record of what it did. A hunt about a chain therefore ends `inconclusive` with a proposal, until an ordered "A then B on the same host" is measured (item 2) |
| A value that holds `*` | It cannot be narrowed to, left out or followed: a search reads `*` as a wildcard. Command lines are the usual case; an exact `where` after the search is the upgrade |
| Multi-stage briefs need several sources in order | No ordered timeline per host yet |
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

### 3. Small populations and robust statistics

Compare an actor with its own history (another period of the same source) when
there are too few peers, so a lone brute-force source can be measured. For a
population whose median is 1, rank on a percentile or a deviation from the
median beside the ratio.

### 3b. Rarity as a claim

Let a brief claim that something is rare or a one-off, measure it with the
rare shape inside the actor's own population and against the window before,
and decide with the owner what beside rarity carries a verdict: today rarity
alone carries none.

### 3a. Whitelist rules that name a role

Members with a field role (an account, a host, a destination), rules about
sessions that start at a privileged-access gateway, and a rule that covers one
behaviour of a host (a destination, an endpoint, hours) and not the host.

### 4. Model resilience and choice

Done in TH8: an empty reply is asked for again inside the call's deadline, the
output limit leaves room for reasoning, a dropped connection is waited out and
retried, and an action the code refuses is shown to the planner on its next
turn (before, it was not, and the planner sent the same action again). Still
to do: latency per turn in the summary, and the evaluation against a local
model.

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
