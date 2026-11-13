# Glossary

Each term has one meaning across the code and the cards.

## Engine

| Term | Meaning |
|---|---|
| **closed set** | A fixed list that code owns. Model output may only pick a member. Examples: the seven action types, the aggregate shapes, the chat commands. |
| **action** | One step the planner proposes, a member of the `HuntAction` union in `src/threat-hunting/autonomy/actions.ts`. |
| **intent** | A `QueryIntent`: what a search should ask, without SPL. The only input from which SPL is built. |
| **guard** | `QueryGuard`. Decides `ALLOW`, `REWRITE_REQUIRED` or `DENY` for a query. Every search passes it. |
| **role** | The behaviour-level name of a field (`source`, `request`, `user`). The telemetry mapper resolves a role to the estate's physical field name. |
| **concept** | A kind of telemetry (`http request`, `process creation`). A hypothesis needs concepts; the mapper finds the sourcetype that carries each. |
| **estate source** | A live sourcetype offered to the planner under its own name, with the fields its events were seen to carry. It needs no concept. On when `estateSources` is set. |
| **shape** | The aggregate form of an intent: `count`, `distinct`, `profile` (count, variety of several fields, first and last seen), `describe` (every field of the narrowed events), `max-length`, or `timeline` (events per time bucket, run by the system). |
| **hunt plan** | The brief restated by the planner as questions `q1`, `q2`, …; each search names the questions it answers, and a conclusion waits for unanswered ones. |
| **field kind** | The kind of value a field's samples hold (address, domain, url, path, hash, email). Fields of one kind in two sources can carry the same value. |
| **term** | A value an intent requires the events to contain anywhere. An entity becomes a term in a source that has no field of the entity's name. |
| **activity peak** | A time bucket of a sourcetype at least ten times the median bucket. The planner is pointed at it and may not conclude before a population aggregate has looked there. |
| **entity** | A value of an identity field surfaced by an aggregate: one source address, one host, one user. |
| **standing** | Where an entity sits in its field's distribution: `ratioToMedian`, `shareOfTotal`, `distinctValues`, `isLargest`. Computed by `ResultReducer`. |
| **dimension** | What a search can measure about an entity: `volume` (how much), `breadth` (how many different) or `linkage` (its value is also present in another source). |
| **observation** | A recorded measurement of one entity on one dimension, with the numbers, the filter it was ranked inside and the query that produced it. |
| **marker** | A known name looked for in a raw sample (a tool name, a path). A marker is a lead: it never supports a brief that claims a dimension nobody measured. |
| **finding** | The planner's conclusion about one entity: the entity, the searches that measured it, one sentence. Every number in it is read from those searches. `carriedByEvidence` says whether the evidence rules support it; when they do not, it is a proposal and a person decides. |
| **summary** | `HuntSummary`: what a hunt searched, measured and read, what it left open, and its finding. Built from the hunt's own records at the end of every run. |
| **verdict** | The analyzer's reading of the evidence: `supported`, `refuted`, `inconclusive`, `needs-more-evidence`. The planner cannot overrule it. |
| **budget** | A fixed allowance: planner turns and searches per run (`HuntBudget`), rows and raw events per search (`QueryBudget`). |

## Model plane

| Term | Meaning |
|---|---|
| **alias** | An opaque id (`e1`, `e2`) that stands for an entity value in anything a model reads. Code maps it back. |
| **label** | The classification of a piece of data: `C0` public, `C1` operational metadata, `C2` internal with aliases, `C3` restricted (real identifiers, raw events, secrets). |
| **ceiling** | The highest label a destination may receive. A local model's ceiling is `C2`; a chat channel's is `C1`. |
| **mode** | How the deployment treats models outside it: `sealed` (never), `sovereign` (public data only), `lab` (allowed; public datasets only). |
| **endpoint** | One model server: base URL, model name, location (`local` or `remote`), ceiling. |
| **route** | The decision which endpoint serves a request, from mode, task and label. May be a refusal. |

## Access

| Term | Meaning |
|---|---|
| **principal** | Who is acting: a user, a service, or an agent acting on behalf of a user. |
| **capability** | A named permission from a closed set, such as `hunt.start`. Roles are lists of capabilities. |
| **grant** | A time-limited permission slip for one run: indexes, budgets, label ceiling, expiry. An agent acts inside the grant of the user who started it. |
| **audit chain** | The append-only audit log in which each record carries the hash of the one before it. |

## Intelligence and exposure

| Term | Meaning |
|---|---|
| **collector** | A module that pulls one source incrementally, from a saved cursor. |
| **raw store** | The immutable, content-addressed copy of what a collector fetched. Parsers run over it and can be re-run. |
| **asset** | Something the organisation runs: a host, an application, a container image. |
| **component** | A piece of software on an asset, with a version and, when known, a `purl` or CPE. |
| **strategy** | How a vulnerability was matched to a component: `purl`, `os-package`, `cpe`, `path`. |
| **finding** | A vulnerability matched to an asset (exposure finding) or a leak matched to the watchlist (leak finding). Has a status and a lifecycle. |
| **status** | For an exposure finding, VEX wording: `under_investigation`, `affected`, `not_affected`, `fixed`, plus `risk_accepted`. |
| **priority** | `act-now`, `prioritise`, `plan`, `track`. Decided by the prioritiser's decision tree. |
| **watchlist** | The organisation's own domains, brands and patterns that leak collectors match against. |

## Exploit intel and the lab

| Term | Meaning |
|---|---|
| **observable set** | The values an advisory, writeup, report, patch or PoC says exploitation leaves in logs, each found literally in the source; an analyst keeps or drops each and approves the set. |
| **seed coverage** | Per seed of a hunt: `observed` (a completed search of that literal alone matched events), `searched-not-observed` (a completed search of that literal, alone or with other seeds and narrowed by nothing else, found nothing, in the named sources over the named periods) or `unknown`. Never "absent": a value missing from the weeks a hunt read may sit in the week before. |
| **lab run** | One replay of an approved set in a lab, by a person. Created before the replay so it has a correlation id; its states are set by code from the report and a lab check. |
| **correlation id** | A lab run's random id. Its marker, `splunkth-lab-<correlation id>`, goes into what the replay sends; a hunt is never told it. |
| **lab check** | Searches an analyst orders over the lab index (`SPLUNKTH_LAB_INDEX`) for a run's period: the marker alone, then each kept value with the marker (`matched`), without it (`seen-uncorrelated`) or not at all (`not-seen`); a search that did not complete leaves `unknown`. |
| **lab kit** | Files code builds for one CVE of an approved set, with `SPLUNKTH_POC_LAB=on`, downloadable only after a person holding `lab.approve` approves their digest; an approval can be withdrawn. It needs a target and its version. The server never runs it. |
| **benign reproducer** | A kit's client that triggers the flaw and proves it only with the run's marker, from a closed list of proof commands. Code renders `http-request` steps; a model-written `python-script` passes a best-effort scan. Short of a reproducer, no kit is made. |

## Measuring, whitelisting and what a hunt keeps

| Term | Meaning |
|---|---|
| **population statistics** | The size, the median and the sum of a one-field ranking's whole population, computed by the search itself (`population_size`, `population_median`, `population_total`) before any row cap. Standing is read from them when the search counted more groups than came back. A profile also writes each variety column's median over every group (`population_median_dc_1`, …), so breadth is measured against all groups and not the busiest few. |
| **within** | The filter a measurement was made inside (`src_ip="…"`). An entity's standing that carries it compares the entity with that filter's values only; it ranks behind a standing measured among every peer and gives way to one. |
| **search shape** | What a search asked with every value left out: its measure, its grouping and the fields it was narrowed on (`count by uri_path, narrowed to a value of src_ip`). What a lesson is made of. |
| **whitelist rule** | A named set of values (addresses, CIDR ranges, exact values) an analyst trusts, with the reason and a `condition` a search can check. `proposed`, then approved by `soc.manage` for 90 days. An address or range labels a value only in an address field. |
| **address field** | A field the estate's profile shows holding addresses (every sample an address, a lone `-` aside). An address or range of a whitelist rule labels values there and nowhere else. |
| **unverified** | Said of a label from an `isolated` rule that no completed search checked: the source has no address pair, the member is a name, a search failed, or the hunt had made its two checks. The label is applied and the summary says so. |
| **whitelisted** | Said of an entity whose value belongs to a whitelist rule in force, or whose routine an analyst approved as known benign. It stays ranked and listed with its numbers; the hunt does not investigate it by itself; an analyst may order that. Never a filter. |
| **investigation ledger** | Per hunt, every entity a ranking measured or a search was aimed at, with its standing, what was done and its label; `ledger.json` beside the run. Not one of the controller's ledgers (query, evidence, planner), which record steps. |
| **investigation** | What an analyst orders for one entity of a finished hunt: its latest events' fields, its events per hour and its value counted in other sources. Aggregates only. It counts as one in the ledger when at least one of its searches completed. |
| **lesson** | How a hunt reached a finding an analyst confirmed: the entity's field and each cited search's shape, never a value. Shown as a hint to later hunts whose brief reads the same way. |

Not to be confused with the model plane's **mode** `lab`, which is about which models may see which data.

## Monitoring and response

| Term | Meaning |
|---|---|
| **case** | A group of alerts about the same entity in the same window, investigated once. |
| **triage** | A short investigation of a case with a fixed budget, ending in a proposed disposition. |
| **scorecard** | The transparent sum of evidence features that produces a disposition class. |
| **disposition** | The outcome of a case: `malicious`, `benign-expected`, `false-positive`, `unclear`, `insufficient-telemetry`. |
| **autonomy level** | Per alert class: 0 shadow, 1 assistant, 2 auto-close with sampling. Raised only by measured agreement. |
| **action catalog** | The closed set of response actions, each mapped to one SOAR playbook. |

## ChatOps

| Term | Meaning |
|---|---|
| **adapter** | The code for one chat platform behind the `ChannelAdapter` interface. |
| **link** | The binding between one chat account and one principal, created with a one-time code from the console. |
| **template** | A fixed message text with typed slots. Chat messages are rendered from templates, so their label is `C1` by construction. |
| **outbox** | The durable queue of messages to send. A message is recorded before it is sent. |

## Working with cards

| Term | Meaning |
|---|---|
| **card** | One task file in `docs/spec/tasks/`. |
| **contract block** | A `ts` block in a card that fixes exported names and signatures. See `CONVENTIONS.md`. |
| **red, green** | The card's tests fail because the code is missing (red), then pass (green). |
