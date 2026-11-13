# Data model

The PostgreSQL schema, one migration per section. This file is the single
source of the DDL: a card that needs a table names a migration here, and the
migration's `sql` is the block below, verbatim.

A migration is identified by its **name**. Its numeric id is the next free id in
`MIGRATIONS` at the time the card is implemented. A table that references
another needs that table's migration applied first (`findings` needs
`intel_core` and `assets`), which the card order in `README.md` guarantees.

Conventions: timestamps are ISO-8601 UTC text as `toISOString()` writes them;
structured values are JSON text; booleans are `INTEGER` 0 or 1; an id the
database assigns is `BIGINT GENERATED ALWAYS AS IDENTITY`, read back with
`INSERT … RETURNING`; bytes are `BYTEA`. `CONVENTIONS.md`, section PostgreSQL,
says how code reads and writes each. The existing hunt runs, proposals and
reviews stay in their JSON files under `.splunkth/`; `hunt_runs` is only an
index of the run files.

| Migration | Tables | Card |
|---|---|---|
| [`hunt_graph`](#hunt_graph) | `graph_runs`, `graph_nodes`, `graph_links` | implemented (id 1) |
| [`console_auth`](#console_auth) | `console_users`, `console_sessions` | implemented (id 2) |
| [`console_roles`](#console_roles) | `console_roles` | implemented (id 3) |
| [`known_benign`](#known_benign) | `known_benign` | implemented (id 4, states changed by id 5) |
| [`hunt_memory`](#hunt_memory) | `analyst_verdicts`, `telemetry_catalogue` | implemented (id 6) |
| [`hunt_runs`](#hunt_runs) | `hunt_runs` | implemented (id 7) |
| [`brief_vocabulary`](#brief_vocabulary) | `brief_vocabulary`, `brief_readings`, `unsupported_needs` | implemented (id 8) |
| [`exploit_observables`](#exploit_observables) | `observable_sets`, `observables` | implemented (id 9, lab columns moved out by id 10) |
| [`lab_runs`](#lab_runs) | `lab_runs`, `lab_evidence` | implemented (id 10; `lab_id` foreign key added by id 11) |
| [`poc_labs`](#poc_labs) | `poc_labs`, `poc_lab_files` | implemented (id 11) |
| [`whitelist_rules`](#whitelist_rules) | `whitelist_rules` | implemented (id 12) |
| [`hunt_lessons`](#hunt_lessons) | `hunt_lessons` | implemented (id 13) |
| [`audit_log`](#audit_log) | `audit_log` | P2-05 |
| [`run_grants`](#run_grants) | `run_grants` | P2-04 |
| [`kb_chunks`](#kb_chunks) | `kb_chunks` | P1-04 |
| [`chat`](#chat) | `chat_link_codes`, `chat_links`, `chat_nonces`, `chat_outbox` | CH-02, CH-03 |
| [`intel_core`](#intel_core) | `intel_sources`, `intel_raw`, `vulnerabilities`, `vuln_affected`, `vuln_paths` | P3-01 |
| [`assets`](#assets) | `assets`, `asset_components`, `asset_exposures` | P3-05 |
| [`findings`](#findings) | `exposure_findings` | P3-09 |
| [`leaks`](#leaks) | `watchlist`, `leak_findings` | P3-14 |
| [`monitor`](#monitor) | `alert_classes`, `cases`, `alerts`, `case_dispositions`, `case_memory` | `P4-MONITOR.md` |
| [`respond`](#respond) | `response_requests` | `P5-RESPOND.md` |

## hunt_graph

The cross-hunt graph index. It is derived from the run store: a row here is
never the record of anything, and the tables may be emptied and rebuilt. A
node id means the same thing in every hunt (`tel:<index>/<sourcetype>`,
`ent:<field>=<value>`, `hyp:<hypothesis id>`); a link says one hunt met one
node, and `state` says how (`drilled`, `outlier`, `seen`, `telemetry`, or a
hypothesis stance).

```sql
CREATE TABLE graph_runs (
  run_id      TEXT PRIMARY KEY,
  version     TEXT NOT NULL,
  title       TEXT NOT NULL,
  state       TEXT NOT NULL,
  verdict     TEXT,
  started_at  TEXT NOT NULL
);

CREATE TABLE graph_nodes (
  id     TEXT PRIMARY KEY,
  kind   TEXT NOT NULL CHECK (kind IN ('hypothesis', 'telemetry', 'entity')),
  label  TEXT NOT NULL
);

CREATE TABLE graph_links (
  run_id   TEXT NOT NULL REFERENCES graph_runs(run_id) ON DELETE CASCADE,
  node_id  TEXT NOT NULL REFERENCES graph_nodes(id),
  state    TEXT NOT NULL,
  queries  INTEGER NOT NULL,
  PRIMARY KEY (run_id, node_id)
);

CREATE INDEX graph_links_by_node ON graph_links(node_id, run_id);
```

Entity values in `graph_nodes` carry the data label of the events they came
from; the routes that read them need the capability `data.unmask` (card P2-03).

## console_auth

Local console identities and revocable browser sessions. Passwords are stored
only as versioned `scrypt` digests with independent random salts. Session and
CSRF values are returned to the browser only once; their SHA-256 hashes are
stored here. Five failed sign-in attempts lock an account for fifteen minutes.

```sql
CREATE TABLE console_users (
  user_id          TEXT PRIMARY KEY,
  username         TEXT NOT NULL UNIQUE,
  display_name     TEXT NOT NULL,
  password_digest  TEXT NOT NULL,
  roles            TEXT NOT NULL,
  state            TEXT NOT NULL CHECK (state IN ('active', 'disabled')),
  failed_attempts  INTEGER NOT NULL DEFAULT 0,
  locked_until     TEXT,
  last_login_at    TEXT,
  created_at       TEXT NOT NULL,
  updated_at       TEXT NOT NULL
);

CREATE TABLE console_sessions (
  token_hash    TEXT PRIMARY KEY,
  user_id       TEXT NOT NULL REFERENCES console_users(user_id) ON DELETE CASCADE,
  csrf_hash     TEXT NOT NULL,
  created_at    TEXT NOT NULL,
  last_seen_at  TEXT NOT NULL,
  expires_at    TEXT NOT NULL,
  revoked_at    TEXT
);

CREATE INDEX console_sessions_user ON console_sessions(user_id, expires_at);
CREATE INDEX console_sessions_expiry ON console_sessions(expires_at) WHERE revoked_at IS NULL;
```

## console_roles

Roles as data. `console_users.roles` is a JSON array of `role_id`s;
`capabilities` is a JSON array drawn from the closed set `CAPABILITIES` in
`src/access/roles.ts`. The built-in roles (`built_in = TRUE`) are rewritten
from code by `ConsoleRoleStore.ensureBuiltIns` at start and cannot be edited or
deleted; an added role can be, unless an account holds it. No change may leave
zero active accounts holding `admin.platform` (`assertAnAdministratorRemains`,
in the same transaction as the change).

```sql
CREATE TABLE console_roles (
  role_id       TEXT PRIMARY KEY,
  label         TEXT NOT NULL,
  description   TEXT NOT NULL DEFAULT '',
  capabilities  TEXT NOT NULL,
  built_in      BOOLEAN NOT NULL DEFAULT FALSE,
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL
);
```

## known_benign

Routine behaviour of one entity in one source (`source` is `index/sourcetype`).
A check an analyst ordered writes an entry (`origin = 'agent'`, `state =
'proposed'`) when the entity was present on every day it checked, at least a
week and up to a month, the hunted period was under ten times its usual day,
and its events carried no address outside the estate. `expires_at` is 30 days
after the last measurement, or after an approval. An analyst sets `state` to
`approved` or `revoked`. Hunts apply only `approved` entries not yet expired,
and only as a label: the entity is still ranked, analysed and may be named in
a finding. A revoked entry stays revoked while it is in force.

Migration 5 renamed the first state from `active` to `proposed`.

```sql
CREATE TABLE known_benign (
  entry_id         TEXT PRIMARY KEY,
  source           TEXT NOT NULL,
  field            TEXT NOT NULL,
  value            TEXT NOT NULL,
  reason           TEXT NOT NULL,
  origin           TEXT NOT NULL CHECK (origin IN ('agent', 'analyst')),
  state            TEXT NOT NULL CHECK (state IN ('proposed', 'approved', 'revoked')),
  median_per_day   DOUBLE PRECISION,
  first_run        TEXT,
  last_run         TEXT,
  hits             INTEGER NOT NULL DEFAULT 0,
  last_matched_at  TEXT,
  decided_by       TEXT,
  decided_at       TEXT,
  decision_note    TEXT,
  created_at       TEXT NOT NULL,
  confirmed_at     TEXT NOT NULL,
  expires_at       TEXT NOT NULL,
  UNIQUE (source, field, value)
);
CREATE INDEX known_benign_expiry ON known_benign(expires_at);
```

## hunt_memory

What later hunts recall (`runtime/hunt-memory-store.ts`).

`analyst_verdicts` holds each answer an analyst gave to a finding, one row per
run and entity, written when the answer is recorded and, at console start, for
answers given before the table existed. A later hunt that meets the same
entity (`entity_field`, `entity_value`) shows the answer as a label.
`telemetry_catalogue` holds each sourcetype's field profile as JSON; a profile
younger than a day (`CATALOGUE_MAX_AGE_MS`) is used instead of profiling the
estate, and an empty profile is never kept. The other hunts that met an entity
are read from `graph_links` and `graph_runs` by the node id
`ent:<field>=<value>`, excluding the hunt that asks.

```sql
CREATE TABLE analyst_verdicts (
  run_id        TEXT NOT NULL,
  entity_field  TEXT NOT NULL,
  entity_value  TEXT NOT NULL,
  decision      TEXT NOT NULL CHECK (decision IN ('confirmed', 'rejected')),
  conclusion    TEXT NOT NULL,
  hunt_title    TEXT NOT NULL,
  decided_by    TEXT NOT NULL,
  decided_at    TEXT NOT NULL,
  note          TEXT,
  PRIMARY KEY (run_id, entity_field, entity_value)
);
CREATE INDEX analyst_verdicts_by_entity ON analyst_verdicts(entity_field, entity_value);

CREATE TABLE telemetry_catalogue (
  index_name   TEXT NOT NULL,
  sourcetype   TEXT NOT NULL,
  fields       TEXT NOT NULL,
  profiled_at  TEXT NOT NULL,
  PRIMARY KEY (index_name, sourcetype)
);
```

## hunt_runs

The hunt list, paged by the database (`runtime/run-index-store.ts`). The run
files (`.splunkth/runs/<runId>/run.json`) stay the record: the console follows
each write and removal the run store makes (`HuntRunStore.observe`), in order,
and rebuilds the table from the files at start (`sync`: changed revisions
written, missing runs deleted). `record` is the run as the list shows it,
without trace lines; the program bundle lives in
`runs/<runId>/program-execution.json`, never here. A write that fails leaves
the index unready: `GET /api/hunts?page=` then reads the files and a sync runs
in the background. A run written by another process appears after the next
sync.

```sql
CREATE TABLE hunt_runs (
  run_id      TEXT PRIMARY KEY,
  revision    INTEGER NOT NULL,
  started_at  TEXT NOT NULL,
  record      TEXT NOT NULL
);
CREATE INDEX hunt_runs_newest ON hunt_runs(started_at DESC, run_id);
```

## brief_vocabulary

How briefs are read (`runtime/brief-vocabulary-store.ts`, `planning/brief-reader.ts`).

`brief_vocabulary` holds literal phrases (normalised, 1 to 4 words, matched as
whole words) that mean one member of a closed list: a concept, a dimension or a
side. The reading model proposes them; only `approved` ones are applied; a
`rejected` phrase keeps its state when proposed again (`UNIQUE (phrase, kind,
value)`), so it is never applied. `value` is checked against the lists by code.
`hits` counts the briefs an approved phrase has read.

`brief_readings` holds what each run was told its brief means (JSON
`BriefReading`), keyed by run and found by `brief_digest` (sha256 of the
normalised title and text): the same brief is not sent to the model twice, and
an analyst's edit at plan approval (`edited_by`) is what that brief gets next
time. The run file keeps its own copy.

`unsupported_needs` holds what briefs needed that no concept covers, with the
quote and the run: the demand for the next concept.

```sql
CREATE TABLE brief_vocabulary (
  id             BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  phrase         TEXT NOT NULL,
  kind           TEXT NOT NULL CHECK (kind IN ('concept', 'dimension', 'scope')),
  value          TEXT NOT NULL,
  state          TEXT NOT NULL CHECK (state IN ('proposed', 'approved', 'rejected')),
  proposed_by    TEXT NOT NULL,
  example_run    TEXT,
  example_quote  TEXT NOT NULL,
  hits           INTEGER NOT NULL DEFAULT 0,
  decided_by     TEXT,
  decided_at     TEXT,
  note           TEXT,
  created_at     TEXT NOT NULL,
  last_seen_at   TEXT NOT NULL,
  UNIQUE (phrase, kind, value)
);
CREATE INDEX brief_vocabulary_approved ON brief_vocabulary(kind) WHERE state = 'approved';

CREATE TABLE brief_readings (
  run_id        TEXT PRIMARY KEY,
  brief_digest  TEXT NOT NULL,
  reading       TEXT NOT NULL,
  model         TEXT,
  edited_by     TEXT,
  created_at    TEXT NOT NULL
);
CREATE INDEX brief_readings_by_digest ON brief_readings(brief_digest, created_at DESC);

CREATE TABLE unsupported_needs (
  id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  need        TEXT NOT NULL,
  quote       TEXT NOT NULL,
  run_id      TEXT NOT NULL,
  created_at  TEXT NOT NULL
);
CREATE INDEX unsupported_needs_by_need ON unsupported_needs(need);
```

## exploit_observables

What exploiting a vulnerability leaves in logs, read from a source an analyst
supplied (`runtime/observable-store.ts`, `planning/exploit-reader.ts`).

`observable_sets` holds one row per source, found again by `source_digest`
(sha256 of the normalised text): `source_text` is the masked text the model
read, never run. `cve_ids` (JSON) are read from the source by code. A set is
`proposed` until an analyst approves or rejects it, once. `hunt_run_id` is the
last hunt started from it. Migration 9 also kept one lab result per set in five
`lab_*` columns, shown below as migration 9 created them; migration 10 moved
them into [`lab_runs`](#lab_runs) and dropped them.

`observables` holds the values, in the order read: `stage`, `kind` (checked
against the list by code), the literal `value` and the `quote` around it. `kept`
is 1 or 0, set when the analyst approves; only kept values seed a hunt.

```sql
CREATE TABLE observable_sets (
  id             BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  title          TEXT NOT NULL,
  source_kind    TEXT NOT NULL CHECK (source_kind IN ('advisory', 'writeup', 'report', 'patch', 'poc')),
  source_digest  TEXT NOT NULL UNIQUE,
  source_text    TEXT NOT NULL,
  cve_ids        TEXT NOT NULL,
  summary        TEXT NOT NULL,
  model          TEXT NOT NULL,
  state          TEXT NOT NULL CHECK (state IN ('proposed', 'approved', 'rejected')),
  created_by     TEXT NOT NULL,
  created_at     TEXT NOT NULL,
  decided_by     TEXT,
  decided_at     TEXT,
  note           TEXT,
  hunt_run_id    TEXT,
  lab_result     TEXT CHECK (lab_result IN ('caught', 'missed')),
  lab_run_id     TEXT,
  lab_by         TEXT,
  lab_at         TEXT,
  lab_note       TEXT
);

CREATE TABLE observables (
  set_id    BIGINT NOT NULL REFERENCES observable_sets(id) ON DELETE CASCADE,
  position  INTEGER NOT NULL,
  stage     TEXT NOT NULL CHECK (stage IN ('attack', 'post-exploitation')),
  kind      TEXT NOT NULL,
  value     TEXT NOT NULL,
  quote     TEXT NOT NULL,
  kept      INTEGER NOT NULL DEFAULT 1 CHECK (kept IN (0, 1)),
  PRIMARY KEY (set_id, position)
);
```

## lab_runs

Every replay of an approved observable set that a person ran in a lab
(`runtime/lab-run-store.ts`, `runtime/lab-checker.ts`).

`lab_runs` holds one row per replay. `correlation_id` is made when the run is
created, before anything is sent; the run's marker is `splunkth-lab-` followed
by it. `started_at` and `ended_at` are what the person reports. The three
states are set by code, never chosen by a person: `validation_status` from the
report (`verified` only when the pasted proof holds the marker, `inconclusive`
when it does not, `failed` when the person says the flaw was not reached,
`attempted` when only the period was reported),
`telemetry_status` and `detection_status` from a lab check's searches.
`analyst_result`, `hunt_run_id`, `result_by` and `result_at` are a person's
reading of a hunt of the run. `lab_id` names the lab kit the run used, when
there is one; migration 11 makes it a foreign key to `poc_labs` (`ON DELETE SET NULL`).

`lab_evidence` holds what the states were read from: one `target-proof` row
with the pasted text (`detail.text`; `result` is `marker-seen` or
`marker-not-seen`), and for the newest check one `lab-check` row for the marker
(`position` null; `result` is the telemetry state) and one per kept observable (`position`,
`result` one of `matched`, `seen-uncorrelated`, `not-seen`, `unknown`, and the
searches in `detail`). A new check replaces the rows of the one before.

The migration also copies each `lab_result` migration 9 held into a run with
`correlation_id` `legacy-<set id>` and drops the five `lab_*` columns.

```sql
CREATE TABLE lab_runs (
  id                BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  set_id            BIGINT NOT NULL REFERENCES observable_sets(id) ON DELETE CASCADE,
  lab_id            BIGINT,
  correlation_id    TEXT NOT NULL UNIQUE,
  started_at        TEXT,
  ended_at          TEXT,
  note              TEXT,
  created_by        TEXT NOT NULL,
  created_at        TEXT NOT NULL,
  validation_status TEXT NOT NULL DEFAULT 'not-tested' CHECK (validation_status IN ('not-tested', 'attempted', 'verified', 'failed', 'inconclusive')),
  telemetry_status  TEXT NOT NULL DEFAULT 'not-checked' CHECK (telemetry_status IN ('not-checked', 'observed', 'not-observed', 'inconclusive')),
  detection_status  TEXT NOT NULL DEFAULT 'not-tested' CHECK (detection_status IN ('not-tested', 'matched', 'not-matched', 'inconclusive')),
  checked_by        TEXT,
  checked_at        TEXT,
  analyst_result    TEXT CHECK (analyst_result IN ('caught', 'missed')),
  hunt_run_id       TEXT,
  result_by         TEXT,
  result_at         TEXT
);
CREATE INDEX lab_runs_by_set ON lab_runs(set_id, created_at DESC);

CREATE TABLE lab_evidence (
  id       BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  run_id   BIGINT NOT NULL REFERENCES lab_runs(id) ON DELETE CASCADE,
  source   TEXT NOT NULL CHECK (source IN ('target-proof', 'lab-check')),
  position INTEGER,
  result   TEXT NOT NULL,
  detail   TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX lab_evidence_by_run ON lab_evidence(run_id);

INSERT INTO lab_runs (set_id, correlation_id, note, created_by, created_at, validation_status, analyst_result, hunt_run_id, result_by, result_at)
  SELECT id, 'legacy-' || id, lab_note, lab_by, lab_at, 'attempted', lab_result, lab_run_id, lab_by, lab_at
  FROM observable_sets WHERE lab_result IS NOT NULL;

ALTER TABLE observable_sets
  DROP COLUMN lab_result, DROP COLUMN lab_run_id, DROP COLUMN lab_by, DROP COLUMN lab_at, DROP COLUMN lab_note;
```

## poc_labs

A lab kit for one CVE of an approved observable set
(`planning/poc-lab.ts`, `runtime/poc-lab-store.ts`, `runtime/lab-generation.ts`).
Written only with `SPLUNKTH_POC_LAB=on`.

`poc_labs` holds one row per generation; `generation` counts from 1 per set and
CVE, under an advisory lock, and a new one is refused while another is
`generating`. `state` and `mode` are set by code, never by the model or a
person, except `approved`/`rejected`: `generating` while it runs; `failed` when
the model did not answer or answered badly (not a judgement on evidence; a
restart also marks a running generation `failed`); otherwise `proposed`,
`blocked` (the scan stopped the reproducer, no files) or `inconclusive`
(`insufficient-evidence`, no files). `target` is the operator's target as JSON
(an external target's URL is never stored). `research` is the research
dossier as the model saw it (the analyst's text masked, public records as fetched), `assessment` the evidence that survived the quote check with the gate's
reasons, `safety` the scan report (`notAProof: true`), `poc_source` the model's
answer as received. `artifact_digest` is the sha256 of the sorted
`path\0sha256\n` lines of the files; an approval must name it, and
for an approval `decided_by` must differ from `created_by` unless
`SPLUNKTH_LAB_SELF_APPROVE=on`, which sets `self_approved = 1`. A rejection
may be anyone's who holds `lab.approve`, of a `proposed`, `blocked` or
`inconclusive` kit, or of an `approved` one: that withdraws the approval, and
`note` then begins with who had approved it and when.

`poc_lab_files` holds a kit's files, flat names from a closed list
(`README.md`, `poc.py`, `compose.yaml`, `commands.sh`, `expected.json`,
`assessment.json`, `research.json`, `safety-report.json`),
written once with the outcome; there is no update path.

```sql
CREATE TABLE poc_labs (
  id              BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  set_id          BIGINT NOT NULL REFERENCES observable_sets(id) ON DELETE CASCADE,
  cve_id          TEXT NOT NULL,
  generation      INTEGER NOT NULL,
  state           TEXT NOT NULL CHECK (state IN ('generating', 'failed', 'proposed', 'approved', 'rejected', 'blocked', 'inconclusive')),
  mode            TEXT CHECK (mode IN ('benign-reproducer', 'insufficient-evidence')),
  target          TEXT NOT NULL DEFAULT '{}',
  title           TEXT NOT NULL DEFAULT '',
  reason          TEXT NOT NULL DEFAULT '',
  model           TEXT NOT NULL,
  research        TEXT NOT NULL DEFAULT '{}',
  assessment      TEXT NOT NULL DEFAULT '{}',
  safety          TEXT NOT NULL DEFAULT '{}',
  poc_source      TEXT NOT NULL DEFAULT '',
  artifact_digest TEXT,
  created_by      TEXT NOT NULL,
  created_at      TEXT NOT NULL,
  decided_by      TEXT,
  decided_at      TEXT,
  self_approved   INTEGER NOT NULL DEFAULT 0 CHECK (self_approved IN (0, 1)),
  note            TEXT,
  UNIQUE (set_id, cve_id, generation)
);

CREATE TABLE poc_lab_files (
  lab_id  BIGINT NOT NULL REFERENCES poc_labs(id) ON DELETE CASCADE,
  path    TEXT NOT NULL,
  sha256  TEXT NOT NULL,
  content TEXT NOT NULL,
  PRIMARY KEY (lab_id, path)
);

ALTER TABLE lab_runs ADD CONSTRAINT lab_runs_lab FOREIGN KEY (lab_id) REFERENCES poc_labs(id) ON DELETE SET NULL;
```

## whitelist_rules

What an analyst says about their own network
(`analysis/whitelist.ts`, `runtime/whitelist-store.ts`): a named set of values
and the reason they are trusted. `members` is a JSON list of addresses, CIDR
ranges (at least `/8` for IPv4, `/32` for IPv6) and exact values, 1 to 50, fixed
when the rule is written: to change them, revoke the rule and propose another.
An IPv6 member that reaches the IPv4-mapped block `::ffff:0:0/96` is refused,
since it would label IPv4 addresses under an IPv6 name.
`condition` is what a search can check about the reason: `isolated` means the
members talk only to each other; `none` states nothing checkable. A rule is
`proposed` until someone holding `soc.manage` approves it; approval sets
`expires_at` 90 days ahead, and past it the rule is listed and no longer
applied. A hunt reads only the rules that are `approved` and not expired.

A value of a hunt that belongs to a rule in force carries the rule's label, as
an approved [`known_benign`](#known_benign) entry does: the entity stays in
every ranking and list with its measurements, and the hunt does not
investigate it further by itself. An address or range labels a value only in a
field the estate's profile shows holding addresses, and only an address of its
own family; an exact member labels its text in whatever field it appears. A
rule covers its values in every source; a `known_benign` entry labels in the
source it was approved for.

```sql
CREATE TABLE whitelist_rules (
  id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name       TEXT NOT NULL UNIQUE,
  reason     TEXT NOT NULL,
  condition  TEXT NOT NULL DEFAULT 'none' CHECK (condition IN ('none', 'isolated')),
  members    TEXT NOT NULL,
  state      TEXT NOT NULL DEFAULT 'proposed' CHECK (state IN ('proposed', 'approved', 'revoked')),
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  decided_by TEXT,
  decided_at TEXT,
  expires_at TEXT,
  note       TEXT
);
CREATE INDEX whitelist_rules_in_force ON whitelist_rules(state, expires_at);
```

## hunt_lessons

What a hunt did to reach a finding an analyst confirmed
(`analysis/hunt-lessons.ts`, `runtime/hunt-memory-store.ts`). `steps` is a JSON
list of `{ source, question }`: the measurements the confirmed finding cites,
in the order the hunt made them. `question` is the search's **shape**: its
measure, its grouping and the fields it was narrowed on, with every value left
out (`count by uri_path, narrowed to a value of src_ip`). `entity_field` is the
field the entity was in. No entity value is kept: a lesson says how, never
who, and a value an attacker wrote into a log cannot ride a lesson into a later
planner. `title` is the earlier hunt's title, shown to the analyst and not to
the planner. `signature` is how the brief was read, `concepts|dimensions|side`,
each list sorted; a later hunt whose brief reads the same is shown the two
newest lessons of other runs as hints. A brief read to no concept and no
dimension has no signature and neither gives nor takes a lesson. A lesson is
written only from a person's confirmation of a finding proposed as
`supported`, and written again for the same run and field it is replaced.

```sql
CREATE TABLE hunt_lessons (
  id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  signature    TEXT NOT NULL,
  run_id       TEXT NOT NULL,
  title        TEXT NOT NULL,
  entity_field TEXT NOT NULL,
  steps        TEXT NOT NULL,
  decided_by   TEXT NOT NULL,
  created_at   TEXT NOT NULL,
  UNIQUE (run_id, entity_field)
);
CREATE INDEX hunt_lessons_by_signature ON hunt_lessons(signature, created_at DESC);
```

## audit_log

```sql
CREATE TABLE audit_log (
  seq        BIGINT PRIMARY KEY,
  at         TEXT NOT NULL,
  actor      TEXT NOT NULL,
  action     TEXT NOT NULL,
  resource   TEXT NOT NULL,
  outcome    TEXT NOT NULL CHECK (outcome IN ('allow', 'deny', 'ask', 'ok', 'error')),
  detail     TEXT NOT NULL,
  prev_hash  TEXT NOT NULL,
  hash       TEXT NOT NULL UNIQUE
);
```

`detail` is JSON with label at most `C2`. `prev_hash` of the first record is 64
zeros. `seq` is assigned by the code that appends, the head's `seq` plus one,
under the lock card P2-05 names: a database sequence leaves a gap whenever an
insert is rolled back, and a gap in this table means a removed record.

## run_grants

```sql
CREATE TABLE run_grants (
  grant_id    TEXT PRIMARY KEY,
  run_id      TEXT NOT NULL UNIQUE,
  subject     TEXT NOT NULL,
  indexes     TEXT NOT NULL,
  ceiling     TEXT NOT NULL CHECK (ceiling IN ('C0', 'C1', 'C2', 'C3')),
  budgets     TEXT NOT NULL,
  created_at  TEXT NOT NULL,
  expires_at  TEXT NOT NULL,
  revoked_at  TEXT
);
```

`indexes` is a JSON array of index names. `budgets` is
`{"maxSearches": n, "maxRawEvents": n, "usedSearches": n}`.

## kb_chunks

```sql
CREATE TABLE kb_chunks (
  chunk_id       TEXT PRIMARY KEY,
  source         TEXT NOT NULL,
  title          TEXT NOT NULL,
  body           TEXT NOT NULL,
  label          TEXT NOT NULL CHECK (label IN ('C0', 'C1', 'C2')),
  embedding      BYTEA,
  embedded_with  TEXT,
  updated_at     TEXT NOT NULL
);
CREATE INDEX kb_chunks_source ON kb_chunks (source);
```

`embedding` is a little-endian `Float32Array` buffer. `embedded_with` is the
model name that produced it; a chunk embedded with another model is re-embedded.

## chat

```sql
CREATE TABLE chat_link_codes (
  code_hash     TEXT PRIMARY KEY,
  principal_id  TEXT NOT NULL,
  display_name  TEXT NOT NULL,
  roles         TEXT NOT NULL,
  created_at    TEXT NOT NULL,
  expires_at    TEXT NOT NULL,
  used_at       TEXT
);

CREATE TABLE chat_links (
  link_id           TEXT PRIMARY KEY,
  channel           TEXT NOT NULL,
  external_user_id  TEXT NOT NULL,
  chat_id           TEXT NOT NULL,
  principal_id      TEXT NOT NULL,
  display_name      TEXT NOT NULL,
  roles             TEXT NOT NULL,
  created_at        TEXT NOT NULL,
  expires_at        TEXT NOT NULL,
  revoked_at        TEXT,
  muted_until       TEXT,
  UNIQUE (channel, external_user_id)
);

CREATE TABLE chat_nonces (
  nonce       TEXT PRIMARY KEY,
  link_id     TEXT NOT NULL REFERENCES chat_links(link_id),
  action      TEXT NOT NULL,
  payload     TEXT NOT NULL,
  created_at  TEXT NOT NULL,
  expires_at  TEXT NOT NULL,
  used_at     TEXT
);

CREATE TABLE chat_outbox (
  msg_id           TEXT PRIMARY KEY,
  channel          TEXT NOT NULL,
  chat_id          TEXT NOT NULL,
  template         TEXT NOT NULL,
  params           TEXT NOT NULL,
  dedup_key        TEXT NOT NULL UNIQUE,
  state            TEXT NOT NULL CHECK (state IN ('queued', 'sent', 'failed')),
  attempts         INTEGER NOT NULL DEFAULT 0,
  next_attempt_at  TEXT NOT NULL,
  created_at       TEXT NOT NULL,
  sent_at          TEXT,
  last_error       TEXT
);
CREATE INDEX chat_outbox_due ON chat_outbox (state, next_attempt_at);
```

A link code is stored only as its SHA-256. `roles` is a JSON array: the roles
the principal held when the code was created.

## intel_core

```sql
CREATE TABLE intel_sources (
  source_id    TEXT PRIMARY KEY,
  kind         TEXT NOT NULL,
  cursor       TEXT,
  last_run_at  TEXT,
  last_status  TEXT,
  last_error   TEXT,
  items_total  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE intel_raw (
  hash        TEXT PRIMARY KEY,
  source_id   TEXT NOT NULL,
  item_key    TEXT NOT NULL,
  fetched_at  TEXT NOT NULL,
  body        TEXT NOT NULL
);
CREATE INDEX intel_raw_item ON intel_raw (source_id, item_key, fetched_at);

CREATE TABLE vulnerabilities (
  vuln_id         TEXT PRIMARY KEY,
  aliases         TEXT NOT NULL,
  summary         TEXT NOT NULL,
  published_at    TEXT,
  modified_at     TEXT,
  cvss_score      DOUBLE PRECISION,
  cvss_vector     TEXT,
  cwe             TEXT,
  kev             INTEGER NOT NULL DEFAULT 0,
  kev_added_at    TEXT,
  epss            DOUBLE PRECISION,
  epss_at         TEXT,
  exploit_public  INTEGER NOT NULL DEFAULT 0,
  sources         TEXT NOT NULL,
  updated_at      TEXT NOT NULL
);

CREATE TABLE vuln_affected (
  id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  vuln_id    TEXT NOT NULL REFERENCES vulnerabilities(vuln_id) ON DELETE CASCADE,
  source_id  TEXT NOT NULL,
  ecosystem  TEXT,
  package    TEXT,
  vendor     TEXT,
  product    TEXT,
  cpe        TEXT,
  versions   TEXT,
  ranges     TEXT
);
CREATE INDEX vuln_affected_package ON vuln_affected (ecosystem, package);
CREATE INDEX vuln_affected_product ON vuln_affected (vendor, product);
CREATE INDEX vuln_affected_vuln ON vuln_affected (vuln_id, source_id);

CREATE TABLE vuln_paths (
  id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  vuln_id       TEXT NOT NULL REFERENCES vulnerabilities(vuln_id) ON DELETE CASCADE,
  source_id     TEXT NOT NULL,
  method        TEXT,
  path_pattern  TEXT NOT NULL
);
```

- `intel_raw.hash` is the SHA-256 of `source_id`, a newline, `item_key`, a
  newline, and `body`.
- `vulnerabilities.aliases` is a JSON array of other ids for the same
  vulnerability. `sources` is a JSON object mapping a column name to
  `{"source": "<source_id>", "at": "<timestamp>"}`: where each value came from.
- `vuln_affected.versions` is a JSON array of exact affected version strings.
  `ranges` is a JSON array of `{"type": "SEMVER" | "ECOSYSTEM" | "CVE",
  "introduced"?: string, "fixed"?: string, "lastAffected"?: string}`.
- `ecosystem` and `package` are lower-case. `vendor` and `product` are
  lower-case with spaces replaced by `_`.

## assets

```sql
CREATE TABLE assets (
  asset_id         TEXT PRIMARY KEY,
  name             TEXT NOT NULL UNIQUE,
  kind             TEXT NOT NULL CHECK (kind IN ('host', 'application', 'image', 'service', 'other')),
  owner            TEXT,
  criticality      TEXT NOT NULL DEFAULT 'medium' CHECK (criticality IN ('low', 'medium', 'high', 'critical')),
  internet_facing  INTEGER NOT NULL DEFAULT 0,
  source           TEXT NOT NULL,
  first_seen_at    TEXT NOT NULL,
  last_seen_at     TEXT NOT NULL
);

CREATE TABLE asset_components (
  component_id  BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  asset_id      TEXT NOT NULL REFERENCES assets(asset_id) ON DELETE CASCADE,
  name          TEXT NOT NULL,
  version       TEXT NOT NULL DEFAULT '',
  ecosystem     TEXT,
  purl          TEXT,
  vendor        TEXT,
  product       TEXT,
  cpe           TEXT,
  source        TEXT NOT NULL,
  confidence    DOUBLE PRECISION NOT NULL,
  observed_at   TEXT NOT NULL,
  UNIQUE (asset_id, name, version, source)
);
CREATE INDEX asset_components_package ON asset_components (ecosystem, name);
CREATE INDEX asset_components_product ON asset_components (vendor, product);

CREATE TABLE asset_exposures (
  exposure_id  BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  asset_id     TEXT NOT NULL REFERENCES assets(asset_id) ON DELETE CASCADE,
  site         TEXT NOT NULL DEFAULT '',
  path         TEXT NOT NULL,
  requests     INTEGER NOT NULL DEFAULT 0,
  source       TEXT NOT NULL,
  observed_at  TEXT NOT NULL,
  UNIQUE (asset_id, site, path, source)
);
```

`source` says where a row came from: `cyclonedx`, `csv`, `splunk-passive`,
`manual`. An unknown version is the empty string, so the uniqueness rule still
applies.

## findings

```sql
CREATE TABLE exposure_findings (
  finding_id    TEXT PRIMARY KEY,
  vuln_id       TEXT NOT NULL REFERENCES vulnerabilities(vuln_id),
  asset_id      TEXT NOT NULL REFERENCES assets(asset_id),
  component_id  BIGINT REFERENCES asset_components(component_id) ON DELETE SET NULL,
  strategy      TEXT NOT NULL CHECK (strategy IN ('purl', 'os-package', 'cpe', 'path')),
  status        TEXT NOT NULL CHECK (status IN ('under_investigation', 'affected', 'not_affected', 'fixed', 'risk_accepted')),
  confidence    DOUBLE PRECISION NOT NULL,
  priority      TEXT NOT NULL CHECK (priority IN ('act-now', 'prioritise', 'plan', 'track')),
  reasons       TEXT NOT NULL,
  due_at        TEXT,
  review_at     TEXT,
  hunt_run_id   TEXT,
  revision      INTEGER NOT NULL DEFAULT 1,
  decided_by    TEXT,
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL,
  UNIQUE (vuln_id, asset_id, strategy)
);
CREATE INDEX exposure_findings_open ON exposure_findings (status, priority);
```

`reasons` is a JSON array of short strings: why it matched and why it has this
priority.

## leaks

```sql
CREATE TABLE watchlist (
  entry_id    TEXT PRIMARY KEY,
  kind        TEXT NOT NULL CHECK (kind IN ('domain', 'brand', 'pattern')),
  value       TEXT NOT NULL,
  created_by  TEXT NOT NULL,
  created_at  TEXT NOT NULL,
  UNIQUE (kind, value)
);

CREATE TABLE leak_findings (
  finding_id    TEXT PRIMARY KEY,
  kind          TEXT NOT NULL CHECK (kind IN ('credential', 'stealer-log', 'secret', 'leak-site', 'lookalike-domain')),
  subject_hmac  TEXT NOT NULL,
  subject_hint  TEXT NOT NULL,
  source_id     TEXT NOT NULL,
  event_name    TEXT NOT NULL DEFAULT '',
  leaked_at     TEXT,
  status        TEXT NOT NULL CHECK (status IN ('open', 'triaged', 'resolved', 'false_positive', 'risk_accepted')),
  priority      TEXT NOT NULL CHECK (priority IN ('act-now', 'prioritise', 'plan', 'track')),
  detail        TEXT NOT NULL,
  revision      INTEGER NOT NULL DEFAULT 1,
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL,
  UNIQUE (kind, subject_hmac, source_id, event_name)
);
```

`subject_hmac` is HMAC-SHA-256 of the leaked subject (an account name, a key
fingerprint) under the secret `SPLUNKTH_LEAK_HMAC_KEY`. `subject_hint` is a
masked form for display (`a***@example.test`). The clear subject and any leaked
password are never stored.

## monitor

```sql
CREATE TABLE alert_classes (
  alert_class     TEXT PRIMARY KEY,
  autonomy_level  INTEGER NOT NULL DEFAULT 0 CHECK (autonomy_level IN (0, 1, 2)),
  cases_total     INTEGER NOT NULL DEFAULT 0,
  cases_agreed    INTEGER NOT NULL DEFAULT 0,
  missed_high     INTEGER NOT NULL DEFAULT 0,
  approved_by     TEXT,
  updated_at      TEXT NOT NULL
);

CREATE TABLE cases (
  case_id               TEXT PRIMARY KEY,
  state                 TEXT NOT NULL,
  alert_class           TEXT NOT NULL,
  primary_entity        TEXT NOT NULL,
  risk_score            DOUBLE PRECISION NOT NULL DEFAULT 0,
  autonomy_level        INTEGER NOT NULL DEFAULT 0,
  triage_run_id         TEXT,
  scorecard             TEXT,
  proposed_disposition  TEXT,
  assignee              TEXT,
  revision              INTEGER NOT NULL DEFAULT 1,
  opened_at             TEXT NOT NULL,
  updated_at            TEXT NOT NULL
);
CREATE INDEX cases_queue ON cases (state, risk_score);

CREATE TABLE alerts (
  alert_id     TEXT PRIMARY KEY,
  source       TEXT NOT NULL,
  rule_name    TEXT NOT NULL,
  fired_at     TEXT NOT NULL,
  severity     TEXT NOT NULL,
  fingerprint  TEXT NOT NULL,
  entities     TEXT NOT NULL,
  raw_ref      TEXT NOT NULL,
  case_id      TEXT REFERENCES cases(case_id),
  ingested_at  TEXT NOT NULL
);
CREATE INDEX alerts_fingerprint ON alerts (fingerprint);
CREATE INDEX alerts_case ON alerts (case_id);

CREATE TABLE case_dispositions (
  id                 BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  case_id            TEXT NOT NULL REFERENCES cases(case_id),
  label              TEXT NOT NULL CHECK (label IN ('malicious', 'benign-expected', 'false-positive', 'unclear', 'insufficient-telemetry')),
  decided_by         TEXT NOT NULL,
  decided_at         TEXT NOT NULL,
  rationale          TEXT NOT NULL,
  agreed_with_agent  INTEGER
);

CREATE TABLE case_memory (
  fingerprint  TEXT PRIMARY KEY,
  alert_class  TEXT NOT NULL,
  label        TEXT NOT NULL,
  approved_by  TEXT NOT NULL,
  approved_at  TEXT NOT NULL,
  hits         INTEGER NOT NULL DEFAULT 0
);
```

`alerts.entities` is a JSON array of `{"kind": string, "field": string,
"value": string}`; it is label `C3`. `primary_entity` is `"<field>:<value>"`.

## respond

```sql
CREATE TABLE response_requests (
  request_id    TEXT PRIMARY KEY,
  case_id       TEXT,
  action_id     TEXT NOT NULL,
  params        TEXT NOT NULL,
  risk          TEXT NOT NULL CHECK (risk IN ('low', 'medium', 'high')),
  state         TEXT NOT NULL CHECK (state IN ('proposed', 'approved', 'denied', 'executing', 'done', 'failed')),
  digest        TEXT NOT NULL,
  requested_by  TEXT NOT NULL,
  requested_at  TEXT NOT NULL,
  approvals     TEXT NOT NULL,
  result        TEXT,
  executed_at   TEXT,
  revision      INTEGER NOT NULL DEFAULT 1
);
```

`approvals` is a JSON array of `{"by": string, "at": string, "comment":
string}`. `digest` is the SHA-256 of `action_id` and the canonical JSON of
`params`: an approval is bound to exactly that request.
