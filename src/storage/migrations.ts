/**
 * Every schema change, in order. The DDL of each entry is the block of the same
 * name in `docs/spec/DATA-MODEL.md`, verbatim. A shipped entry is never edited
 * or renumbered; a change is a new entry with the next id.
 */

import type { Migration } from "./database.ts"

export const MIGRATIONS: readonly Migration[] = [
  {
    id: 1,
    name: "hunt_graph",
    sql: `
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
`,
  },
  {
    id: 2,
    name: "console_auth",
    sql: `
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
`,
  },
  {
    id: 3,
    name: "console_roles",
    // Roles as data. console_users.roles holds role ids; a role in use cannot
    // be deleted, which the store checks. Built-in roles are written by the
    // store at start, from code, so this migration stays the same when they change.
    sql: `
CREATE TABLE console_roles (
  role_id       TEXT PRIMARY KEY,
  label         TEXT NOT NULL,
  description   TEXT NOT NULL DEFAULT '',
  capabilities  TEXT NOT NULL,
  built_in      BOOLEAN NOT NULL DEFAULT FALSE,
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL
);
`,
  },
  {
    id: 4,
    name: "known_benign",
    // Routine behaviour of one entity in one source, measured by a hunt or
    // entered by an analyst. In force until expires_at, 30 days after the
    // last time a hunt measured it; an analyst may approve or revoke it.
    sql: `
CREATE TABLE known_benign (
  entry_id         TEXT PRIMARY KEY,
  source           TEXT NOT NULL,
  field            TEXT NOT NULL,
  value            TEXT NOT NULL,
  reason           TEXT NOT NULL,
  origin           TEXT NOT NULL CHECK (origin IN ('agent', 'analyst')),
  state            TEXT NOT NULL CHECK (state IN ('active', 'approved', 'revoked')),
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
`,
  },
  {
    id: 5,
    name: "known_benign_proposed",
    // A measured routine is a proposal until an analyst approves it: a daily
    // beacon is as regular as a backup job.
    sql: `
ALTER TABLE known_benign DROP CONSTRAINT known_benign_state_check;
UPDATE known_benign SET state = 'proposed' WHERE state = 'active';
ALTER TABLE known_benign ADD CONSTRAINT known_benign_state_check CHECK (state IN ('proposed', 'approved', 'revoked'));
`,
  },
  {
    id: 6,
    name: "hunt_memory",
    // What later hunts recall. analyst_verdicts: each answer an analyst gave to
    // a finding, shown on the same entity in later hunts as a label.
    // telemetry_catalogue: each sourcetype's field profile, reused for a day
    // instead of profiling the estate again. Hunts that met an entity are read
    // from graph_links, which already holds them.
    sql: `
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
`,
  },
  {
    id: 7,
    name: "hunt_runs",
    // The hunt list, paged by the database instead of by reading every run's
    // file. The files under the state directory stay the record; this table is
    // an index of them, written on each change and rebuilt from them at start.
    // record: the run as the list shows it (no trace lines, no program bundle).
    sql: `
CREATE TABLE hunt_runs (
  run_id      TEXT PRIMARY KEY,
  revision    INTEGER NOT NULL,
  started_at  TEXT NOT NULL,
  record      TEXT NOT NULL
);
CREATE INDEX hunt_runs_newest ON hunt_runs(started_at DESC, run_id);
`,
  },
  {
    id: 8,
    name: "brief_vocabulary",
    // How briefs are read. brief_vocabulary: a literal phrase that means one
    // member of a closed list (concept, dimension, scope), proposed by a model
    // or an analyst and applied only once approved; a rejected one stays
    // rejected. brief_readings: what each hunt was told its brief means, reused
    // for the same brief instead of asking the model again. unsupported_needs:
    // briefs that needed a concept the system does not have.
    sql: `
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
`,
  },
  {
    id: 9,
    name: "exploit_observables",
    // What exploiting a vulnerability leaves in logs, read from an advisory,
    // writeup, report, patch or PoC an analyst supplied. observable_sets: one
    // per source (masked text, never run), proposed until an analyst approves
    // it, with the last hunt started from it and a person's lab replay result.
    // observables: the values the reading model found in that text; an analyst
    // keeps or drops each (kept 1/0).
    sql: `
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
`,
  },
  {
    id: 10,
    name: "lab_runs",
    // Every replay of a set in a lab, where migration 9 kept only the last
    // result. A run carries a correlation id the person puts into what they
    // send, so its telemetry can be told from anything else in the lab index.
    // validation_status: what the target showed (set by code from the proof a
    // person pastes). telemetry_status, detection_status: what a lab check's
    // searches saw. analyst_result: a person's reading of a hunt, as before.
    // lab_evidence: the proof text, and one row per search a lab check ran.
    sql: `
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
`,
  },
  {
    id: 11,
    name: "poc_labs",
    // A lab kit for one CVE of an approved set. state and mode are set by code
    // (planning/poc-lab.ts) from the model's quoted evidence, the operator's
    // target and the scan; generating and failed are the generation's own
    // states, failed meaning the model did not answer, not that evidence was
    // missing. research, assessment, safety: JSON. poc_source: the model's
    // answer as received. artifact_digest: sha256 of the sorted (path, sha256)
    // list, which an approval must name. poc_lab_files has no update path.
    sql: `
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
`,
  },
  {
    id: 12,
    name: "whitelist_rules",
    // What an analyst says about their own network: a named set of values
    // (addresses, ranges, exact values) and why they are trusted. members is a
    // JSON list, fixed when the rule is written. condition is what a search can
    // check about the reason: 'isolated' means the members talk only to each
    // other. An approved rule applies until expires_at, 90 days after approval.
    sql: `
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
`,
  },
  {
    id: 13,
    name: "hunt_lessons",
    // What a hunt did to reach a finding an analyst confirmed: the field the
    // entity was in and the measurements that led to it (steps: a JSON list of
    // source and question). It holds no entity value. signature is how the
    // brief was read (concepts | dimensions | side); a later hunt whose brief
    // reads the same is shown the newest lessons as hints.
    sql: `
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
`,
  },
]
