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
]
