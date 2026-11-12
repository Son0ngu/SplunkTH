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
]
