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
]
