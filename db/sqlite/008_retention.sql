-- Retention run ledger (SQLite mirror). Retention redacts raw payloads and
-- tool error text; it never deletes cases, alerts or audit events.

CREATE TABLE IF NOT EXISTS retention_runs (
  run_id TEXT PRIMARY KEY,
  actor TEXT NOT NULL,
  dry_run INTEGER NOT NULL,
  policy_json TEXT NOT NULL,
  summary_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS retention_runs_created_idx
  ON retention_runs (created_at DESC);
