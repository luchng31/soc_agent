-- Case ownership, SLA and collaboration metadata (SQLite mirror).
-- cases.assignee / sla_due_at / tags are added by migrate_case_ops so legacy
-- databases upgrade in place; this file only creates the comment table.

CREATE TABLE IF NOT EXISTS case_comments (
  id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  author TEXT NOT NULL,
  body TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS case_comments_case_idx
  ON case_comments (case_id, created_at);
