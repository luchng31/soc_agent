-- SOC-Agent multi-agent tool gateway (SQLite mirror)
-- One append-only row per guarded tool call.  The matching production table
-- lives in db/postgres/001_init.sql.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS tool_calls (
  call_id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  trace_id TEXT NOT NULL,
  agent TEXT NOT NULL,
  tool TEXT NOT NULL,
  args_hash TEXT NOT NULL,
  result_hash TEXT,
  status TEXT NOT NULL CHECK (status IN ('ok', 'error', 'denied')),
  error TEXT,
  latency_ms INTEGER NOT NULL CHECK (latency_ms >= 0),
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS tool_calls_case_created_idx
  ON tool_calls (case_id, created_at DESC);
