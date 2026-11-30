-- SOC-Agent multi-agent layer (SQLite mirror)
-- Purpose: persist every agent node attempt and every LLM call so the
-- research mirror can replay/audit the multi-agent path without PostgreSQL.
-- The production target is the matching tables in db/postgres/001_init.sql.

PRAGMA foreign_keys = ON;

-- One row per node attempt.  Attempts are append-only: a retry inserts a new
-- row with the same node_run_id, and idempotency is enforced by looking for a
-- completed row before calling the model.  This keeps failed attempts visible
-- instead of overwriting them.
CREATE TABLE IF NOT EXISTS agent_runs (
  run_id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  node TEXT NOT NULL,
  agent TEXT NOT NULL,
  node_run_id TEXT NOT NULL,
  step INTEGER NOT NULL CHECK (step >= 1),
  status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed')),
  model TEXT,
  prompt_version TEXT,
  input_hash TEXT,
  output_json TEXT,
  error TEXT,
  llm_call_id TEXT,
  input_tokens INTEGER NOT NULL DEFAULT 0 CHECK (input_tokens >= 0),
  output_tokens INTEGER NOT NULL DEFAULT 0 CHECK (output_tokens >= 0),
  latency_ms INTEGER CHECK (latency_ms IS NULL OR latency_ms >= 0),
  started_at TEXT NOT NULL,
  finished_at TEXT
);

CREATE INDEX IF NOT EXISTS agent_runs_case_started_idx
  ON agent_runs (case_id, started_at DESC);

CREATE INDEX IF NOT EXISTS agent_runs_node_run_idx
  ON agent_runs (case_id, node_run_id, status);

CREATE TABLE IF NOT EXISTS llm_calls (
  call_id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  trace_id TEXT NOT NULL,
  agent TEXT NOT NULL,
  model TEXT NOT NULL,
  prompt_hash TEXT NOT NULL,
  response_hash TEXT,
  input_tokens INTEGER NOT NULL DEFAULT 0 CHECK (input_tokens >= 0),
  output_tokens INTEGER NOT NULL DEFAULT 0 CHECK (output_tokens >= 0),
  latency_ms INTEGER CHECK (latency_ms IS NULL OR latency_ms >= 0),
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS llm_calls_case_created_idx
  ON llm_calls (case_id, created_at DESC);
