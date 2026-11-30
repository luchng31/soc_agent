-- SOC-Agent local bare-metal smoke schema (SQLite)
-- 仅用于无 Docker / 无 PostgreSQL 的本机纵向切片；不是生产 schema。
-- 生产目标仍是 db/postgres/001_init.sql。

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS cases (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'new'
    CHECK (status IN ('new', 'triaged', 'investigating', 'verifying',
                      'awaiting_approval', 'executing', 'contained',
                      'closed', 'needs_human')),
  severity TEXT NOT NULL
    CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  scenario_id TEXT,
  evidence_snapshot_hash TEXT,
  state_version INTEGER NOT NULL DEFAULT 1,
  resolution TEXT
    CHECK (resolution IS NULL OR resolution IN ('true_positive', 'false_positive',
                                                'duplicate', 'risk_accepted', 'other')),
  closed_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
  id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  source TEXT NOT NULL,
  source_type TEXT NOT NULL,
  rule_id TEXT,
  title TEXT NOT NULL,
  description TEXT,
  severity TEXT NOT NULL,
  observed_at TEXT NOT NULL,
  ingested_at TEXT NOT NULL,
  raw_ref TEXT NOT NULL,
  dedup_key TEXT NOT NULL,
  payload TEXT NOT NULL,
  labels TEXT NOT NULL DEFAULT '{}',
  taint TEXT NOT NULL DEFAULT 'untrusted',
  UNIQUE (source, dedup_key)
);

CREATE TABLE IF NOT EXISTS audit_events (
  event_id TEXT PRIMARY KEY,
  trace_id TEXT NOT NULL,
  case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
  event_seq INTEGER NOT NULL,
  actor TEXT NOT NULL,
  event_type TEXT NOT NULL,
  occurred_at TEXT NOT NULL,
  payload TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  event_hash TEXT NOT NULL,
  UNIQUE (case_id, event_seq),
  UNIQUE (event_hash)
);

CREATE INDEX IF NOT EXISTS cases_status_updated_idx
  ON cases (status, updated_at DESC);

CREATE INDEX IF NOT EXISTS alerts_case_idx
  ON alerts (case_id, observed_at DESC);

CREATE INDEX IF NOT EXISTS audit_events_case_seq_idx
  ON audit_events (case_id, event_seq);

CREATE TRIGGER IF NOT EXISTS audit_events_no_update
BEFORE UPDATE ON audit_events
BEGIN
  SELECT RAISE(ABORT, 'audit_events is append-only');
END;

CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
BEFORE DELETE ON audit_events
BEGIN
  SELECT RAISE(ABORT, 'audit_events is append-only');
END;
