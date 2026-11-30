-- SOC-Agent risk-tiered response RTA schema (SQLite)
-- Purpose: dependency-free action/approval persistence for the risk-tiered response pilot.
-- The production target remains db/postgres/001_init.sql.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS actions (
  action_id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  claim_id TEXT NOT NULL REFERENCES claims(claim_id) ON DELETE RESTRICT,
  action_type TEXT NOT NULL,
  risk_tier TEXT NOT NULL
    CHECK (risk_tier IN ('L0', 'L1', 'L2', 'L3')),
  target TEXT NOT NULL,
  params TEXT NOT NULL DEFAULT '{}',
  rollback_plan TEXT,
  status TEXT NOT NULL DEFAULT 'proposed'
    CHECK (status IN ('proposed', 'pending_approval', 'approved', 'rejected',
                      'executing', 'executed', 'failed', 'rolled_back',
                      'blocked_by_policy')),
  requested_by TEXT NOT NULL,
  idempotency_key TEXT NOT NULL UNIQUE,
  payload_hash TEXT NOT NULL DEFAULT '',
  rollback_key TEXT,
  evidence_snapshot_hash TEXT NOT NULL
    CHECK (evidence_snapshot_hash LIKE 'sha256:%'),
  dry_run TEXT,
  error TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  executed_at TEXT,
  rolled_back_at TEXT
);

CREATE TABLE IF NOT EXISTS approvals (
  approval_id TEXT PRIMARY KEY,
  action_id TEXT NOT NULL REFERENCES actions(action_id) ON DELETE CASCADE,
  decision TEXT NOT NULL
    CHECK (decision IN ('approved', 'rejected')),
  approver TEXT NOT NULL,
  reason TEXT,
  evidence_snapshot_hash TEXT NOT NULL
    CHECK (evidence_snapshot_hash LIKE 'sha256:%'),
  decided_at TEXT NOT NULL,
  expires_at TEXT,
  UNIQUE (action_id, approver)
);

CREATE INDEX IF NOT EXISTS actions_case_status_idx
  ON actions (case_id, status);

CREATE INDEX IF NOT EXISTS actions_idempotency_idx
  ON actions (idempotency_key);

CREATE INDEX IF NOT EXISTS approvals_action_decided_idx
  ON approvals (action_id, decided_at DESC);
