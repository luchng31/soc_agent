-- SOC-Agent risk-tiered false-positive verdict registry (SQLite)
-- Purpose: persistent, human-adjudicated false-positive memory ("裁决留痕").
-- A registration row is only ever created from an APPROVER rejection
-- (analyst_verdict evidence); AI auto-marking is forbidden by design.
-- The production target remains db/postgres/001_init.sql.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS fp_verdicts (
  verdict_id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
  action_id TEXT,
  approval_id TEXT NOT NULL,
  fingerprint_hash TEXT NOT NULL
    CHECK (fingerprint_hash LIKE 'sha256:%'),
  fingerprint TEXT NOT NULL,
  entity_keys TEXT NOT NULL DEFAULT '[]',
  rule_id TEXT,
  reason TEXT NOT NULL,
  approver TEXT NOT NULL,
  evidence_id TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  revoked_at TEXT,
  UNIQUE (approval_id)
);

CREATE TABLE IF NOT EXISTS fp_claims (
  claim_id TEXT NOT NULL REFERENCES claims(claim_id) ON DELETE CASCADE,
  case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  verdict_id TEXT NOT NULL REFERENCES fp_verdicts(verdict_id) ON DELETE RESTRICT,
  created_at TEXT NOT NULL,
  UNIQUE (case_id, verdict_id)
);

CREATE INDEX IF NOT EXISTS fp_verdicts_fingerprint_idx
  ON fp_verdicts (fingerprint_hash, revoked_at, expires_at);

CREATE INDEX IF NOT EXISTS fp_claims_case_idx
  ON fp_claims (case_id, created_at);
