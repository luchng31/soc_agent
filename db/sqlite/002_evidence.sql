-- SOC-Agent evidence-model (SQLite)
-- Purpose: dependency-free evidence/claim storage for the evidence-model scenario replay.
-- The production target remains db/postgres/001_init.sql + Neo4j.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS entities (
  entity_key TEXT PRIMARY KEY,
  entity_type TEXT NOT NULL
    CHECK (entity_type IN ('host', 'user', 'ip', 'domain', 'file',
                           'process', 'cloud_resource', 'other')),
  entity_value TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE (entity_type, entity_value)
);

CREATE TABLE IF NOT EXISTS evidence (
  evidence_id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  source_type TEXT NOT NULL
     CHECK (source_type IN ('alert', 'edr', 'ndr', 'waf', 'identity', 'asset',
                            'threat_intel', 'sandbox', 'ticket',
                            'knowledge', 'other', 'analyst_verdict')),
  source_group TEXT NOT NULL,
  source TEXT NOT NULL,
  observed_at TEXT NOT NULL,
  collected_at TEXT NOT NULL,
  content_hash TEXT NOT NULL
    CHECK (content_hash LIKE 'sha256:%'),
  trust TEXT NOT NULL
    CHECK (trust IN ('trusted', 'untrusted', 'mixed', 'derived')),
  entity_refs TEXT NOT NULL DEFAULT '[]',
  summary TEXT NOT NULL,
  raw_ref TEXT,
  tool_call_id TEXT,
  derived_from TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  UNIQUE (case_id, content_hash)
);

CREATE TABLE IF NOT EXISTS evidence_entities (
  evidence_id TEXT NOT NULL REFERENCES evidence(evidence_id) ON DELETE CASCADE,
  entity_key TEXT NOT NULL REFERENCES entities(entity_key) ON DELETE RESTRICT,
  PRIMARY KEY (evidence_id, entity_key)
);

CREATE TABLE IF NOT EXISTS claims (
  claim_id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  claim_type TEXT NOT NULL
    CHECK (claim_type IN ('observation', 'inference', 'hypothesis',
                          'attribution', 'impact', 'action_rationale')),
  text TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'proposed'
    CHECK (status IN ('proposed', 'supported', 'refuted',
                      'insufficient', 'superseded')),
  confidence REAL NOT NULL DEFAULT 0.0
    CHECK (confidence >= 0.0 AND confidence <= 1.0),
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  verified_at TEXT,
  verifier_notes TEXT
);

CREATE TABLE IF NOT EXISTS claim_evidence (
  claim_id TEXT NOT NULL REFERENCES claims(claim_id) ON DELETE CASCADE,
  evidence_id TEXT NOT NULL REFERENCES evidence(evidence_id) ON DELETE RESTRICT,
  relation TEXT NOT NULL
    CHECK (relation IN ('supports', 'contradicts', 'context')),
  created_at TEXT NOT NULL,
  PRIMARY KEY (claim_id, evidence_id, relation)
);

CREATE TABLE IF NOT EXISTS claim_entities (
  claim_id TEXT NOT NULL REFERENCES claims(claim_id) ON DELETE CASCADE,
  entity_key TEXT NOT NULL REFERENCES entities(entity_key) ON DELETE RESTRICT,
  PRIMARY KEY (claim_id, entity_key)
);

CREATE TABLE IF NOT EXISTS claim_time_windows (
  claim_id TEXT PRIMARY KEY REFERENCES claims(claim_id) ON DELETE CASCADE,
  not_before TEXT NOT NULL,
  not_after TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scenario_runs (
  run_id TEXT PRIMARY KEY,
  scenario_id TEXT NOT NULL,
  case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
  seed INTEGER,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'running', 'completed', 'failed')),
  config TEXT NOT NULL DEFAULT '{}',
  started_at TEXT NOT NULL,
  ended_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS evidence_case_observed_idx
  ON evidence (case_id, observed_at DESC);

CREATE INDEX IF NOT EXISTS evidence_source_group_idx
  ON evidence (case_id, source_group);

CREATE INDEX IF NOT EXISTS claims_case_status_idx
  ON claims (case_id, status);

CREATE INDEX IF NOT EXISTS claim_evidence_claim_idx
  ON claim_evidence (claim_id, relation);

CREATE INDEX IF NOT EXISTS scenario_runs_scenario_idx
  ON scenario_runs (scenario_id, created_at DESC);
