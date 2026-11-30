-- SOC-Agent PostgreSQL schema (experiment + production target)
-- PostgreSQL 16+
--
-- This is the authoritative schema for the experiment/production deployment.
-- The dependency-free SQLite files under db/sqlite/ remain the local fallback
-- used by the bare-metal app; this file mirrors their tables, columns,
-- constraints and indexes with PostgreSQL types.
--
-- Design notes:
--   * The script is a plain, idempotent DDL script with no BEGIN/COMMIT so a
--     statement-splitting adapter can execute it safely and repeatedly.
--   * gen_random_uuid() is built into PostgreSQL 13+; pgcrypto is not required
--     here and no CREATE EXTENSION is issued.
--   * Timestamps are timestamptz. The DB adapter is responsible for rendering
--     them back to the exact UTC ISO-8601 string the app wrote (milliseconds,
--     trailing "Z") so the audit hash chain keeps verifying.
--   * cases.state_version is incremented by the Python code itself
--     (state_version = state_version + 1) for optimistic concurrency. There is
--     deliberately no trigger that bumps it, otherwise every update would
--     double-increment and break the optimistic check.
--   * audit_events is append-only: a single trigger rejects UPDATE and DELETE.

-- ---------------------------------------------------------------------------
-- helper functions
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  NEW.updated_at = now();
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION reject_audit_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'audit_events is append-only';
END;
$$;

-- ---------------------------------------------------------------------------
-- core case / alert tables
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS cases (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  title text NOT NULL,
  status text NOT NULL DEFAULT 'new'
    CONSTRAINT cases_status_check
    CHECK (status IN ('new', 'triaged', 'investigating', 'verifying',
                      'awaiting_approval', 'executing', 'contained',
                      'closed', 'needs_human')),
  severity text NOT NULL
    CONSTRAINT cases_severity_check
    CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  scenario_id text,
  evidence_snapshot_hash text,
  assignee text,
  sla_due_at timestamptz,
  tags text NOT NULL DEFAULT '[]',
  state_version bigint NOT NULL DEFAULT 1,
  resolution text
    CONSTRAINT cases_resolution_check
    CHECK (resolution IS NULL OR resolution IN ('true_positive', 'false_positive',
                                                'duplicate', 'risk_accepted', 'other')),
  closed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- The old schema bumped state_version in the database. Remove it now that the
-- table exists (DROP TRIGGER needs the relation): the application owns that
-- counter and increments it explicitly, so a trigger would double-increment.
DROP TRIGGER IF EXISTS cases_bump_state_version ON cases;
DROP FUNCTION IF EXISTS bump_case_state_version();

CREATE TABLE IF NOT EXISTS alerts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id uuid NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  source text NOT NULL,
  source_type text NOT NULL
    CONSTRAINT alerts_source_type_check
    CHECK (source_type IN ('alert', 'edr', 'ndr', 'waf', 'identity', 'asset',
                           'threat_intel', 'sandbox', 'ticket', 'knowledge',
                           'other', 'analyst_verdict')),
  rule_id text,
  title text NOT NULL,
  description text,
  severity text NOT NULL
    CONSTRAINT alerts_severity_check
    CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  observed_at timestamptz NOT NULL,
  ingested_at timestamptz NOT NULL DEFAULT now(),
  raw_ref text NOT NULL,
  dedup_key text NOT NULL,
  payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  labels jsonb NOT NULL DEFAULT '{}'::jsonb,
  taint text NOT NULL DEFAULT 'untrusted'
    CONSTRAINT alerts_taint_check
    CHECK (taint IN ('trusted', 'untrusted', 'mixed')),
  CONSTRAINT alerts_source_dedup_key UNIQUE (source, dedup_key)
);

-- Keep the source_type/severity/taint domains aligned on pre-existing
-- databases created by the earlier partial schema.
ALTER TABLE alerts DROP CONSTRAINT IF EXISTS alerts_source_type_check;
ALTER TABLE alerts ADD CONSTRAINT alerts_source_type_check
  CHECK (source_type IN ('alert', 'edr', 'ndr', 'waf', 'identity', 'asset',
                         'threat_intel', 'sandbox', 'ticket', 'knowledge',
                         'other', 'analyst_verdict'));
ALTER TABLE alerts DROP CONSTRAINT IF EXISTS alerts_severity_check;
ALTER TABLE alerts ADD CONSTRAINT alerts_severity_check
  CHECK (severity IN ('low', 'medium', 'high', 'critical'));
ALTER TABLE alerts DROP CONSTRAINT IF EXISTS alerts_taint_check;
ALTER TABLE alerts ADD CONSTRAINT alerts_taint_check
  CHECK (taint IN ('trusted', 'untrusted', 'mixed'));

-- ---------------------------------------------------------------------------
-- evidence graph
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS entities (
  entity_key text PRIMARY KEY,
  entity_type text NOT NULL
    CONSTRAINT entities_entity_type_check
    CHECK (entity_type IN ('host', 'user', 'ip', 'domain', 'file',
                           'process', 'cloud_resource', 'other')),
  entity_value text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT entities_type_value_key UNIQUE (entity_type, entity_value)
);

CREATE TABLE IF NOT EXISTS evidence (
  evidence_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id uuid NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  source_type text NOT NULL
    CONSTRAINT evidence_source_type_check
    CHECK (source_type IN ('alert', 'edr', 'ndr', 'waf', 'identity', 'asset',
                           'threat_intel', 'sandbox', 'ticket', 'knowledge',
                           'other', 'analyst_verdict')),
  source_group text NOT NULL,
  source text NOT NULL,
  observed_at timestamptz NOT NULL,
  collected_at timestamptz NOT NULL DEFAULT now(),
  content_hash text NOT NULL
    CONSTRAINT evidence_content_hash_check
    CHECK (content_hash LIKE 'sha256:%'),
  trust text NOT NULL
    CONSTRAINT evidence_trust_check
    CHECK (trust IN ('trusted', 'untrusted', 'mixed', 'derived')),
  entity_refs jsonb NOT NULL DEFAULT '[]'::jsonb,
  summary text NOT NULL,
  raw_ref text,
  tool_call_id uuid,
  derived_from jsonb NOT NULL DEFAULT '[]'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT evidence_case_content_hash_key UNIQUE (case_id, content_hash)
);

-- Add the per-case content hash uniqueness to databases created before it
-- existed, without duplicating the constraint on a fresh database.
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conrelid = 'evidence'::regclass
      AND conname = 'evidence_case_content_hash_key'
  ) THEN
    ALTER TABLE evidence
      ADD CONSTRAINT evidence_case_content_hash_key UNIQUE (case_id, content_hash);
  END IF;
END;
$$;

ALTER TABLE evidence DROP CONSTRAINT IF EXISTS evidence_content_hash_check;
ALTER TABLE evidence ADD CONSTRAINT evidence_content_hash_check
  CHECK (content_hash LIKE 'sha256:%');
ALTER TABLE evidence DROP CONSTRAINT IF EXISTS evidence_trust_check;
ALTER TABLE evidence ADD CONSTRAINT evidence_trust_check
  CHECK (trust IN ('trusted', 'untrusted', 'mixed', 'derived'));

CREATE TABLE IF NOT EXISTS evidence_entities (
  evidence_id uuid NOT NULL REFERENCES evidence(evidence_id) ON DELETE CASCADE,
  entity_key text NOT NULL REFERENCES entities(entity_key) ON DELETE RESTRICT,
  PRIMARY KEY (evidence_id, entity_key)
);

CREATE TABLE IF NOT EXISTS claims (
  claim_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id uuid NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  claim_type text NOT NULL
    CONSTRAINT claims_claim_type_check
    CHECK (claim_type IN ('observation', 'inference', 'hypothesis',
                          'attribution', 'impact', 'action_rationale')),
  text text NOT NULL,
  status text NOT NULL DEFAULT 'proposed'
    CONSTRAINT claims_status_check
    CHECK (status IN ('proposed', 'supported', 'refuted', 'insufficient', 'superseded')),
  confidence double precision NOT NULL DEFAULT 0.0
    CONSTRAINT claims_confidence_check
    CHECK (confidence >= 0.0 AND confidence <= 1.0),
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  verified_at timestamptz,
  verifier_notes text
);

-- SQLite stores confidence as REAL and the app inserts arbitrary Python
-- floats. Widen legacy numeric(3,2) columns and normalise the default.
ALTER TABLE claims
  ALTER COLUMN confidence TYPE double precision
  USING confidence::double precision;
ALTER TABLE claims
  ALTER COLUMN confidence SET DEFAULT 0.0;
ALTER TABLE claims DROP CONSTRAINT IF EXISTS claims_confidence_check;
ALTER TABLE claims ADD CONSTRAINT claims_confidence_check
  CHECK (confidence >= 0.0 AND confidence <= 1.0);
ALTER TABLE claims DROP CONSTRAINT IF EXISTS claims_status_check;
ALTER TABLE claims ADD CONSTRAINT claims_status_check
  CHECK (status IN ('proposed', 'supported', 'refuted', 'insufficient', 'superseded'));

CREATE TABLE IF NOT EXISTS claim_evidence (
  claim_id uuid NOT NULL REFERENCES claims(claim_id) ON DELETE CASCADE,
  evidence_id uuid NOT NULL REFERENCES evidence(evidence_id) ON DELETE RESTRICT,
  relation text NOT NULL
    CONSTRAINT claim_evidence_relation_check
    CHECK (relation IN ('supports', 'contradicts', 'context')),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (claim_id, evidence_id, relation)
);

CREATE TABLE IF NOT EXISTS claim_entities (
  claim_id uuid NOT NULL REFERENCES claims(claim_id) ON DELETE CASCADE,
  entity_key text NOT NULL REFERENCES entities(entity_key) ON DELETE RESTRICT,
  PRIMARY KEY (claim_id, entity_key)
);

CREATE TABLE IF NOT EXISTS claim_time_windows (
  claim_id uuid PRIMARY KEY REFERENCES claims(claim_id) ON DELETE CASCADE,
  not_before timestamptz NOT NULL,
  not_after timestamptz NOT NULL
);

-- ---------------------------------------------------------------------------
-- actions / approvals
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS actions (
  action_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id uuid NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  claim_id uuid NOT NULL REFERENCES claims(claim_id) ON DELETE RESTRICT,
  action_type text NOT NULL,
  risk_tier text NOT NULL
    CONSTRAINT actions_risk_tier_check
    CHECK (risk_tier IN ('L0', 'L1', 'L2', 'L3')),
  target jsonb NOT NULL,
  params jsonb NOT NULL DEFAULT '{}'::jsonb,
  rollback_plan jsonb,
  status text NOT NULL DEFAULT 'proposed'
    CONSTRAINT actions_status_check
    CHECK (status IN ('proposed', 'pending_approval', 'approved', 'rejected',
                      'executing', 'executed', 'failed', 'rolled_back',
                      'blocked_by_policy')),
  requested_by text NOT NULL,
  idempotency_key text NOT NULL
    CONSTRAINT actions_idempotency_key UNIQUE,
  payload_hash text NOT NULL DEFAULT '',
  rollback_key text,
  evidence_snapshot_hash text NOT NULL
    CONSTRAINT actions_evidence_snapshot_hash_check
    CHECK (evidence_snapshot_hash LIKE 'sha256:%'),
  dry_run jsonb,
  error text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  executed_at timestamptz,
  rolled_back_at timestamptz,
  CONSTRAINT actions_rollback_required
    CHECK (risk_tier NOT IN ('L1', 'L2')
           OR rollback_plan IS NOT NULL
           OR status = 'blocked_by_policy')
);

-- Legacy databases created by the partial schema lack the risk-tiered response idempotency
-- columns; add them without touching existing rows.
ALTER TABLE actions
  ADD COLUMN IF NOT EXISTS payload_hash text NOT NULL DEFAULT '';
ALTER TABLE actions
  ADD COLUMN IF NOT EXISTS rollback_key text;

ALTER TABLE actions DROP CONSTRAINT IF EXISTS actions_evidence_snapshot_hash_check;
ALTER TABLE actions ADD CONSTRAINT actions_evidence_snapshot_hash_check
  CHECK (evidence_snapshot_hash LIKE 'sha256:%');
ALTER TABLE actions DROP CONSTRAINT IF EXISTS actions_status_check;
ALTER TABLE actions ADD CONSTRAINT actions_status_check
  CHECK (status IN ('proposed', 'pending_approval', 'approved', 'rejected',
                    'executing', 'executed', 'failed', 'rolled_back',
                    'blocked_by_policy'));

CREATE TABLE IF NOT EXISTS approvals (
  approval_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  action_id uuid NOT NULL REFERENCES actions(action_id) ON DELETE CASCADE,
  decision text NOT NULL
    CONSTRAINT approvals_decision_check
    CHECK (decision IN ('approved', 'rejected')),
  approver text NOT NULL,
  reason text,
  evidence_snapshot_hash text NOT NULL
    CONSTRAINT approvals_evidence_snapshot_hash_check
    CHECK (evidence_snapshot_hash LIKE 'sha256:%'),
  decided_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz,
  CONSTRAINT approvals_action_approver_key UNIQUE (action_id, approver),
  CONSTRAINT approvals_expiry_required
    CHECK (decision <> 'approved' OR expires_at IS NOT NULL)
);

-- ---------------------------------------------------------------------------
-- audit chain
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS audit_events (
  event_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  trace_id text NOT NULL,
  case_id uuid NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
  event_seq bigint NOT NULL
    CONSTRAINT audit_events_event_seq_check CHECK (event_seq >= 1),
  actor text NOT NULL,
  event_type text NOT NULL
    CONSTRAINT audit_events_event_type_check
    CHECK (event_type IN ('case.created', 'alert.ingested',
                          'case.status_changed', 'agent.step', 'tool.called',
                          'evidence.added', 'claim.created', 'claim.verified',
                          'case.evidence_snapshot_updated', 'action.proposed',
                          'approval.recorded', 'action.executed',
                          'action.failed', 'action.rolled_back',
                          'policy.denied', 'case.closed',
                          'action.actuated', 'action.actuated_failed',
                          'action.unblocked_failed',
                          'investigate.started', 'investigate.finished',
                          'fp.check', 'fp.claim_created', 'fp.evidence_added',
                          'fp.evidence_linked', 'fp.verdict_registered',
                          'fp.verdict_revoked')),
  occurred_at timestamptz NOT NULL DEFAULT now(),
  payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  prev_hash char(64) NOT NULL,
  event_hash char(64) NOT NULL
    CONSTRAINT audit_events_event_hash_length_check CHECK (length(event_hash) = 64),
  CONSTRAINT audit_events_case_seq_key UNIQUE (case_id, event_seq),
  CONSTRAINT audit_events_event_hash_key UNIQUE (event_hash)
);

-- Refresh the event type domain on pre-existing databases (fp/investigate/
-- actuation events were added after the first PG schema draft).
ALTER TABLE audit_events DROP CONSTRAINT IF EXISTS audit_events_event_type_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_event_type_check
  CHECK (event_type IN ('case.created', 'alert.ingested',
                        'case.status_changed', 'agent.step', 'tool.called',
                        'evidence.added', 'claim.created', 'claim.verified',
                        'case.evidence_snapshot_updated', 'action.proposed',
                        'approval.recorded', 'action.executed',
                        'action.failed', 'action.rolled_back',
                        'policy.denied', 'case.closed',
                        'action.actuated', 'action.actuated_failed',
                        'action.unblocked_failed',
                        'investigate.started', 'investigate.finished',
                        'fp.check', 'fp.claim_created', 'fp.evidence_added',
                        'fp.evidence_linked', 'fp.verdict_registered',
                        'fp.verdict_revoked'));

COMMENT ON COLUMN audit_events.occurred_at IS
  'Set by the app with millisecond precision UTC Z; the adapter must render it back identically for hash-chain verification.';

-- ---------------------------------------------------------------------------
-- experiment / scenario tables
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS scenario_runs (
  run_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  scenario_id text NOT NULL,
  case_id uuid NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
  seed bigint,
  dataset_id text,
  dataset_version text,
  model text,
  prompt_version text,
  config jsonb NOT NULL DEFAULT '{}'::jsonb,
  status text NOT NULL DEFAULT 'pending'
    CONSTRAINT scenario_runs_status_check
    CHECK (status IN ('pending', 'running', 'completed', 'failed')),
  started_at timestamptz,
  ended_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS llm_calls (
  call_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id uuid NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  trace_id text NOT NULL,
  agent text NOT NULL,
  model text NOT NULL,
  prompt_hash text NOT NULL,
  response_hash text,
  input_tokens integer NOT NULL DEFAULT 0
    CONSTRAINT llm_calls_input_tokens_check CHECK (input_tokens >= 0),
  output_tokens integer NOT NULL DEFAULT 0
    CONSTRAINT llm_calls_output_tokens_check CHECK (output_tokens >= 0),
  latency_ms integer
    CONSTRAINT llm_calls_latency_ms_check CHECK (latency_ms >= 0),
  created_at timestamptz NOT NULL DEFAULT now()
);

-- One row per agent node attempt.  Append-only: retries insert a new row with
-- the same node_run_id and idempotency is enforced by the completed row.
CREATE TABLE IF NOT EXISTS agent_runs (
  run_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id uuid NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  node text NOT NULL,
  agent text NOT NULL,
  node_run_id text NOT NULL,
  step integer NOT NULL
    CONSTRAINT agent_runs_step_check CHECK (step >= 1),
  status text NOT NULL
    CONSTRAINT agent_runs_status_check
    CHECK (status IN ('running', 'completed', 'failed')),
  model text,
  prompt_version text,
  input_hash text,
  output_json text,
  error text,
  llm_call_id text,
  input_tokens integer NOT NULL DEFAULT 0
    CONSTRAINT agent_runs_input_tokens_check CHECK (input_tokens >= 0),
  output_tokens integer NOT NULL DEFAULT 0
    CONSTRAINT agent_runs_output_tokens_check CHECK (output_tokens >= 0),
  latency_ms integer
    CONSTRAINT agent_runs_latency_ms_check
    CHECK (latency_ms IS NULL OR latency_ms >= 0),
  started_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz
);

-- ---------------------------------------------------------------------------
-- false-positive verdict registry
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS fp_verdicts (
  verdict_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id uuid NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
  action_id uuid,
  approval_id uuid NOT NULL
    CONSTRAINT fp_verdicts_approval_id_key UNIQUE,
  fingerprint_hash text NOT NULL
    CONSTRAINT fp_verdicts_fingerprint_hash_check
    CHECK (fingerprint_hash LIKE 'sha256:%'),
  fingerprint jsonb NOT NULL,
  entity_keys jsonb NOT NULL DEFAULT '[]'::jsonb,
  rule_id text,
  reason text NOT NULL,
  approver text NOT NULL,
  evidence_id uuid NOT NULL,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz
);

CREATE TABLE IF NOT EXISTS fp_claims (
  claim_id uuid NOT NULL REFERENCES claims(claim_id) ON DELETE CASCADE,
  case_id uuid NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  verdict_id uuid NOT NULL REFERENCES fp_verdicts(verdict_id) ON DELETE RESTRICT,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT fp_claims_case_verdict_key UNIQUE (case_id, verdict_id)
);

-- ---------------------------------------------------------------------------
-- indexes (all idempotent)
-- ---------------------------------------------------------------------------

CREATE INDEX IF NOT EXISTS cases_status_updated_idx
  ON cases (status, updated_at DESC);
CREATE INDEX IF NOT EXISTS alerts_case_idx
  ON alerts (case_id, observed_at DESC);
CREATE INDEX IF NOT EXISTS evidence_case_idx
  ON evidence (case_id, observed_at DESC);
CREATE INDEX IF NOT EXISTS evidence_source_group_idx
  ON evidence (case_id, source_group);
CREATE INDEX IF NOT EXISTS claims_case_status_idx
  ON claims (case_id, status);
CREATE INDEX IF NOT EXISTS claim_evidence_claim_idx
  ON claim_evidence (claim_id, relation);
CREATE INDEX IF NOT EXISTS actions_case_status_idx
  ON actions (case_id, status);
CREATE INDEX IF NOT EXISTS approvals_action_idx
  ON approvals (action_id, decided_at DESC);
CREATE INDEX IF NOT EXISTS audit_events_case_seq_idx
  ON audit_events (case_id, event_seq);
CREATE INDEX IF NOT EXISTS scenario_runs_scenario_idx
  ON scenario_runs (scenario_id, created_at DESC);
CREATE INDEX IF NOT EXISTS scenario_runs_case_idx
  ON scenario_runs (case_id);
CREATE INDEX IF NOT EXISTS llm_calls_case_idx
  ON llm_calls (case_id, created_at DESC);
CREATE INDEX IF NOT EXISTS agent_runs_case_started_idx
  ON agent_runs (case_id, started_at DESC);
CREATE INDEX IF NOT EXISTS agent_runs_node_run_idx
  ON agent_runs (case_id, node_run_id, status);

CREATE TABLE IF NOT EXISTS tool_calls (
  call_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id uuid NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  trace_id text NOT NULL,
  agent text NOT NULL,
  tool text NOT NULL,
  args_hash text NOT NULL,
  result_hash text,
  status text NOT NULL
    CONSTRAINT tool_calls_status_check
    CHECK (status IN ('ok', 'error', 'denied')),
  error text,
  latency_ms integer NOT NULL
    CONSTRAINT tool_calls_latency_ms_check CHECK (latency_ms >= 0),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS case_comments (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id uuid NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  author text NOT NULL,
  body text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS case_comments_case_idx
  ON case_comments (case_id, created_at);
CREATE INDEX IF NOT EXISTS cases_assignee_idx
  ON cases (assignee, updated_at DESC);

CREATE TABLE IF NOT EXISTS retention_runs (
  run_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  actor text NOT NULL,
  dry_run boolean NOT NULL,
  policy_json text NOT NULL,
  summary_json text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS retention_runs_created_idx
  ON retention_runs (created_at DESC);

ALTER TABLE cases ADD COLUMN IF NOT EXISTS assignee text;
ALTER TABLE cases ADD COLUMN IF NOT EXISTS sla_due_at timestamptz;
ALTER TABLE cases ADD COLUMN IF NOT EXISTS tags text NOT NULL DEFAULT '[]';

CREATE INDEX IF NOT EXISTS tool_calls_case_created_idx
  ON tool_calls (case_id, created_at DESC);
CREATE INDEX IF NOT EXISTS fp_verdicts_fingerprint_idx
  ON fp_verdicts (fingerprint_hash, revoked_at, expires_at);
CREATE INDEX IF NOT EXISTS fp_claims_case_idx
  ON fp_claims (case_id, created_at);

-- ---------------------------------------------------------------------------
-- triggers
-- ---------------------------------------------------------------------------

-- The app writes updated_at itself, but keep the action timestamp fresh for
-- out-of-band UPDATEs (the trigger does not touch state_version).
DROP TRIGGER IF EXISTS actions_set_updated_at ON actions;
CREATE TRIGGER actions_set_updated_at
BEFORE UPDATE ON actions
FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- One append-only trigger covering both mutation verbs. Remove the old split
-- triggers if they exist from the previous schema revision.
DROP TRIGGER IF EXISTS audit_events_no_update ON audit_events;
DROP TRIGGER IF EXISTS audit_events_no_delete ON audit_events;
DROP TRIGGER IF EXISTS audit_events_no_mutation ON audit_events;
CREATE TRIGGER audit_events_no_mutation
BEFORE UPDATE OR DELETE ON audit_events
FOR EACH ROW EXECUTE FUNCTION reject_audit_mutation();
