// SOC-Agent Neo4j 5 初始化
// 图是 PostgreSQL 的派生视图，可从事实源重建。

CREATE CONSTRAINT case_id_unique IF NOT EXISTS
FOR (n:Case) REQUIRE n.case_id IS UNIQUE;

CREATE CONSTRAINT alert_id_unique IF NOT EXISTS
FOR (n:Alert) REQUIRE n.alert_id IS UNIQUE;

CREATE CONSTRAINT evidence_id_unique IF NOT EXISTS
FOR (n:Evidence) REQUIRE n.evidence_id IS UNIQUE;

CREATE CONSTRAINT claim_id_unique IF NOT EXISTS
FOR (n:Claim) REQUIRE n.claim_id IS UNIQUE;

CREATE CONSTRAINT entity_key_unique IF NOT EXISTS
FOR (n:Entity) REQUIRE n.entity_key IS UNIQUE;

CREATE CONSTRAINT action_id_unique IF NOT EXISTS
FOR (n:Action) REQUIRE n.action_id IS UNIQUE;

CREATE CONSTRAINT technique_id_unique IF NOT EXISTS
FOR (n:Technique) REQUIRE n.technique_id IS UNIQUE;

CREATE CONSTRAINT tool_call_id_unique IF NOT EXISTS
FOR (n:ToolCall) REQUIRE n.tool_call_id IS UNIQUE;

CREATE INDEX case_status_idx IF NOT EXISTS
FOR (n:Case) ON (n.status);

CREATE INDEX alert_source_idx IF NOT EXISTS
FOR (n:Alert) ON (n.source);

CREATE INDEX evidence_source_group_idx IF NOT EXISTS
FOR (n:Evidence) ON (n.source_group);

CREATE INDEX evidence_content_hash_idx IF NOT EXISTS
FOR (n:Evidence) ON (n.content_hash);

CREATE INDEX claim_status_idx IF NOT EXISTS
FOR (n:Claim) ON (n.status);

CREATE INDEX action_risk_tier_idx IF NOT EXISTS
FOR (n:Action) ON (n.risk_tier);

CREATE INDEX action_status_idx IF NOT EXISTS
FOR (n:Action) ON (n.status);

CREATE INDEX entity_type_idx IF NOT EXISTS
FOR (n:Entity) ON (n.type);

CREATE FULLTEXT INDEX evidence_summary_fulltext IF NOT EXISTS
FOR (n:Evidence) ON EACH [n.summary];
