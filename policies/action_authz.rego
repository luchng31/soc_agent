package soc.authz

# L0–L3 动作授权。
# 调用方必须在 propose 和 execute 两个阶段都调用本策略。
# L3 没有 allow 规则；默认拒绝。

default decision := {"allow": false, "reason": "default_deny"}

read_only_actions := {
  "collect_artifact",
  "enrich",
  "query_graph",
  "read_alert",
  "read_asset",
  "read_identity",
  "read_intel",
}

reversible_actions := {
  "block_ip",
  "quarantine_file",
  "open_ticket",
  "notify",
}

controlled_actions := {
  "isolate_host",
  "disable_user",
}

l0_base if {
  input.action.risk_tier == "L0"
  read_only_actions[input.action.action_type]
}

l0_ok if {
  l0_base
  input.operation == "propose"
}

l0_ok if {
  l0_base
  input.operation == "execute"
  input.action.status == "approved"
}

l1_base if {
  input.action.risk_tier == "L1"
  reversible_actions[input.action.action_type]
  input.claim.status == "supported"
  input.action.rollback_plan != null
  input.action.target.protected == false
  input.action.target.in_scope == true
  input.action.evidence_snapshot_hash == input.case.evidence_snapshot_hash
  input.action.idempotency_key != ""
}

l1_ok if {
  l1_base
  input.operation == "propose"
}

l1_ok if {
  l1_base
  input.operation == "execute"
  input.action.status == "approved"
}

l2_base if {
  input.action.risk_tier == "L2"
  controlled_actions[input.action.action_type]
  input.claim.status == "supported"
  input.action.rollback_plan != null
  input.action.target.protected == false
  input.action.target.in_scope == true
  input.action.evidence_snapshot_hash == input.case.evidence_snapshot_hash
  input.action.idempotency_key != ""
}

l2_propose_ok if {
  l2_base
  input.operation == "propose"
  input.action.status == "proposed"
  not l2_auto_ok
}

# 高置信度自动批准：claim 已验证且置信度达到阈值。
# Python 侧阈值默认 0.85，可用 SOC_L2_AUTO_CONFIDENCE 覆盖；
# 活跃误报（FP）降级在 actions.py 查库完成，不在本策略内表达。
l2_auto_ok if {
  l2_base
  input.operation == "propose"
  input.action.status == "proposed"
  input.claim.verified_at != ""
  to_number(input.claim.confidence) >= 0.85
}

l2_execute_ok if {
  l2_base
  input.operation == "execute"
  input.action.status == "approved"
  input.approval.status == "approved"
  input.approval.approver != input.action.requested_by
  input.approval.evidence_snapshot_hash == input.action.evidence_snapshot_hash
  input.approval.expires_at != ""
  time.now_ns() < time.parse_rfc3339_ns(input.approval.expires_at)
}

# 策略自动批准的审批行 approver 以 policy: 开头（当前为 policy:rta）。
l2_execute_auto_ok if {
  l2_execute_ok
  startswith(input.approval.approver, "policy:")
}

decision := {"allow": true, "reason": "l0_read_only"} if {
  l0_ok
}

decision := {"allow": true, "reason": "l1_reversible"} if {
  l1_ok
}

decision := {"allow": true, "reason": "l2_auto_high_confidence"} if {
  l2_auto_ok
}

decision := {"allow": true, "reason": "l2_pending_approval"} if {
  l2_propose_ok
}

decision := {"allow": true, "reason": "l2_policy_auto_approved"} if {
  l2_execute_auto_ok
}

decision := {"allow": true, "reason": "l2_human_approved"} if {
  l2_execute_ok
  not l2_execute_auto_ok
}

decision := {"allow": false, "reason": "l3_never_allowed"} if {
  input.action.risk_tier == "L3"
}

decision := {"allow": false, "reason": "protected_target"} if {
  input.action.risk_tier != "L0"
  input.action.risk_tier != "L3"
  input.action.target.protected == true
}
