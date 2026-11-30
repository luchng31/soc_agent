"""Test doubles for the multi-agent layer.

This module is intentionally not named ``test_*`` so unittest discovery does
not collect it.
"""

from __future__ import annotations

import hashlib
import json
import uuid

from app_w6.agent.llm import LlmResult, LlmUsage

TRIAGE_OUTPUT = {
    "severity": "high",
    "priority": "P1",
    "entities": [
        {"type": "host", "value": "ws-test-01", "role": "victim"},
        {"type": "user", "value": "alice", "role": "actor"},
    ],
    "initial_hypotheses": [
        {
            "claim_type": "observation",
            "text": "Office spawned an encoded PowerShell command on ws-test-01.",
            "entity_refs": [{"type": "host", "value": "ws-test-01"}],
        }
    ],
    "recommended_tools": ["read_alert", "read_asset"],
    "rationale": "Encoded PowerShell from Office on the test host warrants an asset and alert review.",
}


class FakeLlm:
    def __init__(self, responses: list[object] | None = None) -> None:
        self.responses = list(responses) if responses is not None else [TRIAGE_OUTPUT]
        self.calls: list[dict[str, str]] = []

    def complete_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        schema: type,
        agent: str,
    ) -> LlmResult:
        self.calls.append(
            {"agent": agent, "system": system_prompt, "user": user_prompt}
        )
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        output = schema.model_validate(item)
        text = json.dumps(item, ensure_ascii=False, sort_keys=True)
        usage = LlmUsage(
            call_id=str(uuid.uuid4()),
            model="fake-model",
            prompt_hash=hashlib.sha256(
                (system_prompt + user_prompt).encode("utf-8")
            ).hexdigest(),
            response_hash=hashlib.sha256(text.encode("utf-8")).hexdigest(),
            input_tokens=120,
            output_tokens=40,
            latency_ms=5,
            finish_reason="stop",
            raw_text=text,
        )
        return LlmResult(output=output, usages=[usage])
