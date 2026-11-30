"""Deterministic budgets for the multi-agent graph.

Budgets are stored in the graph state as plain JSON so a checkpoint can resume
them.  A node checks the budget before doing work and raises ``BudgetExceeded``;
the graph converts that into a ``needs_human`` stop instead of looping.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any


class BudgetExceeded(RuntimeError):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def estimate_tokens(text: str) -> int:
    """Conservative token estimate for mixed CJK/Latin prompt text."""
    if not text:
        return 0
    cjk = sum(1 for char in text if "\u4e00" <= char <= "\u9fff")
    other = len(text) - cjk
    return max(1, cjk + other // 4)


@dataclass
class Budget:
    max_steps: int = 8
    max_tool_calls: int = 6
    max_tokens: int = 16000
    max_wall_clock_s: int = 120
    steps: int = 0
    tool_calls: int = 0
    tokens: int = 0
    started_at: float = field(default_factory=time.time)

    @classmethod
    def from_settings(cls, settings: Any) -> "Budget":
        return cls(
            max_steps=max(int(getattr(settings, "agent_max_steps", 8)), 1),
            max_tool_calls=max(int(getattr(settings, "agent_max_tool_calls", 6)), 0),
            max_tokens=max(int(getattr(settings, "agent_max_tokens", 16000)), 0),
            max_wall_clock_s=max(
                int(getattr(settings, "agent_max_wall_clock", 120)), 1
            ),
        )

    @classmethod
    def from_state(cls, value: dict[str, Any] | None) -> "Budget":
        data = value or {}
        budget = cls(
            max_steps=max(int(data.get("max_steps", 8)), 1),
            max_tool_calls=max(int(data.get("max_tool_calls", 6)), 0),
            max_tokens=max(int(data.get("max_tokens", 16000)), 0),
            max_wall_clock_s=max(int(data.get("max_wall_clock_s", 120)), 1),
        )
        budget.steps = max(int(data.get("steps", 0)), 0)
        budget.tool_calls = max(int(data.get("tool_calls", 0)), 0)
        budget.tokens = max(int(data.get("tokens", 0)), 0)
        budget.started_at = float(data.get("started_at", budget.started_at))
        return budget

    def to_state(self) -> dict[str, Any]:
        return {
            "max_steps": self.max_steps,
            "max_tool_calls": self.max_tool_calls,
            "max_tokens": self.max_tokens,
            "max_wall_clock_s": self.max_wall_clock_s,
            "steps": self.steps,
            "tool_calls": self.tool_calls,
            "tokens": self.tokens,
            "started_at": self.started_at,
        }

    def check(self) -> None:
        if self.steps >= self.max_steps:
            raise BudgetExceeded("max_steps")
        if self.tool_calls >= self.max_tool_calls:
            raise BudgetExceeded("max_tool_calls")
        if self.tokens >= self.max_tokens:
            raise BudgetExceeded("max_tokens")
        if time.time() - self.started_at >= self.max_wall_clock_s:
            raise BudgetExceeded("max_wall_clock")

    def check_input(self, estimated_tokens: int) -> None:
        if self.tokens + max(int(estimated_tokens), 0) > self.max_tokens:
            raise BudgetExceeded("max_tokens")

    def remaining_tokens(self) -> int:
        return max(self.max_tokens - self.tokens, 0)

    def exhausted(self) -> str | None:
        try:
            self.check()
        except BudgetExceeded as exc:
            return exc.reason
        return None

    def add_step(self) -> None:
        self.steps += 1
        if self.steps > self.max_steps:
            raise BudgetExceeded("max_steps")

    def add_tool(self) -> None:
        self.tool_calls += 1
        if self.tool_calls > self.max_tool_calls:
            raise BudgetExceeded("max_tool_calls")

    def add_tokens(self, count: int) -> None:
        self.tokens += max(int(count), 0)
        if self.tokens > self.max_tokens:
            raise BudgetExceeded("max_tokens")
