"""In-process Prometheus metrics for the target-stack API and agent runtime."""

from __future__ import annotations

import threading
from collections import Counter


def _escape(value: str) -> str:
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _labels(**labels: str) -> str:
    return "{" + ",".join(f'{key}="{_escape(value)}"' for key, value in labels.items()) + "}"


class Metrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._requests: Counter[tuple[str, str, int]] = Counter()
        self._request_seconds: dict[tuple[str, str], float] = {}
        self._request_count: Counter[tuple[str, str]] = Counter()
        self._agent_runs: Counter[tuple[str, str]] = Counter()
        self._tool_calls: Counter[tuple[str, str]] = Counter()

    def observe_request(
        self, method: str, path: str, status: int, seconds: float
    ) -> None:
        with self._lock:
            self._requests[(method, path, int(status))] += 1
            key = (method, path)
            self._request_seconds[key] = self._request_seconds.get(key, 0.0) + max(
                float(seconds), 0.0
            )
            self._request_count[key] += 1

    def observe_agent(self, node: str, status: str) -> None:
        with self._lock:
            self._agent_runs[(node, status)] += 1

    def observe_tool(self, tool: str, status: str) -> None:
        with self._lock:
            self._tool_calls[(tool, status)] += 1

    def render(self) -> str:
        with self._lock:
            requests = sorted(self._requests.items())
            durations = sorted(self._request_seconds.items())
            request_counts = dict(self._request_count)
            agent_runs = sorted(self._agent_runs.items())
            tool_calls = sorted(self._tool_calls.items())

        lines = [
            "# HELP soc_http_requests_total HTTP requests handled by the API.",
            "# TYPE soc_http_requests_total counter",
        ]
        for (method, path, status), count in requests:
            lines.append(
                "soc_http_requests_total"
                + _labels(method=method, path=path, status=str(status))
                + f" {count}"
            )

        lines.extend(
            [
                "# HELP soc_http_request_duration_seconds HTTP request latency.",
                "# TYPE soc_http_request_duration_seconds summary",
            ]
        )
        for (method, path), total in durations:
            labels = _labels(method=method, path=path)
            lines.append(
                f"soc_http_request_duration_seconds_sum{labels} {total:.6f}"
            )
            lines.append(
                f"soc_http_request_duration_seconds_count{labels} "
                f"{request_counts.get((method, path), 0)}"
            )

        lines.extend(
            [
                "# HELP soc_agent_runs_total Agent node runs by node and status.",
                "# TYPE soc_agent_runs_total counter",
            ]
        )
        for (node, status), count in agent_runs:
            lines.append(
                "soc_agent_runs_total"
                + _labels(node=node, status=status)
                + f" {count}"
            )

        lines.extend(
            [
                "# HELP soc_tool_calls_total Guarded tool calls by tool and status.",
                "# TYPE soc_tool_calls_total counter",
            ]
        )
        for (tool, status), count in tool_calls:
            lines.append(
                "soc_tool_calls_total"
                + _labels(tool=tool, status=status)
                + f" {count}"
            )
        return "\n".join(lines) + "\n"


METRICS = Metrics()
