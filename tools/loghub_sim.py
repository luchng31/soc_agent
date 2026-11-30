#!/usr/bin/env python3
"""Reference log platform simulator (dependency-free, stdlib only).

A research stand-in for a production log platform.  It serves the frozen
CONTRACT v1 on-demand query endpoint consumed by the bare investigator:

    GET  /healthz            -> {"status": "ok"}            (no auth)
    POST /v1/query           (Bearer token)
      request:  {"source_type", "window": {"from", "to"} (RFC3339 Z),
                 "entities": [{"type", "value"}], "limit" (1..200),
                 "cursor"? (base64 of non-negative integer)}
      response: {"hits": [{"observed_at", "source_type", "event", "raw_ref"}],
                 "next_cursor"?, "total_scanned"}

Semantics (frozen):
  * Inclusive window bounds (from <= observed_at <= to).
  * Deterministic ordering: observed_at ASC, then raw_ref ASC (lexical).
  * A line matches iff any leaf string V of its event equals an entity
    value E or E is a substring of V.
  * Lines without a parseable observed_at (or malformed JSON) are skipped
    from hits but still counted in total_scanned; total_scanned is the
    number of fixture lines of the source (constant across pages,
    independent of the window).
  * Numeric-offset event timestamps (e.g. +00:00) are tolerated and
    normalised to Z form in responses.
  * Errors: 401 unauthorized / 400 bad_request / 404 unknown_source_type.

Usage:
    python3 -m tools.loghub_sim --fixtures-dir tools/fixtures/loghub \
        --host 127.0.0.1 --port 8097

Env: LOGHUB_SIM_TOKEN overrides the bearer token
    (default: loghub-sim-alpha1).
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from typing import Any

DEFAULT_TOKEN = "loghub-sim-alpha1"
MAX_LIMIT = 200

_RFC3339 = re.compile(
    r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.(\d+))?(z|Z|[+-]\d{2}:?\d{2})$"
)


class BadRequest(ValueError):
    """Rendered as HTTP 400 bad_request."""


class UnknownSourceType(ValueError):
    """Rendered as HTTP 404 unknown_source_type."""


def parse_event_ts(value: Any) -> datetime | None:
    """Parse an RFC3339 timestamp (Z or numeric offset) to aware UTC or None."""
    if not isinstance(value, str):
        return None
    match = _RFC3339.match(value.strip())
    if match is None:
        return None
    date_s, time_s, frac_s, off_s = match.groups()
    micro = int((frac_s or "").ljust(6, "0")[:6])
    naive = datetime.strptime(
        f"{date_s}T{time_s}", "%Y-%m-%dT%H:%M:%S"
    ).replace(microsecond=micro)
    if off_s in ("Z", "z"):
        return naive.replace(tzinfo=timezone.utc)
    sign = 1 if off_s[0] == "+" else -1
    hours = int(off_s[1:3])
    minutes = int(off_s.split(":")[-1][-2:])
    return (naive - sign * timedelta(hours=hours, minutes=minutes)).replace(
        tzinfo=timezone.utc
    )


def format_event_ts(value: datetime) -> str:
    """Canonical wire form: RFC3339 with Z suffix."""
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def leaf_strings(node: Any) -> list[str]:
    """Flatten a JSON value into its leaf string representations."""
    out: list[str] = []
    if isinstance(node, dict):
        for value in node.values():
            out.extend(leaf_strings(value))
    elif isinstance(node, list):
        for value in node:
            out.extend(leaf_strings(value))
    elif node is None or node is True or node is False:
        pass
    elif isinstance(node, str):
        out.append(node)
    else:
        out.append(str(node))
    return out


def entity_matches(entities: list[dict[str, Any]], leaves: list[str]) -> bool:
    """Leaf-string match: value == leaf, or value is a substring of leaf."""
    for entity in entities:
        value = entity.get("value")
        if not isinstance(value, str) or not value:
            continue
        for leaf in leaves:
            if value == leaf or value in leaf:
                return True
    return False


class _Record:
    __slots__ = ("ts", "raw_ref", "event", "leaves")

    def __init__(
        self,
        ts: datetime | None,
        raw_ref: str,
        event: dict[str, Any],
        leaves: list[str],
    ) -> None:
        self.ts = ts
        self.raw_ref = raw_ref
        self.event = event
        self.leaves = leaves


class Source:
    """One fixture-backed log source loaded once at startup."""

    def __init__(self, name: str, path: Path) -> None:
        self.name = name
        self.path = path
        self.records: list[_Record] = []
        self.line_count = 0
        self._load()

    def _load(self) -> None:
        lines = self.path.read_text(encoding="utf-8").splitlines()
        self.line_count = len(lines)
        for lineno, line in enumerate(lines, start=1):
            try:
                payload = json.loads(line)
            except (json.JSONDecodeError, ValueError):
                continue
            if not isinstance(payload, dict):
                continue
            event = payload.get("event")
            if not isinstance(event, dict):
                continue
            ts = parse_event_ts(payload.get("observed_at"))
            if ts is None:
                continue  # no-observed_at lines are skipped but line_count keeps them
            self.records.append(
                _Record(
                    ts, f"loghub://{self.name}#{lineno}", event, leaf_strings(event)
                )
            )
        self.records.sort(key=lambda rec: (rec.ts, rec.raw_ref))


def load_registry(fixtures_dir: Path) -> dict[str, Source]:
    registry: dict[str, Source] = {}
    for path in sorted(fixtures_dir.iterdir()):
        if path.is_file() and path.suffix in (".jsonl", ".json"):
            registry[path.stem] = Source(path.stem, path)
    if not registry:
        raise SystemExit(f"loghub-sim: no fixtures under {fixtures_dir}")
    return registry


class Handler(BaseHTTPRequestHandler):
    server_version = "loghub-sim/1.0"
    registry: dict[str, Source]
    registry_token: str

    def log_message(self, fmt: str, *args: Any) -> None:
        pass  # keep operator stdout clean

    # -- plumbing ---------------------------------------------------------------

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_error_json(
        self, status: int, error: str, detail: str | None
    ) -> None:
        payload: dict[str, Any] = {"error": error}
        if detail:
            payload["detail"] = detail
        self._send_json(status, payload)

    # -- routes -------------------------------------------------------------------

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/healthz":
            self._send_json(200, {"status": "ok"})
            return
        self._send_error_json(404, "not_found", f"unknown path {path}")

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        if path != "/v1/query":
            self._send_error_json(404, "not_found", f"unknown path {path}")
            return
        if self.headers.get("Authorization", "") != f"Bearer {self.registry_token}":
            self._send_error_json(401, "unauthorized", None)
            return
        try:
            length = int(self.headers.get("Content-Length") or "0")
            body = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, json.JSONDecodeError) as exc:
            self._send_error_json(400, "bad_request", f"invalid JSON body: {exc}")
            return
        try:
            payload = self._query(body)
        except UnknownSourceType as exc:
            self._send_error_json(404, "unknown_source_type", str(exc))
            return
        except BadRequest as exc:
            self._send_error_json(400, "bad_request", str(exc))
            return
        self._send_json(200, payload)

    # -- contract -----------------------------------------------------------------

    def _query(self, body: Any) -> dict[str, Any]:
        if not isinstance(body, dict):
            raise BadRequest("request body must be a JSON object")
        source_type = body.get("source_type")
        if not isinstance(source_type, str) or source_type not in self.registry:
            known = ", ".join(sorted(self.registry)) or "(none)"
            raise UnknownSourceType(f"source_type {source_type!r}; known: {known}")
        window = body.get("window")
        if not isinstance(window, dict):
            raise BadRequest("window must be an object with from/to timestamps")
        from_ts = parse_event_ts(window.get("from"))
        to_ts = parse_event_ts(window.get("to"))
        if from_ts is None or to_ts is None:
            raise BadRequest(
                "window.from and window.to must be RFC3339 (Z) timestamps"
            )
        entities = body.get("entities")
        if entities is None:
            entities = []
        if not isinstance(entities, list) or any(
            not isinstance(item, dict) or not isinstance(item.get("value"), str)
            for item in entities
        ):
            raise BadRequest("entities must be a list of {type,value} objects")
        limit = body.get("limit")
        if not isinstance(limit, int) or isinstance(limit, bool):
            raise BadRequest("limit must be an integer")
        if not 1 <= limit <= MAX_LIMIT:
            raise BadRequest(f"limit must be 1..{MAX_LIMIT}")
        cursor = 0
        raw_cursor = body.get("cursor")
        if raw_cursor is not None:
            if not isinstance(raw_cursor, str):
                raise BadRequest("cursor must be a base64 string")
            try:
                cursor = int(base64.b64decode(raw_cursor.encode("ascii"), validate=True))
            except Exception as exc:
                raise BadRequest(
                    "cursor must be base64 of a non-negative integer"
                ) from exc
            if cursor < 0:
                raise BadRequest("cursor must be non-negative")

        source = self.registry[source_type]
        matching = [
            record
            for record in source.records
            if record.ts is not None
            and from_ts <= record.ts <= to_ts
            and entity_matches(entities, record.leaves)
        ]
        offset = min(cursor, len(matching))
        page = matching[offset : offset + limit]
        hits = [
            {
                "observed_at": format_event_ts(record.ts),
                "source_type": source_type,
                "event": record.event,
                "raw_ref": record.raw_ref,
            }
            for record in page
        ]
        payload: dict[str, Any] = {
            "hits": hits,
            "total_scanned": source.line_count,
        }
        next_offset = offset + len(page)
        if next_offset < len(matching):
            payload["next_cursor"] = base64.b64encode(str(next_offset).encode()).decode()
        return payload


def make_handler(registry: dict[str, Source], token: str) -> type[Handler]:
    """Bind a registry + token into a handler class (pure stdlib pattern)."""
    return type(
        "BoundHandler",
        (Handler,),
        {"registry": registry, "registry_token": token},
    )


def make_test_server(
    registry: dict[str, Source],
    token: str = DEFAULT_TOKEN,
    host: str = "127.0.0.1",
) -> ThreadingHTTPServer:
    """Start a disposable in-process server on port 0 for tests."""
    server = ThreadingHTTPServer((host, 0), make_handler(registry, token))
    Thread(target=server.serve_forever, daemon=True).start()
    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="reference log platform simulator")
    parser.add_argument("--fixtures-dir", required=True, help="directory of fixtures")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8097)
    args = parser.parse_args(argv)
    registry = load_registry(Path(args.fixtures_dir))
    token = os.environ.get("LOGHUB_SIM_TOKEN", DEFAULT_TOKEN)
    total_lines = sum(source.line_count for source in registry.values())
    print(
        f"loghub-sim listening on http://{args.host}:{args.port} "
        f"(sources: {','.join(sorted(registry))}; lines={total_lines})",
        flush=True,
    )
    server = ThreadingHTTPServer((args.host, args.port), make_handler(registry, token))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
