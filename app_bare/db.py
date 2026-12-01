"""Optional SQLite/PostgreSQL DB-API facade for the bare app.

SQLite remains the dependency-free local default.  PostgreSQL is selected only
when an explicit ``postgresql://`` / ``postgres://`` URL is supplied (via
``SOC_DB_URL`` or ``--db``).  The rest of ``app_bare`` keeps using the small
subset of the ``sqlite3`` API it already relies on: ``execute``,
``executescript``, ``fetchone``, ``fetchall``, ``in_transaction``, ``commit``
and ``rollback``.

The facade is deliberately narrow.  It translates the SQLite-isms used by this
repository, normalizes PostgreSQL rows to the strings/JSON text the application
already expects, and maps PostgreSQL constraint errors onto ``sqlite3`` error
classes so existing ``except sqlite3.IntegrityError`` boundaries keep working.
"""

from __future__ import annotations

import atexit
import contextlib
import importlib
import json
import os
import re
import sqlite3
import threading
import uuid
from collections.abc import Iterator, Mapping, Sequence
from datetime import date, datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any

POSTGRES_SCHEMES = ("postgresql://", "postgres://")
DEFAULT_SQLITE_PATH = Path("var") / "soc.db"

_PRAGMA_NOOP = frozenset(
    {"foreign_keys", "journal_mode", "busy_timeout", "synchronous"}
)
_DOLLAR_TAG = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$")
_TABLE_INFO = re.compile(
    r"^\s*PRAGMA\s+table_info\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*$",
    re.IGNORECASE,
)


class Error(sqlite3.Error):
    """PostgreSQL error that existing ``except sqlite3.Error`` catches."""


class IntegrityError(sqlite3.IntegrityError, Error):
    """PostgreSQL constraint/trigger error for existing integrity handlers."""


class OperationalError(sqlite3.OperationalError, Error):
    """PostgreSQL connection/operational error."""


def is_postgres_target(target: object) -> bool:
    """Return true when *target* is a PostgreSQL connection URL."""

    return isinstance(target, str) and target.strip().lower().startswith(
        POSTGRES_SCHEMES
    )


def describe_target(target: object) -> str:
    """Return a stable human-readable database target for logs/results."""

    text = str(target)
    if is_postgres_target(text):
        return text
    return str(Path(text).resolve())


def connect(target: Path | str | None = None) -> "Connection":
    """Open a SQLite or PostgreSQL connection.

    ``target`` may be a filesystem path or a PostgreSQL URL.  When omitted,
    ``SOC_DB_URL`` wins over ``SOC_DB_PATH``; the fallback is ``var/soc.db``.
    """

    if target is None:
        target = (
            (os.environ.get("SOC_DB_URL") or "").strip()
            or (os.environ.get("SOC_DB_PATH") or "").strip()
            or DEFAULT_SQLITE_PATH
        )
    if is_postgres_target(target):
        return _connect_postgres(str(target).strip())
    return _connect_sqlite(Path(target))


def _connect_sqlite(path: Path) -> "Connection":
    text = str(path)
    if text != ":memory:":
        path.parent.mkdir(parents=True, exist_ok=True)
    raw = sqlite3.connect(text, timeout=10, isolation_level=None)
    raw.row_factory = sqlite3.Row
    conn = Connection(raw, backend="sqlite")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


_POOLS: dict[str, Any] = {}
_POOLS_LOCK = threading.Lock()


def _configure_pooled_connection(conn: Any) -> None:
    conn.autocommit = True
    conn.row_factory = importlib.import_module("psycopg.rows").dict_row


def _get_pool(url: str) -> Any:
    try:
        psycopg_pool = importlib.import_module("psycopg_pool")
    except ImportError as exc:  # pragma: no cover - depends on host packages
        raise RuntimeError(
            "PostgreSQL support requires psycopg 3 with the connection pool: "
            "pip install 'psycopg[binary,pool]'"
        ) from exc
    with _POOLS_LOCK:
        pool = _POOLS.get(url)
        if pool is None:
            pool = psycopg_pool.ConnectionPool(
                conninfo=url,
                min_size=0,
                max_size=10,
                open=False,
                check=psycopg_pool.ConnectionPool.check_connection,
                close_returns=True,
                configure=_configure_pooled_connection,
            )
            pool.open()
            _POOLS[url] = pool
        return pool


def close_pools() -> None:
    with _POOLS_LOCK:
        pools = list(_POOLS.values())
        _POOLS.clear()
    for pool in pools:
        with contextlib.suppress(Exception):
            pool.close()


atexit.register(close_pools)


def _connect_postgres(url: str) -> "Connection":
    try:
        pool = _get_pool(url)
        raw = pool.getconn()
    except Exception as exc:  # pragma: no cover - requires a PG server
        raise _translate_exception(exc) from exc
    return Connection(raw, backend="postgres", pool=pool)


class Connection:
    """Thin adapter that exposes the sqlite3 subset used by ``app_bare``."""

    def __init__(self, raw: Any, *, backend: str, pool: Any = None) -> None:
        self._raw = raw
        self.backend = backend
        self._pool = pool
        self._postgres_transaction = False

    @property
    def is_postgres(self) -> bool:
        return self.backend == "postgres"

    @property
    def in_transaction(self) -> bool:
        if self.is_postgres:
            return self._postgres_transaction
        return bool(self._raw.in_transaction)

    def execute(
        self, sql: str, params: Sequence[Any] = ()
    ) -> "Cursor":
        text = str(sql)
        values = tuple(params)
        if self.is_postgres:
            text, values = translate_sql(text, values)
        try:
            if self.is_postgres:
                # psycopg performs client-side placeholder parsing whenever
                # params is a sequence (even empty), so literal '%' in DDL
                # breaks; sqlite3 in turn rejects None, so scope to PG only.
                cursor = self._raw.execute(text, values or None)
            else:
                cursor = self._raw.execute(text, values)
        except Exception as exc:
            raise _translate_exception(exc) from exc
        if self.is_postgres:
            self._track_transaction(text)
        return Cursor(cursor, postgres=self.is_postgres)

    def executemany(
        self, sql: str, params_seq: Sequence[Sequence[Any]]
    ) -> "Cursor":
        text = str(sql)
        rows = [tuple(params) for params in params_seq]
        if self.is_postgres:
            text, _ = translate_sql(text, ())
        try:
            cursor = self._raw.executemany(text, rows)
        except Exception as exc:
            raise _translate_exception(exc) from exc
        if self.is_postgres:
            self._track_transaction(text)
        return Cursor(cursor, postgres=self.is_postgres)

    def executescript(self, script: str) -> None:
        if not self.is_postgres:
            try:
                self._raw.executescript(str(script))
            except Exception as exc:
                raise _translate_exception(exc) from exc
            return
        for statement in split_sql(str(script)):
            statement = statement.strip()
            if not statement:
                continue
            if statement.upper() in {"BEGIN", "COMMIT", "ROLLBACK"}:
                continue
            self.execute(statement)

    def commit(self) -> None:
        if self.is_postgres:
            if self._postgres_transaction:
                self.execute("COMMIT")
            return
        self._raw.commit()

    def rollback(self) -> None:
        if self.is_postgres:
            if self._postgres_transaction:
                self.execute("ROLLBACK")
            return
        self._raw.rollback()

    def close(self) -> None:
        if self._pool is not None:
            if self._postgres_transaction:
                self.rollback()
            self._pool.putconn(self._raw)
            return
        self._raw.close()

    def _track_transaction(self, sql: str) -> None:
        upper = sql.lstrip().upper()
        if upper.startswith("BEGIN"):
            self._postgres_transaction = True
        elif upper.startswith(("COMMIT", "ROLLBACK")):
            self._postgres_transaction = False

    def __enter__(self) -> "Connection":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        if exc_type is None:
            self.commit()
        else:
            self.rollback()


class Cursor:
    """Cursor wrapper that normalizes PostgreSQL values on read."""

    def __init__(self, raw: Any, *, postgres: bool) -> None:
        self._raw = raw
        self._postgres = postgres

    def fetchone(self) -> Any:
        row = self._raw.fetchone()
        if row is None or not self._postgres:
            return row
        return _normalize_row(row)

    def fetchall(self) -> list[Any]:
        rows = self._raw.fetchall()
        if not self._postgres:
            return list(rows)
        return [_normalize_row(row) for row in rows]

    def __iter__(self) -> Iterator[Any]:
        for row in self._raw:
            yield _normalize_row(row) if self._postgres else row

    @property
    def rowcount(self) -> int:
        return int(self._raw.rowcount)

    @property
    def lastrowid(self) -> int | None:
        return getattr(self._raw, "lastrowid", None)

    def close(self) -> None:
        self._raw.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._raw, name)


class Row(Mapping[str, Any]):
    """Small mapping row with ``sqlite3.Row``-style integer indexing."""

    __slots__ = ("_data",)

    def __init__(self, data: Mapping[str, Any]) -> None:
        self._data = dict(data)

    def __getitem__(self, key: str | int) -> Any:
        if isinstance(key, int):
            return list(self._data.values())[key]
        return self._data[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)

    def keys(self) -> Any:
        return self._data.keys()

    def items(self) -> Any:
        return self._data.items()

    def values(self) -> Any:
        return self._data.values()

    def __repr__(self) -> str:
        return f"Row({self._data!r})"


def _normalize_row(row: Any) -> Row:
    if isinstance(row, Mapping):
        return Row({key: _normalize_value(value) for key, value in row.items()})
    values = list(row)
    return Row({str(index): _normalize_value(value) for index, value in enumerate(values)})


def _normalize_value(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, datetime):
        return _format_datetime(value)
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, (dict, list)):
        return json.dumps(
            value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        )
    if isinstance(value, memoryview):
        return bytes(value)
    return value


def _format_datetime(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return (
        value.astimezone(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _translate_exception(exc: Exception) -> Exception:
    try:
        psycopg = importlib.import_module("psycopg")
        pg_errors = importlib.import_module("psycopg.errors")
    except ImportError:  # pragma: no cover - psycopg is optional
        return exc

    integrity_errors = (
        pg_errors.IntegrityConstraintViolation,
        pg_errors.RaiseException,
    )
    if isinstance(exc, integrity_errors):
        return IntegrityError(str(exc))
    if isinstance(exc, (psycopg.OperationalError, psycopg.InterfaceError)):
        return OperationalError(str(exc))
    if isinstance(exc, psycopg.Error):
        return Error(str(exc))
    return exc


def translate_sql(sql: str, params: Sequence[Any]) -> tuple[str, tuple[Any, ...]]:
    """Translate the SQLite SQL used by this repo into PostgreSQL SQL."""

    text = str(sql).strip()
    table_info = _TABLE_INFO.match(text)
    if table_info is not None:
        table = table_info.group(1)
        return (
            "SELECT column_name AS name FROM information_schema.columns "
            "WHERE table_schema = current_schema() AND table_name = "
            f"'{table}' ORDER BY ordinal_position",
            (),
        )
    if text.upper().startswith("PRAGMA "):
        name = text.split(None, 1)[1].split("=", 1)[0].strip().lower()
        if name in _PRAGMA_NOOP:
            return "SELECT 1", ()
        raise RuntimeError(f"unsupported PRAGMA for PostgreSQL: {text}")

    text = re.sub(
        r"\bSELECT\s+name\s+FROM\s+sqlite_master\b",
        "SELECT table_name AS name FROM information_schema.tables",
        text,
        flags=re.IGNORECASE,
    )
    text = re.sub(
        r"\bsqlite_master\b", "information_schema.tables", text, flags=re.IGNORECASE
    )
    text = re.sub(
        r"\btype\s*=\s*'table'",
        "table_type = 'BASE TABLE'",
        text,
        flags=re.IGNORECASE,
    )
    text = re.sub(r"\bname\s*=\s*\?", "table_name = ?", text, flags=re.IGNORECASE)
    if "information_schema.tables" in text.lower():
        if "table_schema" not in text.lower():
            if re.search(r"\bWHERE\b", text, flags=re.IGNORECASE):
                text = re.sub(
                    r"\bWHERE\b",
                    "WHERE table_schema = current_schema() AND",
                    text,
                    count=1,
                    flags=re.IGNORECASE,
                )
            else:
                text = f"{text} WHERE table_schema = current_schema()"

    insert_or_ignore = bool(
        re.match(r"^\s*INSERT\s+OR\s+IGNORE\s+INTO\b", text, flags=re.IGNORECASE)
    )
    if insert_or_ignore:
        text = re.sub(
            r"^\s*INSERT\s+OR\s+IGNORE\s+INTO\b",
            "INSERT INTO",
            text,
            count=1,
            flags=re.IGNORECASE,
        )
        text = text.rstrip().rstrip(";")
        if re.search(r"\bON\s+CONFLICT\b", text, flags=re.IGNORECASE) is None:
            text = f"{text} ON CONFLICT DO NOTHING"

    text = re.sub(
        r"^\s*BEGIN\s+(?:IMMEDIATE|EXCLUSIVE)\b",
        "BEGIN",
        text,
        count=1,
        flags=re.IGNORECASE,
    )
    return _replace_qmarks(text), tuple(params)


def _replace_qmarks(sql: str) -> str:
    """Replace ``?`` placeholders outside quoted strings/comments."""

    out: list[str] = []
    index = 0
    length = len(sql)
    while index < length:
        char = sql[index]
        if char == "'":
            end = _scan_quoted(sql, index, "'")
            out.append(sql[index:end])
            index = end
            continue
        if char == '"':
            end = _scan_quoted(sql, index, '"')
            out.append(sql[index:end])
            index = end
            continue
        if sql.startswith("--", index):
            end = sql.find("\n", index)
            if end == -1:
                out.append(sql[index:])
                break
            out.append(sql[index:end])
            index = end
            continue
        if sql.startswith("/*", index):
            end = sql.find("*/", index + 2)
            if end == -1:
                out.append(sql[index:])
                break
            out.append(sql[index : end + 2])
            index = end + 2
            continue
        if char == "$":
            match = _DOLLAR_TAG.match(sql, index)
            if match is not None:
                tag = match.group(0)
                end = sql.find(tag, match.end())
                if end == -1:
                    out.append(sql[index:])
                    break
                end += len(tag)
                out.append(sql[index:end])
                index = end
                continue
        if char == "?":
            out.append("%s")
        else:
            out.append(char)
        index += 1
    return "".join(out)


def _scan_quoted(sql: str, start: int, quote: str) -> int:
    index = start + 1
    while index < len(sql):
        if sql[index] == quote:
            if index + 1 < len(sql) and sql[index + 1] == quote:
                index += 2
                continue
            return index + 1
        index += 1
    return len(sql)


def split_sql(script: str) -> list[str]:
    """Split a PostgreSQL script on top-level semicolons.

    Dollar-quoted function bodies, quoted strings, and comments are preserved.
    """

    statements: list[str] = []
    start = 0
    index = 0
    length = len(script)
    while index < length:
        char = script[index]
        if char == "'":
            index = _scan_quoted(script, index, "'")
            continue
        if char == '"':
            index = _scan_quoted(script, index, '"')
            continue
        if script.startswith("--", index):
            end = script.find("\n", index)
            index = length if end == -1 else end + 1
            continue
        if script.startswith("/*", index):
            end = script.find("*/", index + 2)
            index = length if end == -1 else end + 2
            continue
        if char == "$":
            match = _DOLLAR_TAG.match(script, index)
            if match is not None:
                tag = match.group(0)
                end = script.find(tag, match.end())
                index = length if end == -1 else end + len(tag)
                continue
        if char == ";":
            statements.append(script[start:index])
            start = index + 1
        index += 1
    tail = script[start:]
    if tail.strip():
        statements.append(tail)
    return statements
