#!/usr/bin/env python3
"""Create a consistent database backup with a SHA-256 manifest.

SQLite uses the online backup API. PostgreSQL uses ``pg_dump --format=custom``.
Object-store contents are not copied here; configure MinIO lifecycle/replication
separately.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app_w6.config import load_settings  # noqa: E402


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def backup_sqlite(source: Path, destination: Path) -> None:
    if not source.exists():
        raise FileNotFoundError(f"SQLite database not found: {source}")
    source_conn = sqlite3.connect(f"file:{source}?mode=ro", uri=True)
    destination_conn = sqlite3.connect(destination)
    try:
        source_conn.backup(destination_conn)
    finally:
        destination_conn.close()
        source_conn.close()


def backup_postgres(dsn: str, destination: Path) -> None:
    if shutil.which("pg_dump") is None:
        raise RuntimeError("pg_dump is not installed")
    subprocess.run(
        [
            "pg_dump",
            "--format=custom",
            "--no-owner",
            "--file",
            str(destination),
            dsn,
        ],
        check=True,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="backup root (default: $SOC_BACKUP_DIR or ./backups)",
    )
    args = parser.parse_args()

    settings = load_settings()
    root = args.output or Path(os.environ.get("SOC_BACKUP_DIR", "backups"))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target = root / stamp
    target.mkdir(parents=True, exist_ok=False)

    try:
        if settings.db_url:
            if not settings.db_url.startswith(("postgresql://", "postgres://")):
                raise RuntimeError("SOC_DB_URL must be a PostgreSQL URL")
            database = target / "postgres.dump"
            backup_postgres(settings.db_url, database)
            backend = "postgresql"
        else:
            database = target / "sqlite.db"
            backup_sqlite(Path(settings.db_path), database)
            backend = "sqlite"
    except Exception:
        shutil.rmtree(target, ignore_errors=True)
        raise

    manifest = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "backend": backend,
        "database": database.name,
        "sha256": _sha256(database),
        "size_bytes": database.stat().st_size,
    }
    (target / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(json.dumps({"backup": str(target), **manifest}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
