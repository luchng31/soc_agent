#!/usr/bin/env python3
"""Restore a backup created by scripts/backup.py.

This is destructive. SQLite keeps a pre-restore copy next to the target;
PostgreSQL uses ``pg_restore --clean --if-exists``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app_w6.config import load_settings  # noqa: E402


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _latest(root: Path) -> Path:
    candidates = sorted(path for path in root.iterdir() if path.is_dir())
    if not candidates:
        raise FileNotFoundError(f"no backups under {root}")
    return candidates[-1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup", type=Path, required=True)
    parser.add_argument(
        "--confirm",
        action="store_true",
        help="required acknowledgement that the target will be overwritten",
    )
    args = parser.parse_args()
    if not args.confirm:
        print("refusing to restore without --confirm", file=sys.stderr)
        return 2

    backup = _latest(args.backup) if args.backup.is_dir() and not (
        args.backup / "manifest.json"
    ).exists() else args.backup
    manifest_path = backup / "manifest.json"
    if not manifest_path.exists():
        print(f"manifest not found: {manifest_path}", file=sys.stderr)
        return 2
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    database = backup / str(manifest["database"])
    if not database.exists():
        print(f"backup payload not found: {database}", file=sys.stderr)
        return 2
    if _sha256(database) != manifest.get("sha256"):
        print("backup checksum mismatch; refusing to restore", file=sys.stderr)
        return 2

    settings = load_settings()
    if manifest["backend"] == "sqlite":
        target = Path(settings.db_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            shutil.copy2(target, target.with_suffix(target.suffix + ".pre-restore"))
        shutil.copy2(database, target)
    elif manifest["backend"] == "postgresql":
        if not settings.db_url:
            print("SOC_DB_URL is required for a PostgreSQL restore", file=sys.stderr)
            return 2
        if shutil.which("pg_restore") is None:
            print("pg_restore is not installed", file=sys.stderr)
            return 2
        subprocess.run(
            [
                "pg_restore",
                "--clean",
                "--if-exists",
                "--no-owner",
                "--dbname",
                settings.db_url,
                str(database),
            ],
            check=True,
        )
    else:
        print(f"unknown backend: {manifest['backend']}", file=sys.stderr)
        return 2
    print(f"restored {backup} -> {manifest['backend']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
