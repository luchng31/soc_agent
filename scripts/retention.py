#!/usr/bin/env python3
"""Run the retention job manually.

Default is a dry run.  ``--apply`` redacts raw alert payloads for old closed
cases, clears old tool error text, and records the run in ``retention_runs``.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app_w6 import db  # noqa: E402
from app_w6.config import load_settings  # noqa: E402
from app_w6.retention import RetentionPolicy, run_retention  # noqa: E402
from app_w6.services.object_store import ObjectStore  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--apply",
        action="store_true",
        help="apply redaction (default is dry run)",
    )
    parser.add_argument(
        "--no-objects",
        action="store_true",
        help="skip raw object deletion even when MinIO is enabled",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="run even when SOC_RETENTION_ENABLED is false",
    )
    args = parser.parse_args()

    settings = load_settings()
    if not settings.retention_enabled and not args.force:
        print(
            json.dumps(
                {"status": "disabled", "enabled": False},
                ensure_ascii=False,
                sort_keys=True,
            )
        )
        return 0
    db.init_db(settings)
    policy = RetentionPolicy.from_settings(settings)
    objects = None if args.no_objects else ObjectStore(settings)
    with db.connection(settings) as conn:
        summary = run_retention(
            conn,
            policy,
            actor="cli:retention",
            dry_run=not args.apply,
            object_store=objects,
        )
    print(json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True))
    return 1 if summary["archive_errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
