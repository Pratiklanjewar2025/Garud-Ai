"""GARUD-AI Database Backup Utility (PostgreSQL + pgvector).

Performs consistent logical backup with cryptographic SHA-256 checksum verification.
Usage: python scripts/backup_db.py [--output-dir backups/]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def backup_database(output_dir: Path | None = None) -> tuple[Path, str]:
    if output_dir is None:
        output_dir = ROOT / "backups"
    output_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%SZ")
    backup_filename = f"garud_backup_{timestamp}.sql"
    backup_path = output_dir / backup_filename
    manifest_path = output_dir / f"garud_backup_{timestamp}.manifest.json"

    print(f"[*] Starting GARUD-AI database backup to {backup_path}...")

    cmd = [
        "docker", "compose", "--env-file", ".env", "-f", "infra/compose.yaml",
        "exec", "-T", "postgres", "pg_dump", "-U", "garud", "-d", "garud",
        "--clean", "--if-exists", "--no-owner", "--no-privileges",
    ]

    try:
        with open(backup_path, "wb") as f:
            proc = subprocess.run(cmd, stdout=f, stderr=subprocess.PIPE, cwd=ROOT, check=True)
    except subprocess.CalledProcessError as e:
        if backup_path.exists():
            backup_path.unlink()
        print(f"[-] Database backup failed: {e.stderr.decode()}", file=sys.stderr)
        sys.exit(1)

    backup_bytes = backup_path.read_bytes()
    if len(backup_bytes) < 100:
        backup_path.unlink()
        print("[-] Backup file is empty or invalid", file=sys.stderr)
        sys.exit(1)

    sha256_hash = hashlib.sha256(backup_bytes).hexdigest()

    manifest = {
        "timestamp": timestamp,
        "backup_file": backup_filename,
        "byte_size": len(backup_bytes),
        "sha256": sha256_hash,
        "database": "garud",
        "format": "sql",
        "pgvector_included": True,
    }

    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    print(f"[+] Backup completed successfully.")
    print(f"    File: {backup_path.name} ({len(backup_bytes)} bytes)")
    print(f"    SHA-256: {sha256_hash}")
    print(f"    Manifest: {manifest_path.name}")
    return backup_path, sha256_hash


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Backup GARUD-AI PostgreSQL Database")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "backups", help="Directory to save backup")
    args = parser.parse_args()
    backup_database(args.output_dir)

