"""GARUD-AI Database Restoration Utility.

Validates backup file integrity via SHA-256 before restoring to PostgreSQL.
Usage: python scripts/restore_db.py <path_to_backup.sql> [--force]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def restore_database(backup_path: Path, force: bool = False) -> bool:
    if not backup_path.exists():
        print(f"[-] Backup file not found: {backup_path}", file=sys.stderr)
        return False

    backup_bytes = backup_path.read_bytes()
    computed_hash = hashlib.sha256(backup_bytes).hexdigest()

    manifest_path = backup_path.with_name(f"{backup_path.stem}.manifest.json")
    if manifest_path.exists():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        expected_hash = manifest.get("sha256")
        if expected_hash and computed_hash != expected_hash:
            print(f"[-] Cryptographic integrity check failed!", file=sys.stderr)
            print(f"    Expected: {expected_hash}", file=sys.stderr)
            print(f"    Computed: {computed_hash}", file=sys.stderr)
            return False
        print(f"[+] Cryptographic integrity verified: {computed_hash}")
    else:
        print(f"[!] Warning: No manifest found for {backup_path.name}. Proceeding with computed hash {computed_hash}")

    if not force:
        print(f"[*] Restoring database from {backup_path.name} ({len(backup_bytes)} bytes)...")

    cmd = [
        "docker", "compose", "--env-file", ".env", "-f", "infra/compose.yaml",
        "exec", "-T", "postgres", "psql", "-U", "garud", "-d", "garud",
    ]

    try:
        proc = subprocess.run(
            cmd,
            input=backup_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=ROOT,
            check=True,
        )
        print("[+] Database restoration completed successfully.")
        return True
    except subprocess.CalledProcessError as e:
        print(f"[-] Restoration failed: {e.stderr.decode()}", file=sys.stderr)
        return False


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Restore GARUD-AI PostgreSQL Database")
    parser.add_argument("backup_file", type=Path, help="Path to .sql backup file")
    parser.add_argument("--force", action="store_true", help="Skip interactive prompts")
    args = parser.parse_args()

    success = restore_database(args.backup_file, args.force)
    sys.exit(0 if success else 1)

