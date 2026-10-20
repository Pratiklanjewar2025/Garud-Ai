"""Match only exact PURL/version pairs from a locally reviewed OSV snapshot."""
import json
import os
import re
from pathlib import Path

ADVISORY_ID = re.compile(r"^(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9-]+|OSV-[a-z0-9-]+)$")
DEFAULT_SNAPSHOT = Path(__file__).with_name("osv-snapshot.json")


def match_vulnerabilities(libraries: list[dict], snapshot_path: str | None = None):
    path = Path(snapshot_path or os.environ.get("OSV_SNAPSHOT_PATH", str(DEFAULT_SNAPSHOT)))
    try:
        snapshot = json.loads(path.read_text(encoding="utf-8"))
        if snapshot.get("schema_version") != "1.0.0" or snapshot.get("source") != "OSV" or not isinstance(snapshot.get("advisories"), list):
            raise ValueError("Invalid advisory snapshot")
    except (OSError, ValueError, TypeError):
        return [], "unsupported", "Reviewed OSV snapshot unavailable"
    if not snapshot["advisories"]:
        return [], "unsupported", "OSV snapshot has no vetted advisory records"
    matches = []
    for lib in libraries:
        if not lib.get("purl") or not lib.get("version") or lib.get("source_confidence") != "confirmed_metadata":
            continue
        for advisory in snapshot["advisories"][:10000]:
            if (advisory.get("purl") == lib["purl"] and advisory.get("version") == lib["version"]
                    and ADVISORY_ID.fullmatch(str(advisory.get("id", "")))
                    and advisory.get("source_url") == f"https://osv.dev/vulnerability/{advisory['id']}"):
                matches.append({"library": lib["name"], "purl": lib["purl"], "version": lib["version"],
                                "vuln_id": advisory["id"], "source": "OSV", "source_url": advisory["source_url"],
                                "severity": advisory.get("severity") if advisory.get("severity") in ("low", "medium", "high", "critical") else "info",
                                "snapshot_date": snapshot.get("retrieved_at")})
    return matches[:200], "partial", "Selective OSV snapshot; unmatched components remain unassessed"
