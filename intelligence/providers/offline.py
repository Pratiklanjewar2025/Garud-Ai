"""Curated offline threat intelligence feed provider."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

FEED_FILE = Path(__file__).resolve().parent / "data" / "threat_feed.json"

_FEED_CACHE: Optional[Dict[str, Any]] = None


def load_threat_feed() -> Dict[str, Any]:
    """Load and cache the offline threat intelligence feed."""
    global _FEED_CACHE
    if _FEED_CACHE is None:
        if FEED_FILE.exists():
            _FEED_CACHE = json.loads(FEED_FILE.read_text(encoding="utf-8"))
        else:
            _FEED_CACHE = {
                "schema_version": "1.0.0",
                "feed_version": "2026.10.1",
                "generated_at": "2026-10-21T00:00:00Z",
                "publisher": "GARUD-AI Threat Research Lab",
                "entries": [],
            }
    return _FEED_CACHE


def lookup_offline_indicator(kind: str, canonical_value: str) -> Dict[str, Any]:
    """Look up an IOC in the curated offline threat intelligence feed.

    Returns:
        Dict containing verdict ('clean', 'suspicious', 'malicious', 'unknown'),
        confidence (0.0 to 1.0), threat_family, tags, and attribution notes.
    """
    feed = load_threat_feed()
    target_val = canonical_value.lower().strip()
    target_kind = kind.lower().strip()

    for entry in feed.get("entries", []):
        if entry["kind"].lower() == target_kind and entry["value"].lower() == target_val:
            return {
                "verdict": entry.get("verdict", "unknown"),
                "confidence": entry.get("confidence", 0.5),
                "threat_family": entry.get("threat_family"),
                "threat_type": entry.get("threat_type"),
                "tags": entry.get("tags", []),
                "attribution_note": entry.get("attribution_note", ""),
                "provider": "garud_offline_feed",
                "feed_version": feed.get("feed_version", "unknown"),
            }

    # Unknown indicator - never invent a malicious or clean verdict
    return {
        "verdict": "unknown",
        "confidence": 0.0,
        "threat_family": None,
        "threat_type": None,
        "tags": [],
        "attribution_note": "No match in curated offline threat intelligence feed. Absence of data is not proof of safety.",
        "provider": "garud_offline_feed",
        "feed_version": feed.get("feed_version", "unknown"),
    }

