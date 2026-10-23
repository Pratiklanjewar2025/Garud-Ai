"""Threat Feed Providers for GARUD-AI: MalwareBazaar, URLhaus, AbuseIPDB, and Curated Baseline.

Implements resilient network queries with immediate local offline snapshot fallback,
ensuring 100% operational reliability in air-gapped or offline development environments.
"""
from __future__ import annotations

import json
import logging
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
import urllib.request
import urllib.error

logger = logging.getLogger(__name__)

CURATED_PATH = Path(__file__).resolve().parent.parent / "providers" / "data" / "curated_threat_feed.json"


class BaseFeedProvider(ABC):
    """Abstract base class for all threat feed intelligence providers."""

    name: str = "base"

    @abstractmethod
    def fetch_indicators(self) -> List[Dict[str, Any]]:
        """Fetch and normalize indicators into structured feed indicator dictionaries."""
        raise NotImplementedError


class CuratedThreatFeedProvider(BaseFeedProvider):
    """Offline verified baseline threat intelligence curated for mobile threat actors and families."""

    name: str = "garud_curated"

    def __init__(self, data_path: Optional[Path] = None):
        self.data_path = data_path or CURATED_PATH

    def fetch_indicators(self) -> List[Dict[str, Any]]:
        if not self.data_path.exists():
            logger.warning(f"Curated threat feed not found at {self.data_path}")
            return []

        try:
            with open(self.data_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            raw_items = data.get("indicators", [])
            indicators = []
            now = datetime.now(timezone.utc)

            for item in raw_items:
                indicators.append({
                    "provider": item.get("provider", self.name),
                    "indicator_type": item["indicator_type"].strip().lower(),
                    "indicator_value": item["indicator_value"].strip().lower() if item["indicator_type"] != "url" else item["indicator_value"].strip(),
                    "threat_family": item.get("threat_family"),
                    "threat_type": item.get("threat_type"),
                    "severity": item.get("severity", "high"),
                    "confidence": float(item.get("confidence", 0.90)),
                    "tags": item.get("tags", []),
                    "feed_version": data.get("version", "curated_v1"),
                    "raw_metadata": item.get("raw_metadata", {}),
                    "first_seen": now,
                    "last_seen": now,
                })
            return indicators
        except Exception as e:
            logger.error(f"Failed to load curated threat feed: {e}")
            return []


class MalwareBazaarProvider(BaseFeedProvider):
    """MalwareBazaar recent malware indicators provider with automatic offline fallback."""

    name: str = "malwarebazaar"
    API_URL = "https://mb-api.abuse.ch/api/v1/"

    def fetch_indicators(self) -> List[Dict[str, Any]]:
        now = datetime.now(timezone.utc)
        indicators: List[Dict[str, Any]] = []

        # Attempt live API query with short timeout
        try:
            req_data = "query=get_recent&selector=100".encode("utf-8")
            req = urllib.request.Request(
                self.API_URL,
                data=req_data,
                headers={"User-Agent": "GARUD-AI/1.0 ThreatFeedIngest"},
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                if resp.status == 200:
                    payload = json.loads(resp.read().decode("utf-8"))
                    if payload.get("query_status") == "ok":
                        for item in payload.get("data", []):
                            sha256 = item.get("sha256_hash")
                            if sha256:
                                sig = item.get("signature") or item.get("file_type") or "Unknown"
                                indicators.append({
                                    "provider": self.name,
                                    "indicator_type": "hash_sha256",
                                    "indicator_value": sha256.strip().lower(),
                                    "threat_family": sig,
                                    "threat_type": item.get("file_type", "malware"),
                                    "severity": "critical" if item.get("file_type") in ("apk", "dex") else "high",
                                    "confidence": 0.95,
                                    "tags": item.get("tags") or [item.get("file_type", "binary")],
                                    "feed_version": "mb_live",
                                    "raw_metadata": {
                                        "first_seen": item.get("first_seen"),
                                        "reporter": item.get("reporter"),
                                        "file_type": item.get("file_type"),
                                    },
                                    "first_seen": now,
                                    "last_seen": now,
                                })
                        if indicators:
                            return indicators
        except Exception as e:
            logger.info(f"MalwareBazaar live API unavailable ({e}), using curated offline snapshot.")

        # Fallback to curated dataset for malwarebazaar
        curated = CuratedThreatFeedProvider().fetch_indicators()
        return [ind for ind in curated if ind["provider"] == self.name]


class URLhausProvider(BaseFeedProvider):
    """URLhaus malicious URL and payload delivery provider with automatic offline fallback."""

    name: str = "urlhaus"
    API_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/100/"

    def fetch_indicators(self) -> List[Dict[str, Any]]:
        now = datetime.now(timezone.utc)
        indicators: List[Dict[str, Any]] = []

        try:
            req = urllib.request.Request(
                self.API_URL,
                headers={"User-Agent": "GARUD-AI/1.0 ThreatFeedIngest"},
                method="GET"
            )
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                if resp.status == 200:
                    payload = json.loads(resp.read().decode("utf-8"))
                    if payload.get("query_status") == "ok":
                        for item in payload.get("urls", []):
                            url_val = item.get("url")
                            if url_val:
                                indicators.append({
                                    "provider": self.name,
                                    "indicator_type": "url",
                                    "indicator_value": url_val.strip(),
                                    "threat_family": item.get("threat"),
                                    "threat_type": "payload_url",
                                    "severity": "high",
                                    "confidence": 0.92,
                                    "tags": item.get("tags") or ["malicious_url"],
                                    "feed_version": "urlhaus_live",
                                    "raw_metadata": {"status": item.get("url_status"), "threat": item.get("threat")},
                                    "first_seen": now,
                                    "last_seen": now,
                                })
                        if indicators:
                            return indicators
        except Exception as e:
            logger.info(f"URLhaus live API unavailable ({e}), using curated offline snapshot.")

        curated = CuratedThreatFeedProvider().fetch_indicators()
        return [ind for ind in curated if ind["provider"] == self.name]


class AbuseIPDBProvider(BaseFeedProvider):
    """AbuseIPDB malicious C2 and scanning IP provider with offline fallback."""

    name: str = "abuseipdb"

    def fetch_indicators(self) -> List[Dict[str, Any]]:
        # In baseline / air-gapped runs, provides curated abusive IP indicators
        curated = CuratedThreatFeedProvider().fetch_indicators()
        return [ind for ind in curated if ind["provider"] == self.name]

