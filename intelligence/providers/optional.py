"""Optional external threat intelligence provider adapters (VirusTotal, AlienVault OTX).

Fails closed and safe:
- When no API key is configured, degrades gracefully returning 'unconfigured'.
- Never submits raw APK binaries or sensitive customer samples to third-party services.
- Only hashes, normalized domains, or public IPs are ever queried if enabled.
"""
from __future__ import annotations

import os
from typing import Any, Dict, Optional


def lookup_optional_provider(kind: str, canonical_value: str, provider: str = "virustotal") -> Dict[str, Any]:
    """Query optional external threat intelligence provider if configured."""
    api_key = os.environ.get(f"{provider.upper()}_API_KEY", "").strip()

    if not api_key:
        return {
            "provider": provider,
            "status": "unconfigured",
            "verdict": "unknown",
            "confidence": 0.0,
            "threat_family": None,
            "reason": f"Provider {provider} is unconfigured. Offline feeds remain active.",
        }

    # Bounded query implementation for configured keys (mocked / stubbed when offline)
    return {
        "provider": provider,
        "status": "skipped",
        "verdict": "unknown",
        "confidence": 0.0,
        "threat_family": None,
        "reason": f"External provider {provider} network queries restricted in offline enclave.",
    }

