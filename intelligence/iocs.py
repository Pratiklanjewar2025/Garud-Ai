"""IOC normalization, extraction, validation, and provenance categorization."""
from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse
from uuid import UUID, uuid4

from intelligence.providers.offline import lookup_offline_indicator

# Strict IP regex
IPV4_PATTERN = re.compile(r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$")
SHA256_PATTERN = re.compile(r"^[a-fA-F0-9]{64}$")

# Android XML namespaces and boilerplate domains to ignore
IGNORED_DOMAINS = {
    "schemas.android.com",
    "www.w3.org",
    "w3.org",
    "xml.org",
    "apache.org",
    "www.apache.org",
    "github.com",
    "localhost",
    "127.0.0.1",
}

IGNORED_URL_PREFIXES = (
    "android.resource://",
    "content://",
    "file://",
    "javascript:",
    "about:",
)


PRIVATE_AND_LOCAL_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("240.0.0.0/4"),
]


def is_valid_public_ip(ip_str: str) -> bool:
    """Check if string is a valid routable public IP (excluding private RFC1918, loopback, link-local)."""
    if not IPV4_PATTERN.match(ip_str):
        return False
    try:
        ip = ipaddress.ip_address(ip_str)
        if ip.is_loopback or ip.is_multicast or ip.is_link_local:
            return False
        return not any(ip in net for net in PRIVATE_AND_LOCAL_NETWORKS)
    except ValueError:
        return False


def normalize_ioc(raw_value: str, kind: str) -> Optional[str]:
    """Normalize and validate an indicator of compromise."""
    if not raw_value or not isinstance(raw_value, str):
        return None

    val = raw_value.strip()

    if kind == "hash":
        cleaned = val.lower()
        return cleaned if SHA256_PATTERN.match(cleaned) else None

    if kind == "certificate":
        cleaned = val.replace(":", "").lower()
        return cleaned if SHA256_PATTERN.match(cleaned) else None

    if kind == "ip":
        return val if is_valid_public_ip(val) else None

    if kind == "domain":
        dom = val.lower().strip(".")
        if "://" in dom:
            try:
                parsed_host = urlparse(dom).hostname
                if parsed_host:
                    dom = parsed_host
            except Exception:
                pass
        # Strip port if present
        if ":" in dom:
            dom = dom.split(":")[0]
        if dom in IGNORED_DOMAINS or dom.endswith(".android.com") or dom.endswith(".google.com"):
            return None
        if dom.startswith(("android.", "java.", "javax.", "androidx.", "com.android.", "dalvik.")):
            return None
        # Must have at least one dot and valid characters
        if "." in dom and re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", dom):
            return dom
        return None

    if kind == "url":
        if any(val.lower().startswith(p) for p in IGNORED_URL_PREFIXES):
            return None
        try:
            parsed = urlparse(val)
            if not parsed.scheme or not parsed.netloc:
                return None
            if parsed.scheme not in ("http", "https"):
                return None
            host = parsed.hostname.lower() if parsed.hostname else ""
            if host in IGNORED_DOMAINS or not host:
                return None
            # Normalized URL with lowercase host and cleaned path
            port_suffix = f":{parsed.port}" if parsed.port and parsed.port not in (80, 443) else ""
            path = parsed.path or "/"
            query = f"?{parsed.query}" if parsed.query else ""
            return f"{parsed.scheme}://{host}{port_suffix}{path}{query}"
        except Exception:
            return None

    return None


def extract_iocs_from_evidence(
    case_id: str,
    run_id: str,
    sample_sha256: str,
    certificates: List[Dict[str, Any]],
    indicators: List[Dict[str, Any]],
    network_observations: List[Dict[str, Any]],
    first_seen: str,
) -> List[Dict[str, Any]]:
    """Extract, normalize, deduplicate and enrich all IOCs from an investigation.

    Distinguishes static indicators (found in code/strings) from observed runtime contacts.
    """
    seen_keys: Set[Tuple[str, str]] = set()
    extracted_iocs: List[Dict[str, Any]] = []

    # 1. Sample File Hash
    norm_hash = normalize_ioc(sample_sha256, "hash")
    if norm_hash:
        key = ("hash", norm_hash)
        if key not in seen_keys:
            seen_keys.add(key)
            intel = lookup_offline_indicator("hash", norm_hash)
            extracted_iocs.append({
                "schema_version": "1.0.0",
                "id": str(uuid4()),
                "case_id": case_id,
                "run_id": run_id,
                "kind": "hash",
                "canonical_value": norm_hash,
                "source_kind": "static",
                "evidence_ids": [],
                "first_seen": first_seen,
                "verification_status": "verified",
                "enrichment": intel,
            })

    # 2. Certificate Fingerprints
    for cert in certificates:
        fp = cert.get("fingerprint_sha256")
        if fp:
            norm_cert = normalize_ioc(fp, "certificate")
            if norm_cert:
                key = ("certificate", norm_cert)
                if key not in seen_keys:
                    seen_keys.add(key)
                    intel = lookup_offline_indicator("certificate", norm_cert)
                    evidence_list = [cert["evidence_id"]] if cert.get("evidence_id") else []
                    extracted_iocs.append({
                        "schema_version": "1.0.0",
                        "id": str(uuid4()),
                        "case_id": case_id,
                        "run_id": run_id,
                        "kind": "certificate",
                        "canonical_value": norm_cert,
                        "source_kind": "static",
                        "evidence_ids": evidence_list,
                        "first_seen": first_seen,
                        "verification_status": "verified" if cert.get("verification_status") == "valid" else "unverified",
                        "enrichment": intel,
                    })

    # 3. Static Indicators (URLs, Domains, IPs found in decompiled code & resources)
    for ind in indicators:
        raw_kind = ind.get("kind", "")
        raw_val = ind.get("display") or ind.get("value") or ""
        evidence_list = ind.get("evidence_ids", [])

        # URL
        if raw_kind == "url" or (isinstance(raw_val, str) and raw_val.startswith("http")):
            norm_url = normalize_ioc(raw_val, "url")
            if norm_url:
                key = ("url", norm_url)
                if key not in seen_keys:
                    seen_keys.add(key)
                    intel = lookup_offline_indicator("url", norm_url)
                    extracted_iocs.append({
                        "schema_version": "1.0.0",
                        "id": str(uuid4()),
                        "case_id": case_id,
                        "run_id": run_id,
                        "kind": "url",
                        "canonical_value": norm_url,
                        "source_kind": "static",
                        "evidence_ids": evidence_list,
                        "first_seen": first_seen,
                        "verification_status": "unverified",
                        "enrichment": intel,
                    })

                # Also extract and record the domain from the URL
                parsed_dom = urlparse(norm_url).hostname
                if parsed_dom:
                    norm_dom = normalize_ioc(parsed_dom, "domain")
                    if norm_dom and ("domain", norm_dom) not in seen_keys:
                        seen_keys.add(("domain", norm_dom))
                        dom_intel = lookup_offline_indicator("domain", norm_dom)
                        extracted_iocs.append({
                            "schema_version": "1.0.0",
                            "id": str(uuid4()),
                            "case_id": case_id,
                            "run_id": run_id,
                            "kind": "domain",
                            "canonical_value": norm_dom,
                            "source_kind": "static",
                            "evidence_ids": evidence_list,
                            "first_seen": first_seen,
                            "verification_status": "unverified",
                            "enrichment": dom_intel,
                        })

        # IP
        elif raw_kind in ("ip", "ipv4") or is_valid_public_ip(str(raw_val)):
            norm_ip = normalize_ioc(str(raw_val), "ip")
            if norm_ip:
                key = ("ip", norm_ip)
                if key not in seen_keys:
                    seen_keys.add(key)
                    intel = lookup_offline_indicator("ip", norm_ip)
                    extracted_iocs.append({
                        "schema_version": "1.0.0",
                        "id": str(uuid4()),
                        "case_id": case_id,
                        "run_id": run_id,
                        "kind": "ip",
                        "canonical_value": norm_ip,
                        "source_kind": "static",
                        "evidence_ids": evidence_list,
                        "first_seen": first_seen,
                        "verification_status": "unverified",
                        "enrichment": intel,
                    })

        # Standalone Domain
        elif raw_kind in ("domain", "hostname"):
            norm_dom = normalize_ioc(str(raw_val), "domain")
            if norm_dom:
                key = ("domain", norm_dom)
                if key not in seen_keys:
                    seen_keys.add(key)
                    intel = lookup_offline_indicator("domain", norm_dom)
                    extracted_iocs.append({
                        "schema_version": "1.0.0",
                        "id": str(uuid4()),
                        "case_id": case_id,
                        "run_id": run_id,
                        "kind": "domain",
                        "canonical_value": norm_dom,
                        "source_kind": "static",
                        "evidence_ids": evidence_list,
                        "first_seen": first_seen,
                        "verification_status": "unverified",
                        "enrichment": intel,
                    })

    # 4. Runtime Network Observations (Strictly marked as 'observed' contacts)
    for obs in network_observations:
        obs_evidence = obs.get("evidence_ids", [])

        # Contacted IP
        dest_ip = obs.get("destination_ip")
        if dest_ip:
            norm_ip = normalize_ioc(str(dest_ip), "ip")
            if norm_ip:
                key = ("ip", norm_ip)
                # If already seen as static, upgrade/add observed status
                intel = lookup_offline_indicator("ip", norm_ip)
                if key in seen_keys:
                    # Update existing record
                    for item in extracted_iocs:
                        if item["kind"] == "ip" and item["canonical_value"] == norm_ip:
                            item["source_kind"] = "observed"
                            item["verification_status"] = "verified"
                            item["evidence_ids"] = list(set(item["evidence_ids"] + obs_evidence))
                else:
                    seen_keys.add(key)
                    extracted_iocs.append({
                        "schema_version": "1.0.0",
                        "id": str(uuid4()),
                        "case_id": case_id,
                        "run_id": run_id,
                        "kind": "ip",
                        "canonical_value": norm_ip,
                        "source_kind": "observed",
                        "evidence_ids": obs_evidence,
                        "first_seen": obs.get("timestamp", first_seen),
                        "verification_status": "verified",
                        "enrichment": intel,
                    })

        # Contacted DNS / Domain
        dns_name = obs.get("dns_name")
        if dns_name:
            norm_dom = normalize_ioc(str(dns_name), "domain")
            if norm_dom:
                key = ("domain", norm_dom)
                intel = lookup_offline_indicator("domain", norm_dom)
                if key in seen_keys:
                    for item in extracted_iocs:
                        if item["kind"] == "domain" and item["canonical_value"] == norm_dom:
                            item["source_kind"] = "observed"
                            item["verification_status"] = "verified"
                            item["evidence_ids"] = list(set(item["evidence_ids"] + obs_evidence))
                else:
                    seen_keys.add(key)
                    extracted_iocs.append({
                        "schema_version": "1.0.0",
                        "id": str(uuid4()),
                        "case_id": case_id,
                        "run_id": run_id,
                        "kind": "domain",
                        "canonical_value": norm_dom,
                        "source_kind": "observed",
                        "evidence_ids": obs_evidence,
                        "first_seen": obs.get("timestamp", first_seen),
                        "verification_status": "verified",
                        "enrichment": intel,
                    })

    return extracted_iocs
