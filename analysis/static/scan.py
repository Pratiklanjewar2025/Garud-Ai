"""Pure orchestration of Phase 02 structural checks."""
import hashlib
from analysis.static.certificates import verify_signing
from analysis.static.identity import inspect_identity
from analysis.static.permissions import classify
from analysis.static.resources import inspect_resources
from analysis.static.strings import extract_indicators, inspect_dex_strings

PROFILE_VERSION = "static-v1"


def scan_apk(path: str, sample_id: str, analysis_run_id: str, case_id: str):
    _apk, xml, metadata = inspect_identity(path, sample_id, analysis_run_id, case_id)
    if len(xml) > 5_000_000 or len(metadata["components"]) > 2000 or len(metadata["permissions"]) > 500:
        raise ValueError("Manifest exceeds static inspection limits")
    manifest_sha = hashlib.sha256(xml).hexdigest()
    metadata["application_source"]["sha256"] = manifest_sha
    for item in metadata["permissions"] + metadata["components"]:
        item["source"]["sha256"] = manifest_sha
    permissions = classify(metadata.pop("permissions"))
    components = metadata.pop("components")
    resources = inspect_resources(path, metadata)
    dex_indicators, dex_sources, dex_gaps = inspect_dex_strings(path)
    resources["dex_string_sources"] = dex_sources
    manifest_indicators = extract_indicators(xml.decode("utf-8", errors="replace"), {"file": "AndroidManifest.xml", "sha256": manifest_sha})
    indicators = (manifest_indicators + dex_indicators + resources.pop("indicators"))[:250]
    signing = verify_signing(path)
    gaps = list(resources.pop("gaps")) + dex_gaps
    if signing["status"] == "unknown":
        gaps.append(signing["reason"] or "Signature verification unavailable")
    if signing["status"] == "invalid":
        gaps.append("Signature verification failed; this is not a malware verdict")
    if not signing["certificates"]:
        gaps.append("Certificate subject, issuer, or signing lineage unavailable")
    if metadata["network_security_config"] and metadata["network_security_config"].startswith("@7") and not resources["network_security"]:
        gaps.append("Network security config has a compiled resource ID; review decoded resources for exact mapping")
    findings = []
    for component in components:
        if component["exported"] and not component["permission"]:
            findings.append({"rule_id": "EXPORTED_UNPROTECTED_COMPONENT", "title": f"Exported {component['kind']}: {component['name']}",
                             "severity": "info", "confidence": 1.0, "source": component["source"],
                             "explanation": "Manifest declares an externally reachable component without its own permission gate. This is an entry point inventory item.",
                             "limitations": ["Public activities can be intentional; code-level controls and exploitability were not tested."]})
    if metadata["debuggable"]:
        findings.append({"rule_id": "DEBUGGABLE_APPLICATION", "title": "Application is debuggable", "severity": "medium",
                         "confidence": 1.0, "source": metadata["application_source"],
                         "explanation": "The manifest sets android:debuggable=true.", "limitations": ["A debugging setting alone is not a malware verdict."]})
    if metadata["uses_cleartext_traffic"] == "true":
        findings.append({"rule_id": "CLEARTEXT_TRAFFIC_ALLOWED", "title": "Cleartext traffic permitted", "severity": "low",
                         "confidence": 1.0, "source": metadata["application_source"],
                         "explanation": "The manifest permits cleartext traffic; actual network use was not observed.",
                         "limitations": ["A declared policy is not evidence of traffic."]})
    for indicator in indicators:
        if indicator["kind"] == "credential":
            findings.append({"rule_id": "HARDCODED_CREDENTIAL_CANDIDATE", "title": "Possible embedded credential (redacted)",
                             "severity": "medium", "confidence": 0.6, "source": indicator["source"],
                             "explanation": "A resource matched a credential assignment pattern. The value is withheld; human validation is required.",
                             "limitations": ["Pattern match may be a test value or false positive; no credential was used."]})
    status = "partial" if gaps else "completed"
    return {"schema_version": "1.0.0", "sample_id": sample_id, "analysis_run_id": analysis_run_id,
            "case_id": case_id, "status": status, "reason": "; ".join(gaps[:5]) if gaps else None,
            "metadata": metadata, "permissions": permissions, "components": components,
            "resources": resources, "signing": signing, "indicators": indicators,
            "gaps": gaps, "tool_versions": {"identity": metadata["tool_version"], "signing": signing["tool_version"],
                                            "rules": PROFILE_VERSION}, "findings": findings, "manifest_xml": xml}
