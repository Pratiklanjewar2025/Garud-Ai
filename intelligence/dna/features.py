"""Malware DNA feature vector extraction, normalization, and availability masking."""
from __future__ import annotations

import math
from typing import Any, Dict, List, Optional, Set, Tuple

VECTOR_DIMENSIONS = 64
PROFILE_VERSION = "v1"

# Dimension mappings for explainability
DIMENSION_GROUPS = {
    "permissions": list(range(0, 12)),
    "code_capabilities": list(range(12, 24)),
    "native_binaries": list(range(24, 32)),
    "certificate_lineage": list(range(32, 40)),
    "resources_identity": list(range(40, 48)),
    "threat_intel_iocs": list(range(48, 56)),
    "mitre_tactics": list(range(56, 62)),
    "digital_twin": list(range(62, 64)),
}


def _l2_normalize(vec: List[float]) -> List[float]:
    """Normalize a vector to unit length (L2 norm = 1.0)."""
    norm = math.sqrt(sum(x * x for x in vec))
    if norm < 1e-9:
        return [0.0] * len(vec)
    return [round(x / norm, 6) for x in vec]


def extract_dna_profile(
    sample_sha256: str,
    static_results: Optional[Dict[str, Any]] = None,
    code_results: Optional[Dict[str, Any]] = None,
    certificates: Optional[List[Dict[str, Any]]] = None,
    libraries: Optional[List[Dict[str, Any]]] = None,
    native_libraries: Optional[List[Dict[str, Any]]] = None,
    findings: Optional[List[Dict[str, Any]]] = None,
    iocs: Optional[List[Dict[str, Any]]] = None,
    mitre_attack: Optional[Dict[str, Any]] = None,
    ui_graph: Optional[Dict[str, Any]] = None,
    runtime_observations: Optional[Dict[str, Any]] = None,
) -> Tuple[List[float], Dict[str, Any], Dict[str, bool]]:
    """Extract a 64-dimensional normalized DNA feature vector, human-readable feature map,

    and missing-feature availability mask from investigation findings and evidence.
    """
    raw_vec = [0.0] * VECTOR_DIMENSIONS
    static_res = static_results or {}
    code_res = code_results or {}
    certs = certificates or []
    libs = libraries or []
    native_libs = native_libraries or []
    all_findings = findings or []
    all_iocs = iocs or []
    mitre = mitre_attack or {}
    twin = ui_graph or {}

    # Extract declared and sensitive permissions
    permissions_list = static_res.get("permissions", [])
    declared_perms: Set[str] = set()
    sensitive_perms: Set[str] = set()

    for p in permissions_list:
        p_name = p.get("name", "") if isinstance(p, dict) else str(p)
        declared_perms.add(p_name)
        if isinstance(p, dict) and p.get("sensitive"):
            sensitive_perms.add(p_name)

    declared_lower = {p.lower() for p in declared_perms}

    # -------------------------------------------------------------
    # Group 1: Sensitive Permissions (Dims 0-11)
    # -------------------------------------------------------------
    if any("accessibility" in p for p in declared_lower):
        raw_vec[0] = 1.0
    if any("system_alert_window" in p for p in declared_lower):
        raw_vec[1] = 1.0
    if any("receive_sms" in p for p in declared_lower):
        raw_vec[2] = 1.0
    if any("read_sms" in p for p in declared_lower):
        raw_vec[3] = 1.0
    if any("send_sms" in p for p in declared_lower):
        raw_vec[4] = 1.0
    if any("request_install_packages" in p for p in declared_lower):
        raw_vec[5] = 1.0
    if any("bind_device_admin" in p or "device_admin" in p for p in declared_lower):
        raw_vec[6] = 1.0
    if any("read_contacts" in p or "write_contacts" in p for p in declared_lower):
        raw_vec[7] = 1.0
    if any("location" in p for p in declared_lower):
        raw_vec[8] = 1.0
    if any("camera" in p for p in declared_lower):
        raw_vec[9] = 1.0
    if any("record_audio" in p for p in declared_lower):
        raw_vec[10] = 1.0
    raw_vec[11] = min(1.0, len(sensitive_perms) / 10.0)

    # -------------------------------------------------------------
    # Group 2: Code & API Capabilities (Dims 12-23)
    # -------------------------------------------------------------
    code_items = code_res.get("items", [])
    rule_ids: Set[str] = set()
    rule_texts: List[str] = []

    for item in code_items:
        r_id = item.get("rule_id", "")
        rule_ids.add(r_id)
        rule_texts.append(f"{r_id} {item.get('title', '')} {item.get('explanation', '')}".lower())

    for f in all_findings:
        r_id = f.get("rule_id", "")
        rule_ids.add(r_id)
        rule_texts.append(f"{r_id} {f.get('title', '')} {f.get('explanation', '')}".lower())

    combined_code_text = " ".join(rule_texts)

    if any(k in combined_code_text for k in ["dexclassloader", "pathclassloader", "inmemorydexclassloader", "dynamic_loading"]):
        raw_vec[12] = 1.0
    if any(k in combined_code_text for k in ["reflect", "method.invoke", "getdeclaredmethod", "reflection"]):
        raw_vec[13] = 1.0
    if any(k in combined_code_text for k in ["crypto", "cipher", "aes", "des", "secretkeyspec"]):
        raw_vec[14] = 1.0
    if any(k in combined_code_text for k in ["root", "superuser", "/system/bin/su", "test-keys", "busybox"]):
        raw_vec[15] = 1.0
    if any(k in combined_code_text for k in ["anti_debug", "tracerpid", "isdebuggerconnected", "debug.isdebuggerconnected"]):
        raw_vec[16] = 1.0
    if any(k in combined_code_text for k in ["accessibility", "accessibilityservice", "keylogger", "retrievewindowcontent"]):
        raw_vec[17] = 1.0
    if any(k in combined_code_text for k in ["overlay", "draw_overlays", "system_alert_window", "cloaking"]):
        raw_vec[18] = 1.0
    if any(k in combined_code_text for k in ["runtime.getruntime().exec", "processbuilder", "exec", "shell_exec"]):
        raw_vec[19] = 1.0
    if any(k in combined_code_text for k in ["getinstalledpackages", "packagemanager", "queryintentactivities"]):
        raw_vec[20] = 1.0
    if any(k in combined_code_text for k in ["telephonymanager", "getline1number", "getdeviceid", "getsubscriberid"]):
        raw_vec[21] = 1.0
    if any(k in combined_code_text for k in ["notificationlistener", "notificationlistenerservice"]):
        raw_vec[22] = 1.0
    if any(k in combined_code_text for k in ["biometric", "keyguard", "fingerprintmanager", "devicecredential"]):
        raw_vec[23] = 1.0

    # -------------------------------------------------------------
    # Group 3: Native Binaries & Architectures (Dims 24-31)
    # -------------------------------------------------------------
    if len(native_libs) > 0:
        raw_vec[24] = 1.0
    all_archs: Set[str] = set()
    suspicious_native_imports: Set[str] = set()

    for n in native_libs:
        machine = n.get("machine", "")
        if "aarch64" in machine or "arm64" in machine:
            all_archs.add("arm64-v8a")
            raw_vec[25] = 1.0
        if "arm" in machine and "64" not in machine:
            all_archs.add("armeabi-v7a")
            raw_vec[26] = 1.0
        if "x86" in machine:
            all_archs.add("x86")
            raw_vec[27] = 1.0

        for imp in n.get("suspicious_imports", []):
            suspicious_native_imports.add(imp)

    if len(suspicious_native_imports) > 0:
        raw_vec[28] = min(1.0, len(suspicious_native_imports) / 4.0)
    raw_vec[29] = 1.0 if len(native_libs) > 0 else 0.0  # Stripped presence baseline
    raw_vec[30] = min(1.0, len(native_libs) / 6.0)
    if any("crypto" in imp.lower() or "ssl" in imp.lower() for imp in suspicious_native_imports):
        raw_vec[31] = 1.0

    # -------------------------------------------------------------
    # Group 4: Certificate & Signing Lineage (Dims 32-39)
    # -------------------------------------------------------------
    cert_info = static_res.get("certificates", {})
    schemes = cert_info.get("verification", {}).get("schemes", {})
    if schemes.get("v1"):
        raw_vec[32] = 1.0
    if schemes.get("v2"):
        raw_vec[33] = 1.0
    if schemes.get("v3"):
        raw_vec[34] = 1.0
    if schemes.get("v4"):
        raw_vec[35] = 1.0

    # Self-signed indicator
    for c in certs:
        subj = c.get("subject", "")
        issuer = c.get("issuer", "")
        if subj and issuer and subj == issuer:
            raw_vec[36] = 1.0
            break

    raw_vec[37] = 0.5  # Standard validity span normalization baseline
    if len(certs) > 0:
        raw_vec[38] = 1.0
        # Fingerprint hash bucket
        fp = certs[0].get("fingerprint_sha256", "")
        if fp:
            bucket = int(fp[:4], 16) / 65535.0
            raw_vec[39] = round(bucket, 4)

    # -------------------------------------------------------------
    # Group 5: Resources & Identity Manifest (Dims 40-47)
    # -------------------------------------------------------------
    metadata = static_res.get("items", {})
    if metadata.get("uses_cleartext_traffic") is True:
        raw_vec[40] = 1.0
    if metadata.get("debuggable") is True:
        raw_vec[41] = 1.0
    if metadata.get("allow_backup") in [True, "true"]:
        raw_vec[42] = 1.0

    components = static_res.get("components", [])
    if components:
        exported_count = sum(1 for c in components if c.get("exported") is True)
        raw_vec[43] = round(min(1.0, exported_count / max(1, len(components))), 2)

    raw_vec[44] = min(1.0, len(components) / 25.0)
    raw_vec[45] = min(1.0, len(libs) / 15.0)
    apk_size = metadata.get("size_bytes", 0)
    raw_vec[46] = min(1.0, apk_size / 30000000.0) if apk_size else 0.2
    if metadata.get("network_security_config"):
        raw_vec[47] = 1.0

    # -------------------------------------------------------------
    # Group 6: Threat Intelligence & IOCs (Dims 48-55)
    # -------------------------------------------------------------
    malicious_domains = 0
    suspicious_domains = 0
    malicious_ips = 0
    public_ips = 0
    urls = 0
    threat_families: Set[str] = set()

    for ioc in all_iocs:
        k = ioc.get("kind", "")
        enr = ioc.get("enrichment", {})
        verdict = enr.get("verdict", "")
        family = enr.get("threat_family")
        if family:
            threat_families.add(family)

        if k == "domain":
            if verdict == "malicious":
                malicious_domains += 1
            elif verdict == "suspicious":
                suspicious_domains += 1
        elif k == "ip":
            if verdict == "malicious":
                malicious_ips += 1
            public_ips += 1
        elif k == "url":
            urls += 1

    raw_vec[48] = min(1.0, malicious_domains / 3.0)
    raw_vec[49] = min(1.0, suspicious_domains / 3.0)
    raw_vec[50] = min(1.0, malicious_ips / 3.0)
    raw_vec[51] = min(1.0, public_ips / 5.0)
    raw_vec[52] = min(1.0, urls / 10.0)
    if len(threat_families) > 0:
        raw_vec[53] = 1.0
    if malicious_domains > 0 or malicious_ips > 0:
        raw_vec[54] = 1.0  # C2 indicator observed
    if any(ioc.get("source_kind") == "observed" for ioc in all_iocs):
        raw_vec[55] = 1.0

    # -------------------------------------------------------------
    # Group 7: MITRE ATT&CK Mobile Tactics (Dims 56-61)
    # -------------------------------------------------------------
    techniques = mitre.get("techniques", [])
    active_tactics: Set[str] = {t.get("tactic", "") for t in techniques}
    active_technique_ids: Set[str] = {t.get("technique_id", "") for t in techniques}

    if "Initial Access" in active_tactics or "Execution" in active_tactics:
        raw_vec[56] = 1.0
    if "Persistence" in active_tactics or "Privilege Escalation" in active_tactics:
        raw_vec[57] = 1.0
    if "Defense Evasion" in active_tactics:
        raw_vec[58] = 1.0
    if "Credential Access" in active_tactics:
        raw_vec[59] = 1.0
    if "Collection" in active_tactics or "Exfiltration" in active_tactics:
        raw_vec[60] = 1.0
    if "Impact" in active_tactics:
        raw_vec[61] = 1.0

    # -------------------------------------------------------------
    # Group 8: Digital Twin & UI Exploration (Dims 62-63)
    # -------------------------------------------------------------
    visited_screens = len(twin.get("states", []))
    raw_vec[62] = min(1.0, visited_screens / 8.0)

    activated_guards = 0
    guard_names: List[str] = []
    for st in twin.get("states", []):
        summary = st.get("structure_summary", {})
        for g in summary.get("guards", []):
            activated_guards += 1
            guard_names.append(str(g))

    raw_vec[63] = min(1.0, activated_guards / 4.0)

    # -------------------------------------------------------------
    # Normalize to L2 Unit Vector
    # -------------------------------------------------------------
    feature_vector = _l2_normalize(raw_vec)

    # -------------------------------------------------------------
    # Build Human-Readable Feature Map
    # -------------------------------------------------------------
    summary_tags: List[str] = []
    if raw_vec[0] > 0 or raw_vec[17] > 0:
        summary_tags.append("accessibility_abuse")
    if raw_vec[1] > 0 or raw_vec[18] > 0:
        summary_tags.append("overlay_injection")
    if raw_vec[2] > 0 or raw_vec[3] > 0:
        summary_tags.append("sms_interception")
    if raw_vec[12] > 0:
        summary_tags.append("dynamic_code_loading")
    if raw_vec[15] > 0:
        summary_tags.append("root_evasion")
    if raw_vec[54] > 0:
        summary_tags.append("malicious_c2_contact")
    if threat_families:
        for tf in threat_families:
            summary_tags.append(f"threat_family:{tf.lower()}")

    feature_map = {
        "package_name": metadata.get("package_name", "unknown"),
        "version_name": metadata.get("version_name", "unknown"),
        "declared_permissions": sorted(list(declared_perms)),
        "sensitive_permissions": sorted(list(sensitive_perms)),
        "code_rules": sorted(list(rule_ids)),
        "native_architectures": sorted(list(all_archs)),
        "suspicious_native_imports": sorted(list(suspicious_native_imports)),
        "certificates": [
            {
                "fingerprint_sha256": c.get("fingerprint_sha256"),
                "subject": c.get("subject"),
                "issuer": c.get("issuer"),
            }
            for c in certs
        ],
        "mitre_tactics": sorted(list(active_tactics)),
        "mitre_techniques": sorted(list(active_technique_ids)),
        "ioc_summary": {
            "malicious_domains": malicious_domains,
            "suspicious_domains": suspicious_domains,
            "malicious_ips": malicious_ips,
            "threat_families": sorted(list(threat_families)),
        },
        "digital_twin_guards": sorted(list(set(guard_names))),
        "summary_tags": sorted(list(set(summary_tags))),
    }

    # -------------------------------------------------------------
    # Build Missing-Feature Availability Mask
    # -------------------------------------------------------------
    has_runtime = runtime_observations is not None and bool(runtime_observations.get("events"))

    availability_mask = {
        "permissions": len(permissions_list) > 0,
        "code_rules": len(code_items) > 0 or len(all_findings) > 0,
        "native_libraries": True,  # Checked even if 0 native libs found
        "signing_certificates": len(certs) > 0,
        "resources": bool(static_res.get("resources")),
        "threat_intel_iocs": len(all_iocs) > 0,
        "mitre_attack": len(techniques) > 0,
        "digital_twin": visited_screens > 0,
        "runtime_telemetry": has_runtime,  # Explicitly false when runner is disabled
    }

    return feature_vector, feature_map, availability_mask

