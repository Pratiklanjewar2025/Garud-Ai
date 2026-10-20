"""Bounded apksigner verification; validation failure is not a malware verdict."""
import re
import subprocess
import zipfile

from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.hazmat.primitives import hashes

TOOL_VERSION = "apksigner/0.9 (Debian 35.0.2-1)"
SCHEME = re.compile(r"Verified using (v\d+) scheme.*:\s*(true|false)", re.I)
FINGERPRINT = re.compile(r"Signer #(\d+) certificate SHA-256 digest:\s*([a-f0-9]{64})", re.I)


def verify_signing(path: str):
    try:
        proc = subprocess.run(["apksigner", "verify", "--verbose", "--print-certs", path],
                              capture_output=True, text=True, errors="replace", timeout=35, check=False)
    except subprocess.TimeoutExpired:
        return {"status": "unknown", "schemes": {}, "certificates": [], "reason": "apksigner timed out", "tool_version": TOOL_VERSION}
    except OSError:
        return {"status": "unknown", "schemes": {}, "certificates": [], "reason": "apksigner unavailable", "tool_version": TOOL_VERSION}
    output = (proc.stdout + "\n" + proc.stderr)[:100_000]
    schemes = {match.group(1).lower(): match.group(2).lower() == "true" for match in SCHEME.finditer(output)}
    fingerprints = {match.group(2).lower() for match in FINGERPRINT.finditer(output)}
    certificates = []
    with zipfile.ZipFile(path) as archive:
        for name in archive.namelist():
            if name.upper().startswith("META-INF/") and name.upper().endswith((".RSA", ".DSA", ".EC")):
                try:
                    for cert in pkcs7.load_der_pkcs7_certificates(archive.read(name)):
                        fingerprint = cert.fingerprint(hashes.SHA256()).hex()
                        if fingerprint in fingerprints:
                            certificates.append({"fingerprint_sha256": fingerprint,
                                                 "subject": cert.subject.rfc4514_string()[:500],
                                                 "issuer": cert.issuer.rfc4514_string()[:500],
                                                 "valid_from": cert.not_valid_before_utc.isoformat(),
                                                 "valid_until": cert.not_valid_after_utc.isoformat()})
                except (ValueError, TypeError):
                    continue
    for fingerprint in fingerprints:
        if not any(c["fingerprint_sha256"] == fingerprint for c in certificates):
            certificates.append({"fingerprint_sha256": fingerprint, "subject": "", "issuer": "",
                                 "valid_from": None, "valid_until": None})
    reason = None if proc.returncode == 0 else "APK signature verification failed"
    return {"status": "valid" if proc.returncode == 0 else "invalid", "schemes": schemes,
            "certificates": certificates, "lineage": "not reported by apksigner verify",
            "reason": reason, "tool_version": TOOL_VERSION}
