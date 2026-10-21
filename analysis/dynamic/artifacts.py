"""Pure size, encoding and integrity checks for bounded runner artifacts."""
import base64
import binascii
import hashlib

KINDS = {"runtime_trace": ("application/json", 2_000_000), "runtime_logcat": ("text/plain", 3_000_000),
         "runtime_pcap": ("application/vnd.tcpdump.pcap", 8_000_000), "runtime_screenshot": ("image/png", 3_000_000)}


class ArtifactError(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def decode_artifacts(items):
    if "runtime_trace" not in items or set(items) - set(KINDS):
        raise ArtifactError("ARTIFACT_SET_INVALID", "Trace artifact required; unknown artifact kind")
    decoded = {}
    total = 0
    for kind, item in items.items():
        if len(item.data_base64) > KINDS[kind][1] * 2:
            raise ArtifactError("ARTIFACT_TOO_LARGE", "Runtime artifact exceeds its budget")
        try:
            raw = base64.b64decode(item.data_base64, validate=True)
        except (ValueError, binascii.Error):
            raise ArtifactError("ARTIFACT_INVALID", "Runtime artifact encoding invalid")
        total += len(raw)
        if len(raw) > KINDS[kind][1] or total > 12_582_912 or hashlib.sha256(raw).hexdigest() != item.sha256:
            raise ArtifactError("ARTIFACT_INVALID", "Runtime artifact size or hash mismatch")
        decoded[kind] = raw
    return decoded
