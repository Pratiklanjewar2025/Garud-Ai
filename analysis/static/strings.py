"""Bounded indicator extraction; sensitive values never enter stored results."""
import hashlib
import ipaddress
import re
import zipfile
from urllib.parse import urlsplit

URL = re.compile(r"https?://[^\s\x00\"'<>]{4,400}", re.I)
IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
TOKEN = re.compile(r"(?i)\b(?:api[_-]?key|client[_-]?secret|password|auth[_-]?token)\s*[:=]\s*[\"']?([A-Za-z0-9_./+=-]{8,100})")
DOMAIN = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,24}\b", re.I)
MAX_INDICATORS = 250
PUBLIC_SUFFIXES = {"com", "org", "net", "edu", "gov", "io", "app", "dev", "in", "uk", "de", "fr", "jp", "au", "ca", "info", "co", "me", "ai", "cloud", "xyz"}
SCHEMA_HOSTS = {"schemas.android.com", "www.w3.org", "schemas.xmlsoap.org"}


def extract_indicators(text: str, source: dict):
    found, seen = [], set()
    for kind, pattern in (("credential", TOKEN), ("url", URL), ("ip", IP), ("domain", DOMAIN)):
        if source.get("binary") and kind == "ip":
            # DEX contains many ASN.1 OIDs (1.2.3.4) indistinguishable from
            # standalone IPv4 literals without code context. Phase 03 can
            # classify those after decompilation.
            continue
        for match in pattern.finditer(text[:2_000_000]):
            raw = match.group(1) if kind == "credential" else match.group(0)
            if kind == "domain" and raw.rsplit(".", 1)[-1].lower() not in PUBLIC_SUFFIXES:
                continue
            if kind == "domain" and (raw.lower() in SCHEMA_HOSTS or raw.startswith(("android.", "java."))):
                continue
            if kind == "url" and (urlsplit(raw).hostname or "").lower() in SCHEMA_HOSTS:
                continue
            if kind == "ip":
                try:
                    ipaddress.ip_address(raw)
                except ValueError:
                    continue
            if kind == "domain" and any(item["start"] <= match.start() < item["end"] for item in found if item["kind"] == "url"):
                continue
            digest = hashlib.sha256(raw.encode()).hexdigest()
            key = (kind, digest, source["file"])
            if key in seen:
                continue
            seen.add(key)
            if kind == "credential":
                visible = "[REDACTED]"
            elif kind == "url":
                parsed = urlsplit(raw)
                visible = f"{parsed.scheme}://{parsed.hostname or '[invalid]'}[path redacted]"
            else:
                visible = raw
            locator = {k: v for k, v in source.items() if k not in ("binary", "offset_base")}
            locator["offset" if source.get("binary") else "line"] = source.get("offset_base", 0) + match.start() if source.get("binary") else text.count("\n", 0, match.start()) + 1
            found.append({"kind": kind, "display": visible[:300], "value_sha256": digest,
                          "source": locator,
                          "start": match.start(), "end": match.end()})
            if len(found) >= MAX_INDICATORS:
                break
        if len(found) >= MAX_INDICATORS:
            break
    return [{k: v for k, v in item.items() if k not in ("start", "end")} for item in found]


def inspect_dex_strings(path: str):
    """Search bounded DEX string bytes; this does not parse instructions or execute code."""
    indicators, sources, gaps = [], [], []
    total = 0
    with zipfile.ZipFile(path) as archive:
        entries = [info for info in archive.infolist() if re.fullmatch(r"classes(?:\d+)?\.dex", info.filename)]
        for info in entries[:8]:
            if info.file_size > 16 * 1024 * 1024 or total + info.file_size > 32 * 1024 * 1024:
                gaps.append(f"DEX string budget excluded {info.filename}")
                continue
            raw = archive.read(info)
            total += len(raw)
            digest = hashlib.sha256(raw).hexdigest()
            sources.append({"file": info.filename, "sha256": digest, "bytes": len(raw)})
            for offset in range(0, len(raw), 1_999_500):
                part = raw[offset:offset + 2_000_000].decode("latin-1")
                indicators.extend(extract_indicators(part, {"file": info.filename, "sha256": digest,
                                                            "binary": True, "offset_base": offset})[:max(0, 250 - len(indicators))])
                if len(indicators) >= 250:
                    gaps.append("DEX indicator count capped at 250")
                    break
        if len(entries) > 8:
            gaps.append(f"DEX string inspection limited to 8 of {len(entries)} files")
    return indicators, sources, gaps
