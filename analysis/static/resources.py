"""Inspect bounded XML/resources/assets as inert data."""
import hashlib
import re
import zipfile

from androguard.core.axml import AXMLPrinter
from lxml import etree

from analysis.static.strings import extract_indicators

MAX_FILES = 1000
MAX_FILE_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 20 * 1024 * 1024


def inspect_resources(path: str, manifest: dict):
    resources, indicators, gaps, rationale, branding, network_security = [], [], [], [], [], []
    consumed = 0
    config_ref = manifest.get("network_security_config")
    with zipfile.ZipFile(path) as archive:
        candidates = [i for i in archive.infolist() if i.filename.startswith(("res/", "assets/"))
                      and (i.filename.endswith((".xml", ".txt", ".json", ".html", ".js", ".properties")))]
        if len(candidates) > MAX_FILES:
            gaps.append(f"Resource inspection limited to {MAX_FILES} of {len(candidates)} candidate files")
        for info in candidates[:MAX_FILES]:
            if info.file_size > MAX_FILE_BYTES or consumed + info.file_size > MAX_TOTAL_BYTES:
                gaps.append(f"Resource size budget excluded {info.filename[:160]}")
                continue
            try:
                raw = archive.read(info)
                consumed += len(raw)
                if info.filename.endswith(".xml"):
                    try:
                        xml = AXMLPrinter(raw).get_xml() if raw.startswith(b"\x03\x00\x08\x00") else raw
                        root = etree.fromstring(xml, parser=etree.XMLParser(resolve_entities=False, no_network=True))
                        text = etree.tostring(root, encoding="unicode", pretty_print=True)
                        if root.tag == "network-security-config":
                            network_security.append({"file": info.filename, "sha256": hashlib.sha256(raw).hexdigest(),
                                                     "cleartext_flags": [node.get("cleartextTrafficPermitted") for node in root.iter() if node.get("cleartextTrafficPermitted") is not None],
                                                     "trust_anchors": [node.get("src") for node in root.iter("certificates") if node.get("src")][:20],
                                                     "debug_overrides": root.find("debug-overrides") is not None})
                    except Exception:
                        gaps.append(f"XML decode failed for {info.filename[:160]}")
                        continue
                else:
                    text = raw.decode("utf-8", errors="replace")
                source = {"file": info.filename, "sha256": hashlib.sha256(raw).hexdigest()}
                matches = extract_indicators(text, source)
                indicators.extend(matches[: max(0, 250 - len(indicators))])
                for pattern, target, category in ((r"(?i)\b(?:permission|why we need access)\b", rationale, "rationale candidate"),
                                                   (r"(?i)\b(?:bank|wallet|government)\b", branding, "brand cue")):
                    if len(target) < 30:
                        hit = re.search(pattern, text)
                        if hit:
                            target.append({"file": info.filename, "line": text.count("\n", 0, hit.start()) + 1,
                                           "sha256": source["sha256"], "category": category})
                resources.append({"path": info.filename[:300], "sha256": source["sha256"],
                                  "bytes": len(raw), "indicator_count": len(matches),
                                  "is_network_config": bool(config_ref and info.filename.endswith(config_ref.removeprefix("@xml/") + ".xml")),
                                  "layout": info.filename.startswith("res/layout")})
            except Exception:
                gaps.append(f"Resource read failed for {info.filename[:160]}")
    return {"files": resources, "indicators": indicators, "gaps": gaps,
            "permission_rationale_candidates": rationale, "branding_cues": branding,
            "network_security": network_security,
            "branding_review": "Manual brand comparison required; no impersonation claim is made from a label alone."}
