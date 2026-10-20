"""Deterministic source rules; all hits are static capability candidates."""
import hashlib
import json
import re
from pathlib import Path

RULE_VERSION = "code-rules-v1"
RULE_DIR = Path(__file__).with_name("rules")


def load_rules(name: str):
    if name not in ("capabilities", "evasion"):
        raise ValueError("Unknown rule pack")
    data = json.loads((RULE_DIR / f"{name}.yaml").read_text(encoding="utf-8"))
    if data["version"] != RULE_VERSION:
        raise ValueError("Rule pack version mismatch")
    return [(rule, re.compile(rule["pattern"])) for rule in data["rules"]]


def scan_sources(root: Path, file_limit=4000, byte_limit=40 * 1024 * 1024):
    groups = {name: [] for name in ("capabilities", "evasion")}
    rules = {name: load_rules(name) for name in groups}
    mappings, gaps, seen = [], [], set()
    used = 0
    files = sorted(p for p in root.rglob("*") if p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(root.resolve()) and p.suffix in (".java", ".smali"))
    for path in files[:file_limit]:
        size = path.stat().st_size
        if size > 1024 * 1024 or used + size > byte_limit:
            gaps.append("Source inspection byte budget reached")
            break
        used += size
        raw = path.read_bytes()
        relative = path.relative_to(root).as_posix()
        digest = hashlib.sha256(raw).hexdigest()
        mappings.append({"file": relative, "sha256": digest, "bytes": size})
        in_block_comment = False
        for line_no, line in enumerate(raw.decode("utf-8", errors="replace").splitlines(), 1):
            # Avoid obvious comments; the source is still untrusted data.
            clean = re.sub(r"/\*.*?\*/", "", line)
            if "/*" in clean:
                in_block_comment = True
                clean = clean.split("/*", 1)[0]
            if in_block_comment and "*/" in line:
                in_block_comment = False
                clean = line.split("*/", 1)[-1]
            elif in_block_comment:
                continue
            if clean.lstrip().startswith("//"):
                continue
            for name, pack in rules.items():
                for rule, pattern in pack:
                    if not pattern.search(clean):
                        continue
                    key = (rule["id"], relative)
                    if key in seen:
                        continue
                    seen.add(key)
                    groups[name].append({"rule_id": rule["id"], "title": rule["title"],
                                         "severity": rule["severity"], "confidence": 0.75,
                                         "explanation": rule["explanation"],
                                         "limitations": ["Static reference only; no runtime execution was observed.", "Decompilation may be incomplete or imprecise."],
                                         "source": {"file": relative, "line": line_no, "sha256": digest},
                                         "assertion": "capability" if name == "capabilities" else "indicator"})
    if len(files) > file_limit:
        gaps.append("Source file count budget reached")
    if not files:
        gaps.append("No decompiled source files available for code rules")
    for name in groups:
        if len(groups[name]) > 150:
            gaps.append(f"{name} finding count budget reached")
        groups[name] = groups[name][:150]
    return groups, mappings, list(dict.fromkeys(gaps))
