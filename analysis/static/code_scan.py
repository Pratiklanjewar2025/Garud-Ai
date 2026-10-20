"""Phase 03 orchestration. Treat every APK byte and decompiler output as untrusted data."""
import hashlib
import io
import zipfile
from pathlib import Path

from analysis.static.decompile import decompile, JADX_VERSION, APKTOOL_VERSION
from analysis.static.evasion import scan_sources, RULE_VERSION
from analysis.static.native import inspect_native
from analysis.static.sbom import inventory
from analysis.static.vulns import match_vulnerabilities


def decoded_mapping(root: Path, file_limit=1000, byte_limit=20 * 1024 * 1024):
    mappings, gaps, used = [], [], 0
    if not root.exists():
        return mappings, ["Apktool resource decode produced no output"]
    files = sorted(p for p in root.rglob("*") if p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(root.resolve()))
    for path in files[:file_limit]:
        size = path.stat().st_size
        if size > 1024 * 1024 or used + size > byte_limit:
            gaps.append("Apktool decoded resource byte budget reached")
            break
        used += size
        mappings.append({"file": "apktool/" + path.relative_to(root).as_posix(),
                         "sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "bytes": size})
    if len(files) > file_limit:
        gaps.append("Apktool decoded resource count budget reached")
    return mappings, gaps


def source_archive(root: Path, findings: list[dict], max_bytes=5 * 1024 * 1024):
    output = io.BytesIO()
    used = 0
    skipped = False
    included = set()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for name in sorted({f["source"]["file"] for f in findings}):
            path = (root / name).resolve()
            if not path.is_relative_to(root.resolve()) or not path.is_file():
                continue
            size = path.stat().st_size
            if used + size > max_bytes:
                skipped = True
                continue
            archive.write(path, f"jadx/{name}")
            used += size
            included.add(name)
    return output.getvalue(), skipped, included


def scan_code(path: str, workspace: Path, sample_id: str, analysis_run_id: str, case_id: str):
    decompilers, source_root, decoded_root = decompile(path, workspace)
    groups, mappings, gaps = scan_sources(source_root)
    resource_mappings, resource_gaps = decoded_mapping(decoded_root)
    mappings = [{**item, "file": "jadx/" + item["file"]} for item in mappings] + resource_mappings
    gaps += resource_gaps
    native, native_gaps = inspect_native(path)
    libraries = inventory(path, source_root, native)
    vulnerabilities, vuln_status, vuln_reason = match_vulnerabilities(libraries)
    gaps += native_gaps
    if vuln_reason:
        gaps.append(vuln_reason)
    for name, state in decompilers.items():
        if state["status"] != "completed":
            gaps.append(f"{name}: {state['reason'] or state['status']}")
    findings = groups["capabilities"] + groups["evasion"]
    for lib in native:
        if lib["suspicious_imports"]:
            findings.append({"rule_id": "NATIVE_IMPORT_CANDIDATE", "title": "Native API imports require review",
                             "severity": "medium", "confidence": 0.8,
                             "explanation": "ELF imports include " + ", ".join(lib["suspicious_imports"]) + ". Imported symbols do not prove execution.",
                             "limitations": ["Imported symbol only; native code was not run."], "source": lib["source"], "assertion": "indicator"})
    for match in vulnerabilities:
        lib = next(x for x in libraries if x["name"] == match["library"])
        findings.append({"rule_id": "VETTED_LIBRARY_VULNERABILITY", "title": f"Reviewed advisory {match['vuln_id']}",
                         "severity": match["severity"], "confidence": 0.98,
                         "explanation": f"Exact PURL and version match in reviewed OSV snapshot: {match['source_url']}",
                         "limitations": ["Installed component reachability and exploitability were not tested."],
                         "source": lib["source"], "assertion": "inventory"})
    if len(findings) > 300:
        gaps.append("Code finding count budget reached")
    archive, skipped, included = source_archive(source_root, groups["capabilities"] + groups["evasion"])
    if skipped:
        gaps.append("Matched source archive exceeded 5 MiB budget")
    status = "partial" if gaps else "completed"
    return {"schema_version": "1.0.0", "sample_id": sample_id, "analysis_run_id": analysis_run_id, "case_id": case_id,
            "status": status, "reason": "; ".join(gaps[:3]) if gaps else None,
            "decompilers": decompilers, "capabilities": groups["capabilities"], "evasion": groups["evasion"],
            "native_libraries": native, "libraries": libraries, "vulnerabilities": vulnerabilities,
            "vulnerability_status": vuln_status, "source_mapping": mappings, "gaps": list(dict.fromkeys(gaps)),
            "tool_versions": {"jadx": JADX_VERSION, "apktool": APKTOOL_VERSION, "rules": RULE_VERSION, "native": "pyelftools-0.32"},
            "findings": findings[:300], "source_archive": archive, "archived_sources": sorted(included)}
