"""Identity adapter around Androguard's binary Android manifest parser."""
from pathlib import Path
from androguard.core.apk import APK
from lxml import etree
from loguru import logger

from analysis.static.manifest import inspect_manifest

VERSION = "androguard/4.1.4"
logger.disable("androguard")


def inspect_identity(path: str, sample_id: str, analysis_run_id: str, case_id: str):
    apk = APK(path)
    xml_root = apk.get_android_manifest_xml()
    if xml_root is None:
        raise ValueError("Binary Android manifest could not be decoded")
    xml = etree.tostring(xml_root, encoding="utf-8", pretty_print=True, xml_declaration=True)
    facts = inspect_manifest(xml)
    label = apk.get_app_name() or facts["label_reference"] or "Unknown"
    facts["label"] = str(label)[:300]
    facts["size_bytes"] = Path(path).stat().st_size
    facts["sample_id"] = sample_id
    facts["analysis_run_id"] = analysis_run_id
    facts["case_id"] = case_id
    facts["tool_version"] = VERSION
    return apk, xml, facts
