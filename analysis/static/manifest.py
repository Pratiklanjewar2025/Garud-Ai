"""Manifest facts with locators in the decoded, stored XML artifact."""
from lxml import etree

ANDROID = "{http://schemas.android.com/apk/res/android}"
COMPONENTS = ("activity", "activity-alias", "service", "receiver", "provider")


def attr(node, name):
    return node.get(ANDROID + name)


def inspect_manifest(xml: bytes):
    root = etree.fromstring(xml, parser=etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False))
    application = root.find("application")
    if root.tag != "manifest" or application is None:
        raise ValueError("Android manifest root or application missing")
    permissions = []
    for node in root:
        if node.tag in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"):
            name = attr(node, "name")
            if name:
                permissions.append({"name": name[:250], "max_sdk": attr(node, "maxSdkVersion"),
                                    "source": {"file": "AndroidManifest.xml", "line": node.sourceline or 1}})
    permissions.sort(key=lambda p: p["name"])
    components = []
    for kind in COMPONENTS:
        for node in application.findall(kind):
            filters = []
            for filt in node.findall("intent-filter"):
                filters.append({"actions": [attr(n, "name") for n in filt.findall("action") if attr(n, "name")],
                                "categories": [attr(n, "name") for n in filt.findall("category") if attr(n, "name")],
                                "data": [{k.rsplit('}', 1)[-1]: v for k, v in d.attrib.items()} for d in filt.findall("data")][:25]})
            exported = attr(node, "exported")
            # Android's implicit exported default applies to activity/service/receiver with filters.
            effective = exported == "true" if exported is not None else bool(filters) if kind != "provider" else None
            components.append({"kind": kind, "name": (attr(node, "name") or "")[:300],
                               "exported": effective, "exported_declared": exported,
                               "permission": attr(node, "permission"), "intent_filters": filters,
                               "source": {"file": "AndroidManifest.xml", "line": node.sourceline or 1}})
    components.sort(key=lambda c: (c["kind"], c["name"]))
    return {
        "package_name": root.get("package"), "version_code": attr(root, "versionCode"),
        "version_name": attr(root, "versionName"),
        "min_sdk": attr(root.find("uses-sdk"), "minSdkVersion") if root.find("uses-sdk") is not None else None,
        "target_sdk": attr(root.find("uses-sdk"), "targetSdkVersion") if root.find("uses-sdk") is not None else None,
        "label_reference": attr(application, "label"),
        "debuggable": attr(application, "debuggable") == "true",
        "allow_backup": attr(application, "allowBackup"),
        "uses_cleartext_traffic": attr(application, "usesCleartextTraffic"),
        "network_security_config": attr(application, "networkSecurityConfig"),
        "application_source": {"file": "AndroidManifest.xml", "line": application.sourceline or 1},
        "permissions": permissions, "components": components,
    }
