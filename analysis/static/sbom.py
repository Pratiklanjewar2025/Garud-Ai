"""Conservative package inventory from embedded Maven metadata and namespaces."""
import re
import zipfile
from pathlib import Path
from urllib.parse import quote

KNOWN = {"com/google/gson": "Gson", "okhttp3": "OkHttp", "retrofit2": "Retrofit",
         "org/apache/commons": "Apache Commons", "com/squareup/picasso": "Picasso",
         "com/facebook/react": "React Native", "io/flutter": "Flutter"}
VERSION = re.compile(r"^[0-9][0-9A-Za-z.+_-]{0,63}$")
MAVEN = re.compile(r"^META-INF/maven/([^/]+)/([^/]+)/pom\.properties$")


def inventory(path: str, source_root: Path, native_libraries: list[dict]):
    items = {}
    with zipfile.ZipFile(path) as archive:
        for entry in archive.infolist():
            match = MAVEN.fullmatch(entry.filename)
            if not match or entry.file_size > 16_384:
                continue
            props = {}
            for line in archive.read(entry).decode("utf-8", errors="replace").splitlines():
                if "=" in line:
                    key, value = line.split("=", 1)
                    props[key.strip()] = value.strip()
            group, artifact = match.groups()
            version = props.get("version", "")
            if props.get("groupId") != group or props.get("artifactId") != artifact or not VERSION.fullmatch(version):
                continue
            name = f"{group}:{artifact}"
            purl = f"pkg:maven/{quote(group, safe='.')}/{quote(artifact, safe='')}@{quote(version, safe='.+_-')}"
            license_name = None
            pom_path = entry.filename.removesuffix("pom.properties") + "pom.xml"
            if pom_path in archive.namelist() and archive.getinfo(pom_path).file_size <= 128_000:
                xml = archive.read(pom_path).decode("utf-8", errors="replace")
                candidate = re.search(r"<licenses?>[\s\S]{0,4096}?<name>\s*([^<>]{1,100})\s*</name>", xml)
                if candidate:
                    license_name = candidate.group(1).strip()
            items[name] = {"name": name, "purl": purl, "version": version, "license": license_name,
                           "detection_confidence": 0.98, "source": {"file": entry.filename}, "source_confidence": "confirmed_metadata"}
    paths = [p.relative_to(source_root).as_posix() for p in source_root.rglob("*.java") if p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(source_root.resolve())][:4000] if source_root.exists() else []
    for prefix, name in KNOWN.items():
        if any(f"/{prefix}/" in f"/{path}" for path in paths) and name not in items:
            items[name] = {"name": name, "purl": None, "version": None, "license": None,
                           "detection_confidence": 0.45, "source": {"file": next(path for path in paths if f"/{prefix}/" in f"/{path}")},
                           "source_confidence": "namespace_candidate"}
    for lib in native_libraries:
        name = Path(lib["path"]).name
        if name not in items:
            items[name] = {"name": name, "purl": None, "version": None, "license": None,
                           "detection_confidence": 0.65, "source": lib["source"], "source_confidence": "embedded_binary"}
    return sorted(items.values(), key=lambda x: x["name"])[:150]
