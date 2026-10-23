"""Bounded, inert APK intake. ZIP members are read for integrity but never extracted."""
import hashlib
import os
import re
import stat
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import PurePosixPath

from fastapi import UploadFile

from api.app.config import settings
from api.app.errors import Problem

MAX_ENTRIES = 10000
MAX_UNCOMPRESSED = 200 * 1024 * 1024
MAX_RATIO = 100
ALLOWED_TYPES = {"application/vnd.android.package-archive", "application/octet-stream", "application/zip"}


@dataclass
class ValidatedApk:
    path: str
    size: int
    sha256: str
    sha1: str
    md5: str

    def cleanup(self):
        if os.path.exists(self.path):
            os.unlink(self.path)


def validate_archive(path: str):
    if not zipfile.is_zipfile(path):
        raise Problem(422, "INVALID_APK", "APK must be a valid ZIP archive")
    try:
        with zipfile.ZipFile(path) as archive:
            entries = archive.infolist()
            if not entries or len(entries) > MAX_ENTRIES:
                raise Problem(422, "INVALID_APK", "APK archive entry count is invalid")
            # zipfile normalizes backslashes to slashes on Windows. Inspect the
            # central directory bytes before relying on its decoded names.
            with open(path, "rb") as raw:
                raw.seek(archive.start_dir)
                for _ in entries:
                    header = raw.read(46)
                    if len(header) != 46 or header[:4] != b"PK\x01\x02":
                        raise Problem(422, "INVALID_APK", "APK central directory is invalid")
                    name_len = int.from_bytes(header[28:30], "little")
                    extra_len = int.from_bytes(header[30:32], "little")
                    comment_len = int.from_bytes(header[32:34], "little")
                    name_bytes = raw.read(name_len)
                    if len(name_bytes) != name_len or b"\\" in name_bytes or b"\x00" in name_bytes:
                        raise Problem(422, "INVALID_APK", "APK has unsafe entry names")
                    raw.seek(extra_len + comment_len, 1)
            names, total, compressed_total = set(), 0, 0
            for entry in entries:
                name = entry.filename
                parts = PurePosixPath(name).parts
                if (not name or "\\" in name or name.startswith("/") or any(part in ("", ".", "..") for part in parts)
                    or re.match(r"^[a-zA-Z]:", name) or "\x00" in name or name in names):
                    raise Problem(422, "INVALID_APK", "APK has unsafe or duplicate entry names")
                names.add(name)
                mode = entry.external_attr >> 16
                if stat.S_ISLNK(mode) or entry.flag_bits & 1:
                    raise Problem(422, "INVALID_APK", "APK has unsupported ZIP entries")
                total += entry.file_size
                compressed_total += entry.compress_size
                if total > MAX_UNCOMPRESSED or (entry.file_size > 1024 * 1024 and entry.file_size > max(1, entry.compress_size) * MAX_RATIO):
                    raise Problem(422, "INVALID_APK", "APK exceeds archive expansion limits")
                if entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                    with archive.open(entry) as member:
                        while member.read(1024 * 1024):
                            pass
            if total > max(1, compressed_total) * MAX_RATIO:
                raise Problem(422, "INVALID_APK", "APK exceeds archive expansion limits")
            if "AndroidManifest.xml" not in names or "classes.dex" not in names:
                raise Problem(422, "INVALID_APK", "APK must contain AndroidManifest.xml and classes.dex")
    except (zipfile.BadZipFile, RuntimeError, EOFError, ValueError, OSError):
        raise Problem(422, "INVALID_APK", "APK archive failed integrity validation")


def receive_apk(file: UploadFile) -> ValidatedApk:
    name = file.filename or ""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ \(\)\[\]\-]{0,127}\.apk", name, flags=re.IGNORECASE) or ".." in name or "/" in name or "\\" in name:
        raise Problem(422, "INVALID_FILENAME", "Upload filename must be a simple .apk name")
    if file.content_type not in ALLOWED_TYPES:
        raise Problem(422, "INVALID_CONTENT_TYPE", "Unsupported APK content type")
    sha256, sha1, md5 = hashlib.sha256(), hashlib.sha1(), hashlib.md5()
    size = 0
    handle = tempfile.NamedTemporaryFile(prefix="garud-apk-", suffix=".apk", delete=False)
    try:
        with handle:
            while chunk := file.file.read(1024 * 1024):
                size += len(chunk)
                if size > settings().max_apk_bytes:
                    raise Problem(413, "APK_TOO_LARGE", "APK exceeds upload size limit")
                handle.write(chunk)
                sha256.update(chunk)
                sha1.update(chunk)
                md5.update(chunk)
        if size < 4:
            raise Problem(422, "INVALID_APK", "APK is empty or truncated")
        with open(handle.name, "rb") as stream:
            if stream.read(4) != b"PK\x03\x04":
                raise Problem(422, "INVALID_APK", "APK must start with a ZIP file header")
        validate_archive(handle.name)
        return ValidatedApk(handle.name, size, sha256.hexdigest(), sha1.hexdigest(), md5.hexdigest())
    except BaseException:
        os.unlink(handle.name)
        raise
