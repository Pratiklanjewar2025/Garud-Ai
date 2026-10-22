"""Bounded, non-executing JADX and Apktool adapters."""
import os
import signal
import subprocess
import time
import zipfile
from pathlib import Path

try:
    import resource
except ImportError:  # Local Windows unit tests; production worker runs on Linux.
    resource = None

JADX_VERSION = "1.5.3"
APKTOOL_VERSION = "2.7.0-dirty (Debian 2.7.0+dfsg-7)"
MAX_ZIP_ENTRIES = 12000
MAX_DECLARED_BYTES = 350 * 1024 * 1024


def validate_archive(path: str):
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        if len(entries) > MAX_ZIP_ENTRIES or sum(item.file_size for item in entries) > MAX_DECLARED_BYTES:
            raise ValueError("APK archive exceeds decompiler budget")
        if any(item.file_size > 100 * 1024 * 1024 for item in entries):
            raise ValueError("APK entry exceeds decompiler budget")


def _limits():
    os.setsid()
    if resource is None:
        return
    resource.setrlimit(resource.RLIMIT_CPU, (100, 105))
    resource.setrlimit(resource.RLIMIT_FSIZE, (96 * 1024 * 1024, 96 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))


def _run(argv: list[str], seconds: int):
    started = time.monotonic()
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/tmp", "LANG": "C.UTF-8",
           "JAVA_TOOL_OPTIONS": "-Duser.home=/tmp -Xmx768m -XX:ActiveProcessorCount=2"}
    try:
        process = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   env=env, preexec_fn=_limits, start_new_session=False)
    except FileNotFoundError:
        return {"status": "unsupported", "reason": "Tool unavailable", "seconds": 0}
    try:
        code = process.wait(timeout=seconds)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, getattr(signal, "SIGKILL", signal.SIGTERM))
        process.wait()
        return {"status": "partial", "reason": "Decompiler time limit exceeded", "seconds": round(time.monotonic() - started, 2)}
    return {"status": "completed" if code == 0 else "partial", "reason": None if code == 0 else "Decompiler returned an error",
            "seconds": round(time.monotonic() - started, 2)}


def decompile(path: str, workspace: Path, seconds: int = 150):
    validate_archive(path)
    workspace.mkdir(mode=0o700, parents=True, exist_ok=True)
    jadx_out = workspace / "jadx"
    apktool_out = workspace / "apktool"
    jadx = _run(["/opt/jadx/bin/jadx", "--no-res", "--threads-count", "2", "--output-dir", str(jadx_out), path], seconds)
    apktool = _run(["/usr/bin/apktool", "d", "-f", "--no-src", "-o", str(apktool_out), path], seconds)
    jadx["version"] = JADX_VERSION
    apktool["version"] = APKTOOL_VERSION
    return {"jadx": jadx, "apktool": apktool}, jadx_out, apktool_out
