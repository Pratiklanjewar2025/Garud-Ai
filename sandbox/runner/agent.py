"""Host-only Android emulator agent. Refuses execution without a verified Linux isolation boundary.

Run from an operator-created network namespace on a separate KVM host. This module
must never be started from the core Compose stack or Docker Desktop.
"""
import base64
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener
from uuid import uuid4

from analysis.dynamic.events import coverage, finalize_status
from analysis.dynamic.network import parse_pcap
from sandbox.runner.protocol import signature

ROOT = Path(__file__).resolve().parents[2]
PROFILE = ROOT / "sandbox/profiles/default.json"
PACKAGE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]{2,199}$")
FORBIDDEN = (("10.0.0.1", 5432), ("172.17.0.1", 9000), ("192.168.1.1", 80), ("8.8.8.8", 53))


def stamp():
    return datetime.now(timezone.utc).isoformat()


def execute(argv, timeout=30, env=None):
    return subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout,
                          env=env, check=False).stdout[:3_000_000]


def verify_host(profile_hash: str):
    if sys.platform != "linux" or Path("/.dockerenv").exists():
        raise RuntimeError("Runner requires a separate Linux/KVM host, outside ordinary containers")
    kvm = Path("/dev/kvm")
    if not kvm.exists() or not os.access(kvm, os.R_OK | os.W_OK):
        raise RuntimeError("KVM is unavailable to the runner account")
    name = os.environ.get("GARUD_RUNNER_NETNS", "")
    if not name or not re.fullmatch(r"[a-zA-Z0-9_-]{1,60}", name):
        raise RuntimeError("Named isolated network namespace required")
    handle = Path("/var/run/netns") / name
    if not handle.exists() or handle.stat().st_ino != Path("/proc/self/ns/net").stat().st_ino:
        raise RuntimeError("Runner is not inside its approved network namespace")
    marker = Path(os.environ.get("GARUD_ISOLATION_ATTESTATION", ""))
    if not marker.is_file() or marker.stat().st_uid != 0 or marker.stat().st_mode & 0o022:
        raise RuntimeError("Recent root-owned isolation attestation required")
    proof = json.loads(marker.read_text(encoding="utf-8"))
    if (proof.get("profile_sha256") != profile_hash or proof.get("network_namespace") != name
            or proof.get("firewall_test_passed") is not True
            or abs(time.time() - float(proof.get("verified_at_epoch", 0))) > 3600):
        raise RuntimeError("Isolation attestation is stale or mismatched")
    for host, port in FORBIDDEN:
        try:
            with socket.create_connection((host, port), timeout=1):
                raise RuntimeError(f"Forbidden destination reachable: {host}:{port}")
        except (TimeoutError, OSError):
            pass
    for binary in ("adb", "emulator"):
        if not shutil.which(binary):
            raise RuntimeError(f"{binary} is unavailable")
    acceleration = subprocess.run(["emulator", "-accel-check"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  timeout=15, check=False)
    if acceleration.returncode != 0 or b"usable" not in acceleration.stdout.lower():
        raise RuntimeError("Android emulator acceleration check failed")
    base = Path(os.environ.get("GARUD_BASE_AVD_HOME", ""))
    if not base.is_dir() or not (base / "config.ini").is_file() or not os.environ.get("GARUD_AVD_NAME"):
        raise RuntimeError("A verified Android AVD image is required")
    config = (base / "config.ini").read_text(encoding="utf-8")
    expected = json.loads(PROFILE.read_text(encoding="utf-8"))
    if (f"abi.type={expected['abi']}" not in config.splitlines()
            or f"android-{expected['android_api']}" not in config):
        raise RuntimeError("AVD architecture or Android API does not match the immutable profile")
    return base


class Gateway:
    def __init__(self):
        self.base = os.environ["GARUD_RUNNER_GATEWAY"].rstrip("/")
        if not self.base.startswith("https://"):
            raise RuntimeError("Runner gateway requires HTTPS")
        self.runner_id = os.environ["GARUD_RUNNER_ID"]
        self.key = os.environ["RUNNER_SHARED_KEY"]
        if len(self.key) < 32:
            raise RuntimeError("Runner shared key too short")
        self.tls = ssl.create_default_context(cafile=os.environ["GARUD_RUNNER_CA"])
        self.tls.load_cert_chain(os.environ["GARUD_RUNNER_CERT"], os.environ["GARUD_RUNNER_CERT_KEY"])
        class NoRedirect(HTTPRedirectHandler):
            def redirect_request(self, request, fp, code, message, headers, url):
                raise RuntimeError("Runner gateway redirects are forbidden")

        self.opener = build_opener(ProxyHandler({}), HTTPSHandler(context=self.tls), NoRedirect())

    def call(self, method: str, path: str, data=None, lease=None):
        body = json.dumps(data, separators=(",", ":")).encode() if data is not None else b""
        now, nonce = str(int(time.time())), uuid4().hex
        headers = {"X-Runner-ID": self.runner_id, "X-Runner-Timestamp": now, "X-Runner-Nonce": nonce,
                   "X-Runner-Signature": signature(self.key, method, path, now, nonce, body)}
        if lease:
            headers["X-Runner-Lease"] = lease
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = Request(self.base + path, data=body if method != "GET" else None, method=method, headers=headers)
        with self.opener.open(req, timeout=90) as response:
            raw = response.read(30_000_000)
            return (raw, response.headers) if method == "GET" else json.loads(raw)["data"]


class Heartbeats:
    def __init__(self, gateway: Gateway, job_id: str, token: str):
        self.gateway, self.job_id, self.token = gateway, job_id, token
        self.stop = threading.Event()
        self.kill = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        while not self.stop.wait(20):
            try:
                result = self.gateway.call("POST", f"/api/v1/internal/runner/{self.job_id}/heartbeat", {"lease_token": self.token})
                if result["kill"]:
                    self.kill.set()
                    return
                self.token = result["lease_token"]
            except Exception:
                self.kill.set()
                return


def adb(*arguments, timeout=30, env=None):
    return execute(["adb", "-s", "emulator-5554", *arguments], timeout, env)


def boot(env, heartbeats):
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline and not heartbeats.kill.is_set():
        if b"1" in adb("shell", "getprop", "sys.boot_completed", timeout=10, env=env).strip():
            return True
        time.sleep(3)
    return False


def seed_identity(profile, env):
    """Attempt only synthetic emulator data; report each unavailable source."""
    gaps = []
    person = profile["synthetic_identity"]
    contact = person["contacts"][0]
    created = adb("shell", "content", "insert", "--uri", "content://com.android.contacts/raw_contacts",
                  "--bind", "account_type:s:garud.test", "--bind", "account_name:s:test-user@invalid.example",
                  timeout=20, env=env).decode("utf-8", "replace")
    match = re.search(r"raw_contacts/(\d+)", created)
    if not match:
        gaps.append("Synthetic contact insertion unavailable")
    else:
        contact_id = match.group(1)
        for mime, field, value in (
            ("vnd.android.cursor.item/name", "data1", contact["name"]),
            ("vnd.android.cursor.item/phone_v2", "data1", contact["number"]),
        ):
            output = adb("shell", "content", "insert", "--uri", "content://com.android.contacts/data",
                         "--bind", f"raw_contact_id:i:{contact_id}", "--bind", f"mimetype:s:{mime}",
                         "--bind", f"{field}:s:{value}", timeout=20, env=env)
            if b"content://" not in output:
                gaps.append("Synthetic contact fields could not be verified")
                break
    sms = person["sms"][0]
    output = adb("emu", "sms", "send", sms["from"], sms["body"], timeout=20, env=env)
    if b"OK" not in output:
        gaps.append("Synthetic SMS insertion unavailable")
    gaps.append("Synthetic account authenticator unavailable")
    return gaps


def ephemeral_avd(base: Path, workspace: Path, name: str):
    """Create a fresh AVD descriptor that points only at this run's copied data."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,60}", name):
        raise RuntimeError("Invalid AVD name")
    avd_home = workspace / "avd"
    avd_home.mkdir()
    working_image = avd_home / f"{name}.avd"
    shutil.copytree(base, working_image, symlinks=False)
    configuration = (working_image / "config.ini").read_text(encoding="utf-8")
    for line in configuration.splitlines():
        if line.startswith(("disk.dataPartition.path=", "sdcard.path=")) and Path(line.split("=", 1)[1]).is_absolute():
            raise RuntimeError("Base AVD references writable data outside the ephemeral copy")
    (avd_home / f"{name}.ini").write_text(f"avd.ini.encoding=UTF-8\npath={working_image}\n", encoding="utf-8")
    return avd_home


def run_job(gateway: Gateway, job: dict, base_avd: Path):
    name, package = os.environ["GARUD_AVD_NAME"], job.get("package_name")
    if not package or not PACKAGE.fullmatch(package):
        raise RuntimeError("Verified package name is required before emulator launch")
    heartbeat = Heartbeats(gateway, str(job["job_id"]), job["lease_token"])
    raw, headers = gateway.call("GET", f"/api/v1/internal/runner/{job['job_id']}/sample", lease=heartbeat.token)
    if hashlib.sha256(raw).hexdigest() != job["sample_sha256"] or headers.get("X-Content-SHA256") != job["sample_sha256"]:
        raise RuntimeError("Downloaded APK hash mismatch")
    heartbeat.thread.start()
    collected, gaps, events, available = {}, [], [], set()
    install, launch, process = "not_run", "not_run", None
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="garud-isolated-") as scratch:
        work = Path(scratch)
        apk = work / "sample.apk"
        apk.write_bytes(raw)
        avd = ephemeral_avd(base_avd, work, name)
        env = {**os.environ, "ANDROID_AVD_HOME": str(avd)}
        capture = work / "capture.pcap"
        pcap = None
        capture_interface = os.environ.get("GARUD_CAPTURE_INTERFACE", "")
        if shutil.which("tcpdump") and capture_interface and capture_interface != "any":
            try:
                pcap = subprocess.Popen(["tcpdump", "-i", capture_interface,
                                         "-s", "2048", "-U", "-w", str(capture)], stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL, start_new_session=True)
            except OSError:
                gaps.append("PCAP capture could not start")
        else:
            gaps.append("Dedicated emulator interface or PCAP capture unavailable")
        try:
            process = subprocess.Popen(["emulator", "-avd", name, "-port", "5554", "-accel", "on", "-wipe-data", "-no-snapshot-load",
                                        "-no-snapshot-save", "-no-window", "-no-audio", "-no-metrics", "-no-boot-anim"],
                                       env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
            if not boot(env, heartbeat):
                gaps.append("Emulator did not complete boot")
            elif not heartbeat.kill.is_set():
                gaps.extend(seed_identity(job["profile"], env))
                output = adb("install", "-r", str(apk), timeout=90, env=env)
                install = "succeeded" if b"Success" in output else "failed"
                available.add("install")
                events.append({"timestamp": stamp(), "event_type": "install", "source": "adb", "payload": {"status": install, "output": output.decode("utf-8", "replace")[:400]}})
                if install == "succeeded" and not heartbeat.kill.is_set():
                    output = adb("shell", "monkey", "-p", package, "1", timeout=30, env=env)
                    pid = adb("shell", "pidof", package, timeout=10, env=env).decode("ascii", "replace").strip()
                    launch = "succeeded" if b"Events injected: 1" in output and pid.isdigit() else "failed"
                    available.add("launch")
                    events.append({"timestamp": stamp(), "event_type": "launch", "source": "adb", "payload": {"status": launch, "pid": pid[:20]}})
                    if pid.isdigit():
                        available.add("process")
                        events.append({"timestamp": stamp(), "event_type": "process", "source": "adb", "payload": {"pid": int(pid), "package": package}})
                    time.sleep(min(15, max(0, job["profile"]["max_runtime_seconds"] - (time.monotonic() - started))))
                    screenshot = adb("exec-out", "screencap", "-p", timeout=20, env=env)
                    if screenshot.startswith(b"\x89PNG\r\n\x1a\n") and len(screenshot) <= 2_000_000:
                        collected["runtime_screenshot"] = screenshot
                        available.add("screenshot")
                    else:
                        gaps.append("Launch screenshot unavailable")
                    logcat = adb("logcat", "-d", "-v", "threadtime", timeout=20, env=env)
                    if logcat:
                        collected["runtime_logcat"] = logcat[:2_000_000]
                        available.add("logcat")
            else:
                gaps.append("Runner kill switch requested")
        except (subprocess.TimeoutExpired, OSError, ValueError, RuntimeError) as exc:
            gaps.append(f"Runner operation failed: {type(exc).__name__}")
        finally:
            if pcap:
                pcap.terminate()
                try:
                    pcap.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pcap.kill()
            if process:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=10)
                except (ProcessLookupError, subprocess.TimeoutExpired):
                    pass
            if capture.exists() and capture.stat().st_size <= 6_000_000:
                packet_bytes = capture.read_bytes()
                try:
                    _, packet_gaps = parse_pcap(packet_bytes)
                    if not packet_gaps:
                        collected["runtime_pcap"] = packet_bytes
                        available.add("network")
                    else:
                        gaps += packet_gaps
                except ValueError:
                    gaps.append("PCAP could not be parsed")
            if heartbeat.kill.is_set():
                gaps.append("Lease heartbeat failed or kill switch requested")
            heartbeat.stop.set()
            heartbeat.thread.join(timeout=2)
            timed_out = time.monotonic() - started >= job["profile"]["max_runtime_seconds"]
            cover = coverage(available, job["profile"]["required_telemetry"], job["profile"]["optional_telemetry"])
            status, gaps = finalize_status(install, launch, cover, gaps, timed_out)
            trace = {"schema_version": "1.0.0", "sample_id": str(job["sample_id"]),
                     "analysis_run_id": str(job["run_id"]), "case_id": str(job["case_id"]), "status": status,
                     "reason": "; ".join(gaps[:3]) if gaps else None,
                     "environment": {"profile_sha256": job["profile_sha256"], "runner_id": gateway.runner_id,
                                     "package_name": package, "android_api": job["profile"]["android_api"], "abi": job["profile"]["abi"]},
                     "coverage": cover, "install_status": install, "launch_status": launch, "gaps": gaps,
                     "tool_versions": {"garud_runner": "1.0.0"}, "events": events}
            collected["runtime_trace"] = json.dumps(trace, separators=(",", ":")).encode()
            if not heartbeat.kill.is_set():
                payload = {"lease_token": heartbeat.token, "artifacts": {kind: {"sha256": hashlib.sha256(blob).hexdigest(),
                           "data_base64": base64.b64encode(blob).decode()} for kind, blob in collected.items()}}
                gateway.call("POST", f"/api/v1/internal/runner/{job['job_id']}/artifacts", payload)
    # Temporary AVD and APK paths have now been deleted; the emulator process was killed.


def main():
    profile_hash = hashlib.sha256(PROFILE.read_bytes()).hexdigest()
    base = verify_host(profile_hash)
    gateway = Gateway()
    result = gateway.call("POST", "/api/v1/internal/runner/lease", {"profile_sha256": profile_hash,
                            "kvm_available": True, "isolation_verified": True})
    if result["status"] == "leased":
        run_job(gateway, result, base)
    else:
        print("No runtime job queued")


if __name__ == "__main__":
    main()
