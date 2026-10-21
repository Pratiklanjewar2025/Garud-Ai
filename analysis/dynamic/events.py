"""Bounded normalization of authentic runner telemetry, never inferred execution."""
import re
from datetime import datetime, timezone

LOGCAT = re.compile(r"^(\d\d-\d\d \d\d:\d\d:\d\d\.\d{3})\s+(\d+)\s+(\d+)\s+([VDIWEF])\s+([^:]{1,80}):\s*(.*)$")
MAX_LINES = 12000


def logcat_events(raw: bytes, year: int, package: str):
    """Keep process/lifecycle messages only when the package or PID is traceable."""
    events = []
    package = package[:200]
    if not package:
        return events
    for line in raw.decode("utf-8", "replace").splitlines()[:MAX_LINES]:
        hit = LOGCAT.match(line[:2000])
        if not hit:
            continue
        stamp, pid, _, priority, tag, message = hit.groups()
        if package not in message and package not in tag:
            continue
        try:
            timestamp = datetime.strptime(f"{year}-{stamp}", "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        kind = "process" if tag in ("ActivityManager", "ActivityTaskManager") else "logcat"
        events.append({"timestamp": timestamp.isoformat(), "event_type": kind, "source": "adb-logcat",
                       "payload": {"pid": int(pid), "priority": priority, "tag": tag, "message": message[:500]}})
        if len(events) >= 500:
            break
    return events


def coverage(available: set[str], required: list[str], optional: list[str]):
    return {name: "observed" if name in available else "unavailable" for name in required + optional}


def finalize_status(install: str, launch: str, coverage_map: dict, gaps: list[str], timed_out: bool):
    if install == "failed":
        return "partial", [*gaps, "APK install failed; execution was not observed"]
    if launch != "succeeded":
        return "partial", [*gaps, "App launch was not observed"]
    if timed_out:
        return "partial", [*gaps, "Runtime time limit reached"]
    missing = [name for name, state in coverage_map.items() if state != "observed"]
    if missing:
        return "partial", [*gaps, "Unavailable telemetry: " + ", ".join(missing)]
    return ("partial" if gaps else "completed"), gaps
