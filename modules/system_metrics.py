"""System metrics for MallNet.

Reports only what the machine can actually measure. When psutil is missing or a
metric is denied by the OS, the value is `None` and the state is `unavailable`
rather than a plausible-looking guess.

Platform-specific probing is confined to this module so the Flask app stays
portable.
"""

import os
import platform
import shutil
import subprocess
import time
from datetime import datetime, timezone

try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:  # pragma: no cover
    PSUTIL_AVAILABLE = False


_STARTED_AT = time.time()

# Metrics are expensive to collect; cache them briefly so a dashboard that
# polls every few seconds does not shell out to PowerShell each time.
_CACHE = {"at": 0.0, "data": None}
_CACHE_SECONDS = 5


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def uptime_seconds():
    if PSUTIL_AVAILABLE:
        try:
            return int(time.time() - psutil.boot_time())
        except Exception:
            pass
    return int(time.time() - _STARTED_AT)


def process_uptime_seconds():
    """Uptime of this Flask process, which is what 'application uptime' means."""
    if PSUTIL_AVAILABLE:
        try:
            return int(time.time() - psutil.Process(os.getpid()).create_time())
        except Exception:
            pass
    return int(time.time() - _STARTED_AT)


# ==========================================
# INDIVIDUAL METRICS
# ==========================================

def _metric(value, unit=None, state="ok", detail=None):
    return {"value": value, "unit": unit, "state": state, "detail": detail}


def cpu_metric():
    if not PSUTIL_AVAILABLE:
        return _metric(None, "%", "unavailable", "psutil is not installed.")
    try:
        value = psutil.cpu_percent(interval=0.1)
        state = "ok" if value < 80 else ("warning" if value < 95 else "critical")
        return _metric(round(value, 1), "%", state)
    except Exception as error:
        return _metric(None, "%", "unavailable", str(error))


def ram_metric():
    if not PSUTIL_AVAILABLE:
        return _metric(None, "%", "unavailable", "psutil is not installed.")
    try:
        usage = psutil.virtual_memory()
        state = "ok" if usage.percent < 80 else ("warning" if usage.percent < 95 else "critical")
        return _metric(
            round(usage.percent, 1), "%", state,
            f"{usage.used // (1024 ** 2)} MB of {usage.total // (1024 ** 2)} MB used",
        )
    except Exception as error:
        return _metric(None, "%", "unavailable", str(error))


def disk_metric(path=None):
    if not PSUTIL_AVAILABLE:
        return _metric(None, "%", "unavailable", "psutil is not installed.")
    try:
        target = path or ("C:\\" if platform.system().lower() == "windows" else "/")
        usage = psutil.disk_usage(target)
        state = "ok" if usage.percent < 80 else ("warning" if usage.percent < 95 else "critical")
        return _metric(
            round(usage.percent, 1), "%", state,
            f"{usage.free // (1024 ** 3)} GB free of {usage.total // (1024 ** 3)} GB",
        )
    except Exception as error:
        return _metric(None, "%", "unavailable", str(error))


def database_metric(db_check):
    """Run the supplied connectivity probe and report its honest result."""
    try:
        db_check()
        return _metric("connected", None, "ok")
    except Exception as error:
        return _metric("disconnected", None, "critical", str(error))


def network_interfaces():
    """Return address information for active interfaces."""
    interfaces = []

    if not PSUTIL_AVAILABLE:
        return interfaces

    try:
        stats = psutil.net_if_addrs()
        is_up = psutil.net_if_stats()
    except Exception:
        return interfaces

    for name, addresses in stats.items():
        ipv4 = [
            addr.address for addr in addresses
            if addr.family.name == "AF_INET"
            and not addr.address.startswith("127.")
        ]
        if not ipv4:
            continue

        status = is_up.get(name)
        interfaces.append({
            "name": name,
            "ipv4": ipv4,
            "mac": next(
                (addr.address for addr in addresses if addr.family.name == "AF_LINK"),
                "",
            ),
            "up": bool(status.isup) if status else None,
            "speed_mbps": status.speed if status else None,
            "is_hotspot": any(ip.startswith("192.168.137.") for ip in ipv4),
        })

    return interfaces


def disk_io_metric():
    """Aggregate disk I/O counters, or unavailable when not exposed."""
    if not PSUTIL_AVAILABLE:
        return _metric(None, "bytes", "unavailable", "psutil is not installed.")
    try:
        counters = psutil.disk_io_counters()
        if counters is None:
            return _metric(None, "bytes", "unavailable", "No disk counters available.")
        return _metric(
            counters.read_bytes + counters.write_bytes, "bytes", "ok",
            f"read {counters.read_bytes // (1024**2)} MB, write {counters.write_bytes // (1024**2)} MB",
        )
    except Exception as error:
        return _metric(None, "bytes", "unavailable", str(error))


# ==========================================
# AGGREGATE
# ==========================================

def collect(db_check=None, force=False):
    """Return all metrics, cached for _CACHE_SECONDS."""
    now = time.time()
    if not force and _CACHE["data"] and now - _CACHE["at"] < _CACHE_SECONDS:
        return _CACHE["data"]

    data = {
        "collected_at": now_iso(),
        "platform": platform.system(),
        "python": platform.python_version(),
        "psutil": PSUTIL_AVAILABLE,
        "application_uptime_seconds": process_uptime_seconds(),
        "system_uptime_seconds": uptime_seconds(),
        "cpu": cpu_metric(),
        "ram": ram_metric(),
        "disk": disk_metric(),
        "interfaces": network_interfaces(),
        "disk_io": disk_io_metric(),
    }

    if db_check:
        data["database"] = database_metric(db_check)

    _CACHE["at"] = now
    _CACHE["data"] = data
    return data


def summarise(metrics):
    """Reduce per-metric states to one health summary."""
    states = []

    for key in ("cpu", "ram", "disk", "database"):
        metric = metrics.get(key)
        if isinstance(metric, dict):
            states.append(metric.get("state", "unavailable"))

    order = {"critical": 3, "warning": 2, "ok": 1, "unavailable": 0}

    if not states:
        overall = "unavailable"
    else:
        worst = max(states, key=lambda state: order.get(state, 0))
        overall = "healthy" if worst == "ok" else ("warning" if worst == "warning" else "critical")

    if all(state == "unavailable" for state in states):
        overall = "unavailable"

    return {
        "overall": overall,
        "counts": {state: states.count(state) for state in set(states)},
    }
