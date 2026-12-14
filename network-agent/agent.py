"""MallNet Network Agent.

Watches the Windows Mobile Hotspot for connected clients and reports
connect / disconnect events to the MallNet Flask backend.

Detection is deliberately two-source:

  1. The Windows Tethering API (WinRT) gives the authoritative list of MAC
     addresses currently associated with the hotspot. It does not expose IP
     addresses.
  2. The Windows neighbour table (Get-NetNeighbor) gives MAC -> IPv4 mapping
     for the hotspot interface. Entries may be missing, so IP is optional.

Nothing here fabricates data. If a MAC has no known IP or hostname, the event
is still sent with an empty value.
"""

import json
import os
import re
import subprocess
import sys
import time
import uuid

from datetime import datetime, timezone
from pathlib import Path

import requests
from dotenv import load_dotenv

# ==========================================
# CONFIGURATION
# ==========================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")

AGENT_VERSION = "0.7"

POLL_INTERVAL = int(os.getenv("AGENT_POLL_INTERVAL", "3"))
HEARTBEAT_INTERVAL = int(os.getenv("AGENT_HEARTBEAT_INTERVAL", "10"))
REPORT_INTERVAL_MULTIPLE = max(1, HEARTBEAT_INTERVAL // POLL_INTERVAL)

API_BASE = os.getenv(
    "MALLNET_API_URL",
    "http://127.0.0.1:5000/api/network-events"
).strip()

# Allow either a full event URL or a server base URL.
if API_BASE.endswith("/api/network-events"):
    API_ROOT = API_BASE[: -len("/api/network-events")]
else:
    API_ROOT = API_BASE.rstrip("/")
    API_BASE = API_ROOT + "/api/network-events"

HEARTBEAT_URL = API_ROOT + "/api/agent/heartbeat"

NETWORK_AGENT_TOKEN = os.getenv("NETWORK_AGENT_TOKEN")

ICS_DEFAULT_IP = "192.168.137.1"

# Events queued while the backend is unreachable are kept here, bounded so a
# long outage cannot exhaust memory.
MAX_PENDING_EVENTS = 500

# If an event cannot be delivered after this long, drop it rather than replay
# stale state that no longer reflects reality.
MAX_EVENT_AGE_SECONDS = 6 * 3600

MAC_RE = re.compile(r"^[0-9A-F]{2}(?::[0-9A-F]{2}){5}$")

previous_devices = {}
pending_events = []


# ==========================================
# LOGGING
# ==========================================

def log(message):
    stamp = datetime.now().strftime("%H:%M:%S")
    print(f"{stamp} {message}", flush=True)


# ==========================================
# POWERSHELL HELPERS
# ==========================================

def run_powershell(script, timeout=15):
    """Run a PowerShell script and return stdout, or None on failure."""
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
        )
    except subprocess.TimeoutExpired:
        log("[WARN] PowerShell timed out")
        return None
    except OSError as error:
        log(f"[ERROR] Could not run PowerShell: {error}")
        return None

    if result.returncode != 0:
        detail = (result.stderr or "").strip()
        log(f"[WARN] PowerShell exited {result.returncode}: {detail[:200]}")
        return None

    return result.stdout.strip()


# ==========================================
# HOTSPOT / TETHERING STATE
# ==========================================

TETHERING_SCRIPT = r"""
try {
    $profile = [Windows.Networking.Connectivity.NetworkInformation, Windows.Networking.Connectivity, ContentType = WindowsRuntime]::GetInternetConnectionProfile()
} catch {
    Write-Output '{"error":"profile"}'
    exit 0
}

if ($null -eq $profile) {
    Write-Output '{"error":"no_profile"}'
    exit 0
}

try {
    $manager = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager, Windows.Networking.NetworkOperators, ContentType = WindowsRuntime]::CreateFromConnectionProfile($profile)
} catch {
    Write-Output '{"error":"no_manager"}'
    exit 0
}

$state = $manager.TetheringOperationalState.ToString()

$clients = @()
try {
    foreach ($c in $manager.GetTetheringClients()) {
        $hosts = @()
        foreach ($h in $c.HostNames) {
            if ($h.CanonicalName) { $hosts += $h.CanonicalName }
        }
        $clients += [PSCustomObject]@{
            MAC = $c.MacAddress
            Hostnames = $hosts
        }
    }
} catch {
}

$result = [PSCustomObject]@{
    state = $state
    max_clients = $manager.MaxClientCount
    clients = $clients
}

$result | ConvertTo-Json -Compress -Depth 5
"""


def get_hotspot_state():
    """Return (state, clients, max_clients).

    state is one of: On, Off, Unavailable, Unknown.
    clients is a dict keyed by normalised MAC with hostname info.
    """
    output = run_powershell(TETHERING_SCRIPT)
    if output is None:
        return "Unavailable", {}, None

    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        log("[WARN] Tethering API returned invalid JSON")
        return "Unavailable", {}, None

    if not isinstance(data, dict):
        return "Unavailable", {}, None

    if data.get("error"):
        return "Unavailable", {}, None

    state = str(data.get("state") or "").strip()
    if state.lower() == "on":
        state = "On"
    elif state.lower() == "off":
        state = "Off"
    else:
        state = "Unavailable"

    max_clients = data.get("max_clients")
    if not isinstance(max_clients, int):
        max_clients = None

    clients = {}
    raw_clients = data.get("clients") or []
    if isinstance(raw_clients, dict):
        raw_clients = [raw_clients]

    for item in raw_clients:
        if not isinstance(item, dict):
            continue
        mac = normalise_mac(item.get("MAC"))
        if not mac:
            continue

        hostnames = item.get("Hostnames") or []
        if isinstance(hostnames, str):
            hostnames = [hostnames]

        hostname = ""
        for candidate in hostnames:
            candidate = str(candidate or "").strip()
            if candidate:
                hostname = candidate
                break

        clients[mac] = {"mac_address": mac, "hostname": hostname[:120]}

    return state, clients, max_clients


# ==========================================
# MAC / IP NORMALISATION
# ==========================================

def normalise_mac(value):
    """Return AA:BB:CC:DD:EE:FF or '' for anything unusable."""
    mac = str(value or "").strip().upper().replace("-", ":")
    return mac if MAC_RE.match(mac) else ""


NEIGHBOUR_SCRIPT = r"""
try {
    $rows = Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop |
        Where-Object {
            $_.State -in @('Reachable','Stale','Delay','Probe','Permanent') -and
            $_.LinkLayerAddress -and
            $_.LinkLayerAddress -ne 'FF-FF-FF-FF-FF-FF' -and
            $_.LinkLayerAddress -ne '00-00-00-00-00-00' -and
            $_.IPAddress -notlike '224.*' -and
            $_.IPAddress -notlike '239.*' -and
            $_.IPAddress -ne '255.255.255.255'
        } |
        Select-Object IPAddress, LinkLayerAddress, InterfaceIndex
    $rows | ConvertTo-Json -Compress -Depth 3
} catch {
    Write-Output '[]'
}
"""


def get_neighbour_map():
    """Return {MAC: IPv4} from the Windows neighbour table."""
    output = run_powershell(NEIGHBOUR_SCRIPT)
    if not output:
        return {}

    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        log("[WARN] Neighbour table returned invalid JSON")
        return {}

    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return {}

    mapping = {}
    for row in data:
        if not isinstance(row, dict):
            continue
        mac = normalise_mac(row.get("LinkLayerAddress"))
        ip = str(row.get("IPAddress") or "").strip()
        if not mac or not ip:
            continue
        if ip.startswith("127.") or ip.startswith("169.254."):
            continue
        # Keep the first sighting; later duplicates are usually stale entries.
        mapping.setdefault(mac, ip)

    return mapping


def get_hotspot_interface_ip():
    """Best-effort discovery of the ICS hotspot address on this host."""
    script = (
        "try { Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | "
        "Where-Object { $_.IPAddress -like '192.168.137.*' } | "
        "Select-Object -First 1 -ExpandProperty IPAddress } catch { }"
    )
    output = run_powershell(script, timeout=10)
    if not output:
        return None
    candidate = output.strip().splitlines()[0].strip()
    return candidate or None


# ==========================================
# EVENT CONSTRUCTION
# ==========================================

def now_iso():
    return datetime.now(timezone.utc).isoformat()


def create_event(event_type, device, state):
    """Build the event payload. Never invents IP or hostname."""
    return {
        "event": event_type,
        "event_id": str(uuid.uuid4()),
        "mac_address": device["mac_address"],
        "hostname": device.get("hostname") or "",
        "ip_address": device.get("ip_address") or "",
        "timestamp": now_iso(),
        "agent_version": AGENT_VERSION,
        "status": state,
    }


# ==========================================
# API COMMUNICATION
# ==========================================

def headers():
    return {
        "Authorization": f"Bearer {NETWORK_AGENT_TOKEN}",
        "Content-Type": "application/json",
    }


def send_event(event):
    """Send one event. Returns True only if the backend accepted it."""
    payload = {k: v for k, v in event.items() if k not in ("agent_version", "status")}

    try:
        response = requests.post(
            API_BASE,
            json=payload,
            headers=headers(),
            timeout=15,
        )
    except requests.RequestException as error:
        log(f"[WARN] Backend unreachable: {error}")
        return False

    if response.ok:
        detail = ""
        try:
            body = response.json()
            if body.get("duplicate"):
                detail = " (duplicate)"
            elif body.get("redundant"):
                detail = " (redundant)"
        except ValueError:
            pass

        ip = event.get("ip_address") or "IP unavailable"
        log(f"[SENT] {event['event']:<12} {event['mac_address']} {ip}{detail}")
        return True

    # A rejection is permanent: retrying the same payload will not help.
    if 400 <= response.status_code < 500 and response.status_code != 429:
        log(
            f"[ERROR] Rejected {response.status_code}: "
            f"{response.text[:200]} (dropped)"
        )
        return True

    log(f"[WARN] Backend error {response.status_code}; will retry")
    return False


def send_heartbeat(hotspot_state, clients, max_clients):
    payload = {
        "agent_version": AGENT_VERSION,
        "detection_source": "Windows Mobile Hotspot + neighbour table",
        "hotspot_state": hotspot_state.lower(),
        "client_count": len(clients) if hotspot_state == "On" else 0,
        "status": "",
        "timestamp": now_iso(),
    }

    try:
        response = requests.post(
            HEARTBEAT_URL,
            json=payload,
            headers=headers(),
            timeout=10,
        )
    except requests.RequestException:
        return False

    if not response.ok:
        log(f"[WARN] Heartbeat rejected: {response.status_code}")
    return response.ok


def queue_event(event):
    pending_events.append(event)
    if len(pending_events) > MAX_PENDING_EVENTS:
        dropped = len(pending_events) - MAX_PENDING_EVENTS
        del pending_events[:dropped]
        log(f"[WARN] Queue full; dropped {dropped} oldest event(s)")


def retry_pending_events():
    global pending_events

    if not pending_events:
        return

    remaining = []
    cutoff = time.time() - MAX_EVENT_AGE_SECONDS

    for event in pending_events:
        sent_at = event.get("_queued_at", time.time())
        if sent_at < cutoff:
            log(f"[WARN] Dropping expired event for {event['mac_address']}")
            continue

        if not send_event(event):
            remaining.append(event)

    if remaining and len(remaining) != len(pending_events):
        log(f"[QUEUE] {len(remaining)} event(s) still pending")

    pending_events = remaining


# ==========================================
# MONITORING
# ==========================================

def report(event):
    """Send an event, queueing it for retry on failure."""
    if not send_event(event):
        event["_queued_at"] = time.time()
        queue_event(event)


def monitor():
    global previous_devices

    if not NETWORK_AGENT_TOKEN:
        log("[ERROR] NETWORK_AGENT_TOKEN not found in .env; cannot authenticate.")
        return 1

    log(f"MallNet Network Agent v{AGENT_VERSION}")
    log("Detection source: Windows Mobile Hotspot (Tethering API) + neighbour table")
    log(f"Event endpoint: {API_BASE}")
    log(f"Heartbeat endpoint: {HEARTBEAT_URL}")
    log(f"Poll interval: {POLL_INTERVAL}s | Heartbeat: {HEARTBEAT_INTERVAL}s")

    interface_ip = get_hotspot_interface_ip()
    if interface_ip:
        log(f"Hotspot interface address: {interface_ip}")
    else:
        log("Hotspot interface address: not detected (hotspot may be off)")

    log("Press Ctrl+C to stop.\n")

    cycle = 0
    last_state = None

    while True:
        retry_pending_events()

        hotspot_state, clients, max_clients = get_hotspot_state()

        if hotspot_state != last_state:
            log(f"[STATE] Hotspot is now {hotspot_state}")
            last_state = hotspot_state

        if hotspot_state == "Off" or hotspot_state == "Unavailable":
            # Nothing is observable. Report every previously-seen client as
            # disconnected so the dashboard does not show ghosts.
            for mac, device in previous_devices.items():
                event = create_event("disconnected", device, hotspot_state)
                report(event)
            previous_devices = {}

        elif hotspot_state == "On":
            neighbour_map = get_neighbour_map()
            current = {}

            for mac, client in clients.items():
                ip_address = neighbour_map.get(mac, "")
                current[mac] = {
                    "mac_address": mac,
                    "hostname": client.get("hostname") or "",
                    "ip_address": ip_address,
                }

            for mac, device in current.items():
                previous = previous_devices.get(mac)

                if previous is None:
                    report(create_event("connected", device, hotspot_state))
                    continue

                # IP can change mid-session (DHCP renewal). Only re-announce
                # when we actually have a new, non-empty address.
                if (
                    device["ip_address"]
                    and previous.get("ip_address")
                    and device["ip_address"] != previous["ip_address"]
                ):
                    log(f"[INFO] {mac} moved {previous['ip_address']} -> {device['ip_address']}")
                    report(create_event("connected", device, hotspot_state))

            for mac, device in previous_devices.items():
                if mac not in current:
                    report(create_event("disconnected", device, hotspot_state))

            previous_devices = current

        cycle += 1
        if cycle % REPORT_INTERVAL_MULTIPLE == 0 or cycle == 1:
            send_heartbeat(hotspot_state, clients, max_clients)

        time.sleep(POLL_INTERVAL)


# ==========================================
# ENTRY POINT
# ==========================================

def main():
    try:
        return monitor() or 0
    except KeyboardInterrupt:
        log("Agent stopped.")
        return 0


if __name__ == "__main__":
    sys.exit(main())
