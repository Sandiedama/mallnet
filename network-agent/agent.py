
import subprocess
import json
import time
import os
import re
import requests

from datetime import datetime, timezone
from pathlib import Path
from dotenv import load_dotenv

# ==========================================
# CONFIGURATION
# ==========================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")

POLL_INTERVAL = 3

API_URL = os.getenv(
    "MALLNET_API_URL",
    "http://127.0.0.1:5000/api/network-events"
).strip()

NETWORK_AGENT_TOKEN = os.getenv("NETWORK_AGENT_TOKEN")

previous_devices = {}
pending_events = []


# ==========================================
# IP EXTRACTION
# ==========================================

def extract_ip(hostnames):
    if not hostnames:
        return ""

    matches = re.findall(
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
        hostnames
    )

    for candidate in matches:
        parts = candidate.split(".")
        if all(0 <= int(part) <= 255 for part in parts):
            if not candidate.startswith("127."):
                return candidate

    return ""


# ==========================================
# WINDOWS TETHERING API
# ==========================================

def get_connected_devices():
    powershell_script = r"""
$profile = [Windows.Networking.Connectivity.NetworkInformation, Windows.Networking.Connectivity, ContentType = WindowsRuntime]::GetInternetConnectionProfile()

if ($null -eq $profile) {
    exit 0
}

$manager = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager, Windows.Networking.NetworkOperators, ContentType = WindowsRuntime]::CreateFromConnectionProfile($profile)

$manager.GetTetheringClients() | ForEach-Object {
    [PSCustomObject]@{
        MAC = $_.MacAddress
        Hostnames = (($_.HostNames | ForEach-Object { $_.CanonicalName }) -join ", ")
    }
} | ConvertTo-Json -Compress
"""

    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", powershell_script],
            capture_output=True,
            text=True,
            timeout=15
        )
    except subprocess.TimeoutExpired:
        print("[ERROR] Windows Tethering API timed out.")
        return None

    if result.returncode != 0:
        print("[ERROR] Failed to query Windows Tethering API")
        if result.stderr.strip():
            print(result.stderr.strip())
        return None

    output = result.stdout.strip()

    if not output:
        return {}

    try:
        records = json.loads(output)
    except json.JSONDecodeError:
        print("[ERROR] Invalid JSON returned by PowerShell")
        return None

    if isinstance(records, dict):
        records = [records]

    devices = {}

    for item in records:
        mac = str(item.get("MAC") or "").strip().lower()
        hostname = str(item.get("Hostnames") or "").strip()

        if not mac:
            continue

        devices[mac] = {
            "mac_address": mac,
            "hostname": hostname,
            "ip_address": extract_ip(hostname)
        }

    return devices


# ==========================================
# EVENT MANAGEMENT
# ==========================================

def create_event(event_type, device):
    return {
        "event": event_type,
        "mac_address": device["mac_address"],
        "hostname": device["hostname"],
        "ip_address": device.get("ip_address", ""),
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


def print_event(event):
    print(json.dumps(event, indent=4))


# ==========================================
# API COMMUNICATION
# ==========================================

def send_event(event):
    headers = {
        "Authorization": f"Bearer {NETWORK_AGENT_TOKEN}",
        "Content-Type": "application/json"
    }

    try:
        response = requests.post(
            API_URL,
            json=event,
            headers=headers,
            timeout=15
        )

        if response.ok:
            ip = event.get("ip_address") or "IP unavailable"
            print(
                f"[SENT] {event['event']} - "
                f"{event['mac_address']} - {ip}"
            )
            return True

        print(
            f"[ERROR] API returned {response.status_code}: "
            f"{response.text}"
        )
        return False

    except requests.RequestException as error:
        print(f"[ERROR] Failed to send event: {error}")
        return False


def queue_event(event):
    pending_events.append(event)


def retry_pending_events():
    global pending_events

    if not pending_events:
        return

    remaining = []

    for event in pending_events:
        if not send_event(event):
            remaining.append(event)

    pending_events = remaining


# ==========================================
# MONITORING
# ==========================================

def monitor():
    global previous_devices

    if not NETWORK_AGENT_TOKEN:
        print("[ERROR] NETWORK_AGENT_TOKEN not found in .env")
        return

    print("MallNet Network Agent v0.6")
    print("Detection source: Windows Tethering API")
    print(f"API endpoint: {API_URL}")
    print(f"Polling interval: {POLL_INTERVAL} seconds")
    print("Press Ctrl+C to stop.\n")

    while True:
        retry_pending_events()

        current_devices = get_connected_devices()

        if current_devices is None:
            time.sleep(POLL_INTERVAL)
            continue

        for mac, device in current_devices.items():
            if mac not in previous_devices:
                event = create_event("connected", device)
                print_event(event)

                if not send_event(event):
                    queue_event(event)

            elif (
                device.get("ip_address")
                and device.get("ip_address") != previous_devices[mac].get("ip_address")
            ):
                # Send a fresh connected event if the client's IP changes.
                event = create_event("connected", device)
                print_event(event)

                if not send_event(event):
                    queue_event(event)

        for mac, device in previous_devices.items():
            if mac not in current_devices:
                event = create_event("disconnected", device)
                print_event(event)

                if not send_event(event):
                    queue_event(event)

        previous_devices = current_devices.copy()
        time.sleep(POLL_INTERVAL)


# ==========================================
# ENTRY POINT
# ==========================================

if __name__ == "__main__":
    try:
        monitor()
    except KeyboardInterrupt:
        print("\nAgent stopped.")
