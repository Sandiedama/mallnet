
import subprocess
import json
import time
import os
import requests

from datetime import datetime, timezone
from pathlib import Path
from dotenv import load_dotenv

# Load .env dari root project
PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")

POLL_INTERVAL = 3
API_URL = "http://127.0.0.1:5000/api/network-events"
NETWORK_AGENT_TOKEN = os.getenv("NETWORK_AGENT_TOKEN")

previous_devices = {}


def get_connected_devices():
    powershell_script = r"""
$profile = [Windows.Networking.Connectivity.NetworkInformation, Windows.Networking.Connectivity, ContentType = WindowsRuntime]::GetInternetConnectionProfile()

$manager = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager, Windows.Networking.NetworkOperators, ContentType = WindowsRuntime]::CreateFromConnectionProfile($profile)

$manager.GetTetheringClients() | ForEach-Object {
    [PSCustomObject]@{
        MAC = $_.MacAddress
        Hostnames = ($_.HostNames -join ", ")
    }
} | ConvertTo-Json -Compress
"""

    result = subprocess.run(
        ["powershell", "-NoProfile", "-Command", powershell_script],
        capture_output=True,
        text=True
    )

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
        mac = item.get("MAC", "").lower()

        if not mac:
            continue

        devices[mac] = {
            "mac_address": mac,
            "hostname": item.get("Hostnames", "")
        }

    return devices


def create_event(event_type, device):
    return {
        "event": event_type,
        "mac_address": device["mac_address"],
        "hostname": device["hostname"],
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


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
            timeout=10
        )

        if response.ok:
            print(f"[SENT] {event['event']} - {event['mac_address']}")
        else:
            print(
                f"[ERROR] API returned {response.status_code}: "
                f"{response.text}"
            )

    except requests.RequestException as error:
        print(f"[ERROR] Failed to send event: {error}")


def monitor():
    global previous_devices

    if not NETWORK_AGENT_TOKEN:
        print("[ERROR] NETWORK_AGENT_TOKEN not found in .env")
        return

    print("MallNet Network Agent v0.4")
    print("Detection source: Windows Tethering API")
    print(f"API endpoint: {API_URL}")
    print(f"Polling interval: {POLL_INTERVAL} seconds")
    print("Press Ctrl+C to stop.\n")

    while True:
        current_devices = get_connected_devices()

        # Jangan menganggap semua perangkat disconnect
        # jika proses deteksi Windows mengalami error.
        if current_devices is None:
            time.sleep(POLL_INTERVAL)
            continue

        for mac, device in current_devices.items():
            if mac not in previous_devices:
                event = create_event("connected", device)
                print_event(event)
                send_event(event)

        for mac, device in previous_devices.items():
            if mac not in current_devices:
                event = create_event("disconnected", device)
                print_event(event)
                send_event(event)

        previous_devices = current_devices.copy()

        time.sleep(POLL_INTERVAL)


def print_event(event):
    print(json.dumps(event, indent=4))


if __name__ == "__main__":
    try:
        monitor()
    except KeyboardInterrupt:
        print("\nAgent stopped.")
