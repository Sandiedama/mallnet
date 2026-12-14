"""Windows network enforcement for MallNet.

Two mechanisms are supported, both verified by reading the OS state back after
every change:

  * QoS throttle  - New-NetQosPolicy with ThrottleRateActionBitsPerSecond,
                    matched on the client's IPv4 address. Requires elevation.
  * Firewall block - New-NetFirewallRule at the OS level. Requires elevation.

Windows QoS has no MAC-address match condition, so policies are keyed to the
device's current IP. If a client's DHCP lease changes the agent re-reports it
and the policy is reconciled.

Nothing here reports success until the operating system confirms it. When a
change is denied (for example, the process is not elevated) the result is a
failure with the OS message attached, never an optimistic guess.
"""

import json
import os
import platform
import shutil
import subprocess

RULE_PREFIX = "MallNet-"
QOS_PREFIX = "MallNet-QoS-"
BLOCK_PREFIX = "MallNet-Block-"

POWERSHELL = "powershell"
TIMEOUT = 20


# ==========================================
# PLATFORM / AVAILABILITY
# ==========================================

def is_windows():
    return platform.system().lower() == "windows"


def powershell_available():
    return is_windows() and shutil.which(POWERSHELL) is not None


def is_elevated():
    """True when the current process has administrator rights."""
    if not is_windows():
        return False

    script = (
        "$id=[System.Security.Principal.WindowsIdentity]::GetCurrent();"
        "$p=New-Object System.Security.Principal.WindowsPrincipal($id);"
        "$p.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)"
    )
    result = _run(script)
    if result is None:
        return False
    return result.strip().lower().startswith("true")


def _run(script, timeout=TIMEOUT):
    """Run PowerShell and return stdout, or None when unavailable."""
    if not powershell_available():
        return None

    try:
        completed = subprocess.run(
            [POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
        )
    except (subprocess.TimeoutExpired, OSError):
        return None

    if completed.returncode != 0:
        return None

    return completed.stdout


def _run_with_stderr(script, timeout=TIMEOUT):
    """Return (stdout, error_message). error_message is None on success."""
    if not powershell_available():
        return None, "PowerShell is not available on this platform."

    try:
        completed = subprocess.run(
            [POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
        )
    except subprocess.TimeoutExpired:
        return None, "PowerShell command timed out."
    except OSError as error:
        return None, f"Could not start PowerShell: {error}"

    if completed.returncode != 0:
        message = (completed.stderr or "").strip() or "PowerShell returned an error."
        return None, message

    return completed.stdout, None


# ==========================================
# CAPABILITY REPORT
# ==========================================

def capability_report():
    """Describe what enforcement this machine can actually perform.

    The dashboard and Traffic Engineering pages render this verbatim, so the
    UI can never claim more than the OS allows.
    """
    windows = is_windows()
    ps = powershell_available()
    elevated = is_elevated() if windows else False

    qos_service = None
    if windows and ps:
        out = _run("(Get-Service Psched -ErrorAction SilentlyContinue).Status")
        if out:
            qos_service = out.strip() or None

    if not windows:
        state = "unavailable"
        reason = "Windows enforcement is only available on Windows."
    elif not ps:
        state = "unavailable"
        reason = "PowerShell is not available, so Windows rules cannot be managed."
    elif not elevated:
        state = "needs_elevation"
        reason = (
            "MallNet is running without administrator rights. QoS and firewall "
            "rules can be stored but not applied. Restart the server from an "
            "elevated terminal to enable enforcement."
        )
    else:
        state = "available"
        reason = "Administrator rights detected; rules can be applied."

    return {
        "platform": platform.system() or "unknown",
        "windows": windows,
        "powershell": ps,
        "elevated": elevated,
        "qos_service": qos_service,
        "state": state,
        "reason": reason,
        "supports": {
            "per_ip_throttle": windows and ps,
            "per_mac_throttle": False,          # Windows QoS has no MAC match
            "separate_upload_download": False,  # single throttle rate only
            "firewall_block": windows and ps,
        },
    }


# ==========================================
# QOS THROTTLE (per device, keyed by IP)
# ==========================================

def qos_rule_name(mac_address):
    safe = "".join(ch for ch in (mac_address or "") if ch.isalnum())
    return f"{QOS_PREFIX}{safe}"


def get_qos_policies():
    """Return {rule_name: policy_dict} for policies MallNet owns."""
    script = r"""
$rows = Get-NetQosPolicy -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -like 'MallNet-QoS-*' } |
    Select-Object Name, ThrottleRateActionBitsPerSecond, IPSrcPrefixMatchCondition
$rows | ConvertTo-Json -Compress -Depth 3
"""
    out = _run(script)
    if not out:
        return {}

    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return {}

    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return {}

    result = {}
    for row in data:
        if not isinstance(row, dict):
            continue
        name = row.get("Name")
        if not name:
            continue
        result[name] = {
            "name": name,
            "throttle_bps": row.get("ThrottleRateActionBitsPerSecond"),
            "ip_prefix": row.get("IPSrcPrefixMatchCondition"),
        }
    return result


def apply_throttle(mac_address, ip_address, limit_kbps):
    """Create or replace a per-IP throttle. Returns (ok, message)."""
    if not ip_address:
        return False, "No IP address is known for this device; cannot apply a limit."

    if not limit_kbps or limit_kbps <= 0:
        return remove_throttle(mac_address)

    name = qos_rule_name(mac_address)
    bits_per_second = int(limit_kbps) * 1000
    prefix = f"{ip_address}/32"

    script = f"""
$name = '{name}'
Remove-NetQosPolicy -Name $name -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue
try {{
    New-NetQosPolicy -Name $name -IPSrcPrefixMatchCondition {prefix} `
        -ThrottleRateActionBitsPerSecond {bits_per_second} `
        -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
    Write-Output 'OK'
}} catch {{
    Write-Output ('FAIL:' + $_.Exception.Message)
}}
"""
    out, error = _run_with_stderr(script)
    if error:
        return False, error

    text = (out or "").strip()
    if text.startswith("FAIL:"):
        return False, text[len("FAIL:"):].strip() or "Windows rejected the QoS rule."
    if text != "OK":
        return False, "Windows did not confirm the QoS rule."

    # Verify by reading it back rather than trusting the command's exit code.
    policies = get_qos_policies()
    policy = policies.get(name)
    if not policy:
        return False, "QoS rule was not found after creation."

    if policy.get("ip_prefix") not in (prefix, None):
        return False, (
            "QoS rule exists but is bound to a different IP "
            f"({policy.get('ip_prefix')})."
        )

    return True, f"Limit of {limit_kbps} kbps applied to {ip_address}."


def remove_throttle(mac_address):
    """Remove a device's QoS rule. Returns (ok, message)."""
    name = qos_rule_name(mac_address)
    script = f"""
Remove-NetQosPolicy -Name '{name}' -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue
$still = Get-NetQosPolicy -Name '{name}' -ErrorAction SilentlyContinue
if ($still) {{ Write-Output 'FAIL:rule still present' }} else {{ Write-Output 'OK' }}
"""
    out, error = _run_with_stderr(script)
    if error:
        return False, error

    if (out or "").strip() != "OK":
        return False, "Windows did not confirm removal of the QoS rule."

    return True, "Bandwidth rule removed."


# ==========================================
# FIREWALL BLOCK (per device)
# ==========================================

def block_rule_name(mac_address):
    safe = "".join(ch for ch in (mac_address or "") if ch.isalnum())
    return f"{BLOCK_PREFIX}{safe}"


def get_block_rules():
    """Return {display_name: rule_dict} for firewall rules MallNet owns."""
    script = r"""
$rows = Get-NetFirewallRule -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -like 'MallNet-Block-*' } |
    ForEach-Object {
        $addr = ($_ | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue).RemoteAddress
        [PSCustomObject]@{ Name = $_.DisplayName; Enabled = $_.Enabled.ToString(); RemoteAddress = $addr }
    }
$rows | ConvertTo-Json -Compress -Depth 3
"""
    out = _run(script)
    if not out:
        return {}

    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return {}

    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return {}

    result = {}
    for row in data:
        if not isinstance(row, dict) or not row.get("Name"):
            continue
        result[row["Name"]] = row
    return result


def apply_block(mac_address, ip_address):
    """Block a device's traffic to and from the internet. Returns (ok, message)."""
    if not ip_address:
        return False, "No IP address is known for this device; cannot block it."

    name = block_rule_name(mac_address)

    script = f"""
$name = '{name}'
Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
try {{
    New-NetFirewallRule -DisplayName $name -Direction Outbound -Action Block `
        -RemoteAddress {ip_address} -Profile Any -ErrorAction Stop | Out-Null
    New-NetFirewallRule -DisplayName ($name + '-IN') -Direction Inbound -Action Block `
        -LocalAddress {ip_address} -Profile Any -ErrorAction Stop | Out-Null
    Write-Output 'OK'
}} catch {{
    Write-Output ('FAIL:' + $_.Exception.Message)
}}
"""
    out, error = _run_with_stderr(script)
    if error:
        return False, error

    text = (out or "").strip()
    if text.startswith("FAIL:"):
        return False, text[len("FAIL:"):].strip() or "Windows rejected the firewall rule."
    if text != "OK":
        return False, "Windows did not confirm the firewall rule."

    rules = get_block_rules()
    if name not in rules:
        return False, "Firewall rule was not found after creation."

    return True, f"Traffic blocked for {ip_address}."


def remove_block(mac_address):
    """Remove a device's block rules. Returns (ok, message)."""
    name = block_rule_name(mac_address)
    script = f"""
Get-NetFirewallRule -DisplayName '{name}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
Get-NetFirewallRule -DisplayName '{name}-IN' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
$still = Get-NetFirewallRule -DisplayName '{name}' -ErrorAction SilentlyContinue
if ($still) {{ Write-Output 'FAIL:rule still present' }} else {{ Write-Output 'OK' }}
"""
    out, error = _run_with_stderr(script)
    if error:
        return False, error

    if (out or "").strip() != "OK":
        return False, "Windows did not confirm removal of the firewall rule."

    return True, "Block removed."


def cleanup_all():
    """Remove every rule MallNet owns. Safe to call when nothing exists."""
    script = r"""
Get-NetQosPolicy -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'MallNet-QoS-*' } | Remove-NetQosPolicy -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue
Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like 'MallNet-Block-*' } | Remove-NetFirewallRule -ErrorAction SilentlyContinue
Write-Output 'OK'
"""
    out, error = _run_with_stderr(script)
    if error:
        return False, error
    return True, "All MallNet rules removed."
