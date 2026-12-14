"""Traffic Engineering: bandwidth policies and their enforcement state.

Policies live in the database. Whether a policy is actually *enforced* is a
separate, independently verified fact read back from Windows. The UI must only
ever render the second one as "active".

Windows QoS exposes a single throttle rate per policy and matches on IP
address, not MAC. See modules/windows_enforcement.py for the mechanism.
"""

from datetime import datetime, timezone

from modules import windows_enforcement as win

PRIORITIES = ("low", "normal", "high")

# DSCP marks used when a policy asks for priority. Best-effort marking: the
# traffic still needs a downstream device that honours DSCP for it to matter.
DSCP_BY_PRIORITY = {"low": 8, "normal": 0, "high": 46}

# How a policy's stored intent translates into what the OS can do.
ENFORCEMENT_STATES = (
    "applied",       # Windows confirmed the rule exists
    "failed",        # MallNet tried and Windows rejected it
    "not_applied",   # stored only; nothing was attempted yet
    "disabled",      # operator turned the rule off
    "unsupported",   # cannot be enforced on this machine
)


def now_iso():
    return datetime.now(timezone.utc).isoformat()


# ==========================================
# POLICY READ / WRITE
# ==========================================

def get_policy(conn, execute, mac_address):
    row = execute(
        conn,
        "SELECT * FROM bandwidth_policies WHERE mac_address = ?",
        (mac_address,),
    ).fetchone()
    return dict(row) if row else None


def list_policies(conn, execute):
    rows = execute(conn, """
        SELECT p.*, d.device_name, d.visitor_name, d.status AS device_status
        FROM bandwidth_policies p
        LEFT JOIN devices d ON d.mac_address = p.mac_address
        ORDER BY p.id DESC
    """).fetchall()
    return [dict(row) for row in rows]


def upsert_policy(conn, execute, mac_address, limit_kbps=None,
                  download_kbps=None, upload_kbps=None, priority="normal",
                  enabled=True):
    """Create or update a policy. Returns (ok, message)."""
    if priority not in PRIORITIES:
        return False, "Priority must be low, normal, or high."

    for value, label in (
        (limit_kbps, "Limit"),
        (download_kbps, "Download limit"),
        (upload_kbps, "Upload limit"),
    ):
        if value is not None and (value < 0 or value > 10_000_000):
            return False, f"{label} must be between 0 and 10,000,000 kbps."

    existing = execute(
        conn,
        "SELECT id FROM bandwidth_policies WHERE mac_address = ?",
        (mac_address,),
    ).fetchone()

    stamp = now_iso()

    if existing:
        execute(conn, """
            UPDATE bandwidth_policies
            SET limit_kbps = ?, download_kbps = ?, upload_kbps = ?,
                priority = ?, enabled = ?, updated_at = ?
            WHERE mac_address = ?
        """, (
            limit_kbps, download_kbps, upload_kbps,
            priority, 1 if enabled else 0, stamp, mac_address,
        ))
        return True, "Bandwidth policy updated."

    execute(conn, """
        INSERT INTO bandwidth_policies
        (mac_address, limit_kbps, download_kbps, upload_kbps, priority,
         enabled, last_result, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, 'not_applied', ?, ?)
    """, (
        mac_address, limit_kbps, download_kbps, upload_kbps,
        priority, 1 if enabled else 0, stamp, stamp,
    ))
    return True, "Bandwidth policy created."


def delete_policy(conn, execute, mac_address):
    execute(
        conn,
        "DELETE FROM bandwidth_policies WHERE mac_address = ?",
        (mac_address,),
    )
    return True, "Bandwidth policy deleted."


# ==========================================
# EFFECTIVE RATE SELECTION
# ==========================================

def effective_rate_kbps(policy):
    """Return the single rate Windows will apply, or None.

    Windows applies one bidirectional throttle per policy. When the operator
    asks for different download and upload rates we take the lower of the two
    and say so, rather than silently picking one.
    """
    rate = policy.get("limit_kbps")

    download = policy.get("download_kbps")
    upload = policy.get("upload_kbps")

    requested = [value for value in (download, upload) if value]
    if requested:
        combined = min(requested)
        rate = combined if not rate else min(rate, combined)

    if rate is None or rate <= 0:
        return None

    return int(rate)


def rate_note(policy):
    """Explain how the stored intent became the applied rate."""
    download = policy.get("download_kbps")
    upload = policy.get("upload_kbps")

    if download and upload and download != upload:
        return (
            "Windows applies one bidirectional throttle. "
            f"Using {min(download, upload)} kbps (the lower of the "
            f"{download} kbps download and {upload} kbps upload requests)."
        )
    if download and not upload:
        return "Download rate requested; Windows applies it bidirectionally."
    if upload and not download:
        return "Upload rate requested; Windows applies it bidirectionally."
    return ""


# ==========================================
# RECONCILIATION
# ==========================================

def _live_ip_for_mac(conn, execute, mac_address):
    row = execute(conn, """
        SELECT ip_address FROM network_events
        WHERE mac_address = ? AND event = 'connected' AND ip_address IS NOT NULL
        ORDER BY id DESC LIMIT 1
    """, (mac_address,)).fetchone()
    return row["ip_address"] if row else None


def reconcile_policy(conn, execute, mac_address):
    """Apply one policy to Windows and record the verified outcome."""
    policy = get_policy(conn, execute, mac_address)
    if not policy:
        return {"state": "not_applied", "message": "No policy exists."}

    capabilities = win.capability_report()
    stamp = now_iso()

    if not policy.get("enabled"):
        win.remove_throttle(mac_address)
        execute(conn, """
            UPDATE bandwidth_policies
            SET last_result = 'disabled', last_message = ?, last_applied_at = ?
            WHERE mac_address = ?
        """, ("Policy is disabled; no limit applied.", stamp, mac_address))
        return {"state": "disabled", "message": "Policy disabled."}

    if not capabilities["windows"]:
        message = "Not running on Windows; bandwidth limits are stored only."
        _record(conn, execute, mac_address, "unsupported", message, stamp)
        return {"state": "unsupported", "message": message}

    if capabilities["state"] == "needs_elevation":
        message = (
            "Stored only. Windows requires administrator rights to apply "
            "QoS rules; restart the server from an elevated terminal."
        )
        _record(conn, execute, mac_address, "not_applied", message, stamp)
        return {"state": "not_applied", "message": message}

    rate = effective_rate_kbps(policy)
    if rate is None:
        win.remove_throttle(mac_address)
        message = "No limit set; rule removed."
        _record(conn, execute, mac_address, "disabled", message, stamp)
        return {"state": "disabled", "message": message}

    ip_address = _live_ip_for_mac(conn, execute, mac_address)

    if not ip_address:
        message = (
            "Device is not currently connected, so no IP is known. "
            "The limit is stored and will apply on its next connection."
        )
        _record(conn, execute, mac_address, "not_applied", message, stamp)
        return {"state": "not_applied", "message": message}

    ok, message = win.apply_throttle(mac_address, ip_address, rate)

    if ok:
        note = rate_note(policy)
        if note:
            message = f"{message} {note}"
        state = "applied"
    else:
        state = "failed"

    execute(conn, """
        UPDATE bandwidth_policies
        SET last_result = ?, last_message = ?, last_ip = ?, last_applied_at = ?
        WHERE mac_address = ?
    """, (state, message, ip_address, stamp, mac_address))

    return {"state": state, "message": message}


def _record(conn, execute, mac_address, state, message, stamp):
    execute(conn, """
        UPDATE bandwidth_policies
        SET last_result = ?, last_message = ?, last_applied_at = ?
        WHERE mac_address = ?
    """, (state, message, stamp, mac_address))


def reconcile_all(conn, execute):
    """Reconcile every policy. Returns a list of per-device results."""
    results = []
    for policy in list_policies(conn, execute):
        outcome = reconcile_policy(conn, execute, policy["mac_address"])
        results.append({"mac_address": policy["mac_address"], **outcome})
    return results


# ==========================================
# SUMMARY FOR THE DASHBOARD
# ==========================================

def summary(conn, execute):
    policies = list_policies(conn, execute)
    states = {}
    for policy in policies:
        result = policy.get("last_result") or "not_applied"
        states[result] = states.get(result, 0) + 1

    return {
        "total": len(policies),
        "enabled": sum(1 for p in policies if p.get("enabled")),
        "applied": states.get("applied", 0),
        "failed": states.get("failed", 0),
        "not_applied": states.get("not_applied", 0),
        "unsupported": states.get("unsupported", 0),
        "by_state": states,
        "capabilities": win.capability_report(),
    }
