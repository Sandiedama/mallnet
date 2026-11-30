
from flask import Flask, render_template, request, redirect, url_for, flash, session, jsonify
import sqlite3
import re
import os
import hmac
import ipaddress
from datetime import datetime, timezone
from functools import wraps

from dotenv import load_dotenv
load_dotenv()

import psycopg
from psycopg.rows import dict_row

app = Flask(__name__, static_folder="static", static_url_path="/static")

# ==========================================
# CONFIGURATION
# ==========================================

IS_PRODUCTION = (
    os.environ.get("VERCEL") == "1"
    or os.environ.get("FLASK_ENV") == "production"
)

DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
SECRET_KEY = os.environ.get("SECRET_KEY")
ADMIN_USER = os.environ.get("ADMIN_USERNAME")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD")
NETWORK_AGENT_TOKEN = os.environ.get("NETWORK_AGENT_TOKEN")

if IS_PRODUCTION:
    if not DATABASE_URL or not SECRET_KEY:
        raise RuntimeError("DATABASE_URL and SECRET_KEY are required in production.")
    if not ADMIN_USER or not ADMIN_PASSWORD:
        raise RuntimeError("Admin credentials are required in production.")
else:
    SECRET_KEY = SECRET_KEY or "local-development-secret"
    ADMIN_USER = ADMIN_USER or "admin"
    ADMIN_PASSWORD = ADMIN_PASSWORD or "mallwifi123"

app.secret_key = SECRET_KEY
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=IS_PRODUCTION,
)

# ==========================================
# DATABASE
# ==========================================

def db():
    if DATABASE_URL:
        url = DATABASE_URL.replace("postgres://", "postgresql://", 1)
        return psycopg.connect(url, row_factory=dict_row)

    conn = sqlite3.connect(
        os.path.join(os.path.dirname(__file__), "mall_wifi.db")
    )
    conn.row_factory = sqlite3.Row
    return conn


def execute(conn, query, params=()):
    if DATABASE_URL:
        query = query.replace("?", "%s")
    return conn.execute(query, params)


def init_db():
    with db() as conn:
        if DATABASE_URL:
            execute(conn, """
                CREATE TABLE IF NOT EXISTS devices (
                    id SERIAL PRIMARY KEY,
                    visitor_name TEXT NOT NULL,
                    device_name TEXT NOT NULL,
                    mac_address TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'Pending',
                    created_at TEXT NOT NULL,
                    reviewed_at TEXT
                )
            """)
            execute(conn, """
                CREATE TABLE IF NOT EXISTS network_events (
                    id SERIAL PRIMARY KEY,
                    mac_address TEXT NOT NULL,
                    hostname TEXT,
                    ip_address TEXT,
                    event TEXT NOT NULL,
                    occurred_at TEXT NOT NULL,
                    received_at TEXT NOT NULL
                )
            """)
            execute(
                conn,
                "ALTER TABLE network_events ADD COLUMN IF NOT EXISTS ip_address TEXT"
            )
        else:
            execute(conn, """
                CREATE TABLE IF NOT EXISTS devices (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    visitor_name TEXT NOT NULL,
                    device_name TEXT NOT NULL,
                    mac_address TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'Pending',
                    created_at TEXT NOT NULL,
                    reviewed_at TEXT
                )
            """)
            execute(conn, """
                CREATE TABLE IF NOT EXISTS network_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    mac_address TEXT NOT NULL,
                    hostname TEXT,
                    ip_address TEXT,
                    event TEXT NOT NULL,
                    occurred_at TEXT NOT NULL,
                    received_at TEXT NOT NULL
                )
            """)

            columns = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(network_events)").fetchall()
            }
            if "ip_address" not in columns:
                execute(conn, "ALTER TABLE network_events ADD COLUMN ip_address TEXT")


# ==========================================
# VALIDATION / HELPERS
# ==========================================

def valid_mac(mac):
    return bool(re.fullmatch(
        r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}",
        (mac or "").strip()
    ))


def normalize_mac(mac):
    return (mac or "").strip().upper().replace("-", ":")


def valid_ip(ip):
    try:
        ipaddress.ip_address(ip)
        return True
    except (ValueError, TypeError):
        return False


def get_client_ip():
    # Do not trust forwarded headers for this local-network matching.
    return request.remote_addr or ""


def find_detected_device(client_ip):
    if not valid_ip(client_ip):
        return None

    with db() as conn:
        row = execute(conn, """
            SELECT mac_address, hostname, ip_address, event
            FROM (
                SELECT
                    mac_address, hostname, ip_address, event,
                    ROW_NUMBER() OVER (
                        PARTITION BY mac_address
                        ORDER BY id DESC
                    ) AS row_num
                FROM network_events
            ) AS latest
            WHERE row_num = 1
              AND event = 'connected'
              AND ip_address = ?
            LIMIT 1
        """, (client_ip,)).fetchone()

    return dict(row) if row else None


# ==========================================
# ADMIN AUTHENTICATION
# ==========================================

def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("admin"):
            return redirect(url_for("admin_login"))
        return fn(*args, **kwargs)
    return wrapper


# ==========================================
# PUBLIC ROUTES
# ==========================================

@app.route("/")
def home():
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    detected = find_detected_device(get_client_ip())
    detected_mac = normalize_mac(detected["mac_address"]) if detected else ""

    if request.method == "POST":
        name = request.form.get("visitor_name", "").strip()
        device = request.form.get("device_name", "").strip()
        submitted_mac = normalize_mac(request.form.get("mac_address", ""))

        # Always verify the MAC against the current request IP.
        detected = find_detected_device(get_client_ip())
        detected_mac = normalize_mac(detected["mac_address"]) if detected else ""

        if not name or not device:
            flash("All fields are required.", "error")
        elif len(name) > 80 or len(device) > 80:
            flash("Name and device fields must be 80 characters or fewer.", "error")
        elif not detected_mac:
            flash("Your device could not be detected. Please reconnect to MallNet Wi-Fi and try again.", "error")
        elif submitted_mac != detected_mac:
            flash("The detected device does not match this connection. Refresh and try again.", "error")
        else:
            with db() as conn:
                duplicate = execute(
                    conn,
                    """
                    SELECT id FROM devices
                    WHERE mac_address = ? AND status != 'Rejected'
                    """,
                    (detected_mac,)
                ).fetchone()

                if duplicate:
                    flash("This MAC address already has an active registration request.", "error")
                else:
                    execute(conn, """
                        INSERT INTO devices
                        (visitor_name, device_name, mac_address, status, created_at)
                        VALUES (?, ?, ?, 'Pending', ?)
                    """, (
                        name,
                        device,
                        detected_mac,
                        datetime.now().strftime("%Y-%m-%d %H:%M")
                    ))
                    flash("Registration submitted. Your request is now Pending.", "success")
                    return redirect(url_for("check_status", mac=detected_mac))

    return render_template("register.html", detected_mac=detected_mac)


@app.get("/api/detect-device")
def api_detect_device():
    client_ip = get_client_ip()
    detected = find_detected_device(client_ip)

    if not detected:
        return jsonify({
            "detected": False,
            "ip_address": client_ip
        })

    return jsonify({
        "detected": True,
        "mac_address": normalize_mac(detected["mac_address"]),
        "hostname": detected.get("hostname") or "",
        "ip_address": client_ip
    })


@app.route("/status", methods=["GET", "POST"])
def check_status():
    mac = normalize_mac(request.values.get("mac", ""))
    result = None

    if mac:
        with db() as conn:
            result = execute(conn, """
                SELECT visitor_name, device_name, mac_address,
                       status, created_at, reviewed_at
                FROM devices
                WHERE mac_address = ?
                ORDER BY id DESC LIMIT 1
            """, (mac,)).fetchone()

    return render_template("status.html", result=result, mac=mac)


# ==========================================
# ADMIN ROUTES
# ==========================================

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        if (
            hmac.compare_digest(username, ADMIN_USER)
            and hmac.compare_digest(password, ADMIN_PASSWORD)
        ):
            session.clear()
            session["admin"] = True
            return redirect(url_for("dashboard"))

        flash("Incorrect username or password.", "error")

    return render_template("login.html")


@app.route("/admin/logout")
def admin_logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("home"))


@app.route("/admin")
@admin_required
def dashboard():
    with db() as conn:
        rows = execute(conn, "SELECT * FROM devices ORDER BY id DESC").fetchall()

        stats = {}
        for status in ("total", "pending", "approved", "rejected"):
            if status == "total":
                row = execute(conn, "SELECT COUNT(*) AS count FROM devices").fetchone()
            else:
                row = execute(
                    conn,
                    "SELECT COUNT(*) AS count FROM devices WHERE status=?",
                    (status.capitalize(),)
                ).fetchone()
            stats[status] = row["count"]

        latest_events = execute(conn, """
            SELECT id, mac_address, hostname, ip_address, event, occurred_at, received_at
            FROM (
                SELECT
                    id, mac_address, hostname, ip_address, event, occurred_at, received_at,
                    ROW_NUMBER() OVER (
                        PARTITION BY mac_address ORDER BY id DESC
                    ) AS row_num
                FROM network_events
            ) AS ranked
            WHERE row_num = 1
            ORDER BY id DESC
        """).fetchall()

        live_devices = [
            dict(row) for row in latest_events
            if row["event"] == "connected"
        ]

        recent_events = execute(conn, """
            SELECT mac_address, hostname, ip_address, event, occurred_at, received_at
            FROM network_events
            ORDER BY id DESC LIMIT 8
        """).fetchall()

    stats["connected"] = len(live_devices)

    return render_template(
        "dashboard.html",
        devices=rows,
        stats=stats,
        live_devices=live_devices,
        recent_events=recent_events
    )


@app.post("/admin/device/<int:device_id>/<action>")
@admin_required
def update_device(device_id, action):
    if action not in ("approve", "reject", "delete"):
        flash("Invalid action.", "error")
        return redirect(url_for("dashboard"))

    with db() as conn:
        exists = execute(
            conn,
            "SELECT id FROM devices WHERE id=?",
            (device_id,)
        ).fetchone()

        if not exists:
            flash("Device record not found.", "error")
        elif action == "delete":
            execute(conn, "DELETE FROM devices WHERE id=?", (device_id,))
            flash("Device record deleted.", "success")
        else:
            status = "Approved" if action == "approve" else "Rejected"
            execute(conn, """
                UPDATE devices SET status=?, reviewed_at=? WHERE id=?
            """, (
                status,
                datetime.now().strftime("%Y-%m-%d %H:%M"),
                device_id
            ))
            flash(f"Device registration {status.lower()}.", "success")

    return redirect(url_for("dashboard"))


# ==========================================
# DEVICES API
# ==========================================

@app.route("/api/devices")
@admin_required
def api_devices():
    with db() as conn:
        rows = execute(conn, "SELECT * FROM devices ORDER BY id DESC").fetchall()
    return jsonify([dict(row) for row in rows])


@app.get("/api/network-overview")
@admin_required
def api_network_overview():
    with db() as conn:
        latest_events = execute(conn, """
            SELECT id, mac_address, hostname, ip_address, event, occurred_at, received_at
            FROM (
                SELECT
                    id, mac_address, hostname, ip_address, event, occurred_at, received_at,
                    ROW_NUMBER() OVER (
                        PARTITION BY mac_address ORDER BY id DESC
                    ) AS row_num
                FROM network_events
            ) AS ranked
            WHERE row_num = 1
            ORDER BY id DESC
        """).fetchall()

        recent_events = execute(conn, """
            SELECT mac_address, hostname, ip_address, event, occurred_at, received_at
            FROM network_events
            ORDER BY id DESC LIMIT 8
        """).fetchall()

    latest = [dict(row) for row in latest_events]
    online = [row for row in latest if row["event"] == "connected"]

    return jsonify({
        "connected_count": len(online),
        "live_devices": online,
        "recent_events": [dict(row) for row in recent_events]
    })


# ==========================================
# NETWORK AGENT API
# ==========================================

@app.post("/api/network-events")
def receive_network_event():
    if not NETWORK_AGENT_TOKEN:
        return jsonify({"error": "Network Agent API is not configured."}), 503

    auth_header = request.headers.get("Authorization", "")
    expected_header = f"Bearer {NETWORK_AGENT_TOKEN}"

    if not hmac.compare_digest(auth_header, expected_header):
        return jsonify({"error": "Unauthorized."}), 401

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON payload."}), 400

    event = data.get("event")
    mac = data.get("mac_address")
    hostname = data.get("hostname", "")
    ip_address = data.get("ip_address", "")
    timestamp = data.get("timestamp")

    if not all(isinstance(value, str) for value in (event, mac, hostname, ip_address, timestamp)):
        return jsonify({"error": "Invalid payload fields."}), 400

    event = event.lower()
    mac = normalize_mac(mac)
    hostname = hostname.strip()
    ip_address = ip_address.strip()

    if event not in ("connected", "disconnected"):
        return jsonify({"error": "Invalid event."}), 400
    if not valid_mac(mac):
        return jsonify({"error": "Invalid MAC address."}), 400
    if len(hostname) > 120:
        return jsonify({"error": "Hostname is too long."}), 400
    if ip_address and not valid_ip(ip_address):
        return jsonify({"error": "Invalid IP address."}), 400

    try:
        occurred_at = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        if occurred_at.tzinfo is None:
            raise ValueError("Timezone is required.")
        occurred_at = occurred_at.astimezone(timezone.utc).isoformat()
    except (ValueError, AttributeError):
        return jsonify({"error": "Invalid timestamp."}), 400

    received_at = datetime.now(timezone.utc).isoformat()

    with db() as conn:
        execute(conn, """
            INSERT INTO network_events
            (mac_address, hostname, ip_address, event, occurred_at, received_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (mac, hostname, ip_address or None, event, occurred_at, received_at))

    return jsonify({
        "success": True,
        "message": "Network event recorded."
    }), 201


# ==========================================
# INITIALIZATION
# ==========================================

init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
