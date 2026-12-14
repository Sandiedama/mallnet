
from flask import Flask, render_template, request, redirect, url_for, flash, session, jsonify
import sqlite3
import re
import os
import hmac
import logging
import ipaddress
from contextlib import contextmanager
from datetime import datetime, timezone
from functools import wraps

from dotenv import load_dotenv
load_dotenv()

import psycopg
from psycopg.rows import dict_row

from flask_wtf.csrf import CSRFProtect, generate_csrf

import modules.security as security
import modules.windows_enforcement as win
import modules.traffic as traffic
import modules.content_moderation as moderation
import modules.system_metrics as system_metrics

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
    SESSION_COOKIE_NAME="mallnet_session",
    WTF_CSRF_TIME_LIMIT=None,          # token lives as long as the session
    WTF_CSRF_SSL_STRICT=IS_PRODUCTION,
    PERMANENT_SESSION_LIFETIME=8 * 3600,
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
)

csrftoken = CSRFProtect(app)

# Login throttling: 5 failures in 10 minutes locks the source IP for 15 minutes.
login_limiter = security.RateLimiter(
    max_attempts=int(os.environ.get("LOGIN_MAX_ATTEMPTS", "5")),
    window_seconds=int(os.environ.get("LOGIN_WINDOW_SECONDS", "600")),
    lockout_seconds=int(os.environ.get("LOGIN_LOCKOUT_SECONDS", "900")),
)

# Admin password: prefer a stored hash, fall back to the env value for existing
# deployments, and expose whether a migration is still pending.
ADMIN_PASSWORD_HASH = os.environ.get("ADMIN_PASSWORD_HASH")

APP_STARTED_AT = datetime.now(timezone.utc)


# ==========================================
# REQUEST HOOKS
# ==========================================

@app.after_request
def _security_headers(response):
    security.apply_security_headers(response, is_production=IS_PRODUCTION)
    return response


@app.context_processor
def _inject_globals():
    """Expose the CSRF token and admin identity to every template."""
    return {
        "csrf_token": generate_csrf,
        "current_admin": session.get("admin"),
    }

# ==========================================
# DATABASE
# ==========================================

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mall_wifi.db")

# How long a "connected" event stays usable for automatic MAC detection.
DETECT_FRESH_SECONDS = int(os.environ.get("DETECT_FRESH_SECONDS", "180"))

# How long before an agent heartbeat is considered stale.
AGENT_STALE_SECONDS = int(os.environ.get("AGENT_STALE_SECONDS", "20"))

# An event that merely restates the latest observation within this window is a
# duplicate, not a genuine flap.
POLL_DEDUP_SECONDS = int(os.environ.get("POLL_DEDUP_SECONDS", "8"))

AGENT_VERSION = "0.7"

logger = logging.getLogger("mallnet")
if not logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(
        logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%H:%M:%S")
    )
    logger.addHandler(_handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False


def _postgres_url():
    return DATABASE_URL.replace("postgres://", "postgresql://", 1)


@contextmanager
def db():
    """Yield a database connection and always close it.

    sqlite3's connection context manager only commits or rolls back; it does not
    close the connection, which leaked a file handle per request.
    """
    if DATABASE_URL:
        conn = psycopg.connect(_postgres_url(), row_factory=dict_row)
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
        return

    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 10000")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _to_pyformat(query):
    """Convert ? placeholders to %s for psycopg without touching quoted text."""
    if "?" not in query:
        return query

    out = []
    quote = None
    index = 0
    length = len(query)

    while index < length:
        char = query[index]

        if quote:
            out.append(char)
            if char == quote:
                # Doubled quotes are SQL escaping, not the end of the literal.
                if index + 1 < length and query[index + 1] == quote:
                    out.append(quote)
                    index += 2
                    continue
                quote = None
            index += 1
            continue

        if char in ("'", '"'):
            quote = char
            out.append(char)
        elif char == "?":
            out.append("%s")
        else:
            out.append(char)

        index += 1

    return "".join(out)


def execute(conn, query, params=()):
    if DATABASE_URL:
        query = _to_pyformat(query)
        if params:
            return conn.execute(query, params)
        return conn.execute(query)
    return conn.execute(query, params)


def _table_columns(conn, table):
    if DATABASE_URL:
        rows = execute(
            conn,
            """
            SELECT column_name FROM information_schema.columns
            WHERE table_schema = 'public' AND table_name = ?
            """,
            (table,),
        ).fetchall()
        return {row["column_name"] for row in rows}

    return {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}


def _ensure_column(conn, table, column, ddl):
    if column in _table_columns(conn, table):
        return
    logger.info("Migrating: adding %s.%s", table, column)
    execute(conn, f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")


def init_db():
    """Create missing tables and add missing columns. Safe to run repeatedly."""
    with db() as conn:
        if DATABASE_URL:
            devices_pk = "SERIAL PRIMARY KEY"
            events_pk = "SERIAL PRIMARY KEY"
            status_pk = "INTEGER PRIMARY KEY"
        else:
            conn.execute("PRAGMA journal_mode = WAL")
            devices_pk = "INTEGER PRIMARY KEY AUTOINCREMENT"
            events_pk = "INTEGER PRIMARY KEY AUTOINCREMENT"
            status_pk = "INTEGER PRIMARY KEY"

        statements = [
            f"""
                CREATE TABLE IF NOT EXISTS devices (
                    id {devices_pk},
                    visitor_name TEXT NOT NULL,
                    device_name TEXT NOT NULL,
                    mac_address TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'Pending',
                    created_at TEXT NOT NULL,
                    reviewed_at TEXT
                )
            """,
            f"""
                CREATE TABLE IF NOT EXISTS network_events (
                    id {events_pk},
                    event_id TEXT,
                    mac_address TEXT NOT NULL,
                    hostname TEXT,
                    ip_address TEXT,
                    event TEXT NOT NULL,
                    occurred_at TEXT NOT NULL,
                    received_at TEXT NOT NULL
                )
            """,
            f"""
                CREATE TABLE IF NOT EXISTS agent_status (
                    id {status_pk} CHECK (id = 1),
                    last_seen_at TEXT,
                    agent_version TEXT,
                    detection_source TEXT,
                    hotspot_state TEXT,
                    client_count INTEGER,
                    last_error TEXT,
                    updated_at TEXT
                )
            """,
            f"""
                CREATE TABLE IF NOT EXISTS bandwidth_policies (
                    id {devices_pk},
                    mac_address TEXT NOT NULL UNIQUE,
                    limit_kbps REAL,
                    download_kbps REAL,
                    upload_kbps REAL,
                    priority TEXT NOT NULL DEFAULT 'normal',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    last_result TEXT,
                    last_message TEXT,
                    last_ip TEXT,
                    last_applied_at TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
            """,
            f"""
                CREATE TABLE IF NOT EXISTS domain_rules (
                    id {devices_pk},
                    domain TEXT NOT NULL UNIQUE,
                    category TEXT NOT NULL DEFAULT 'custom',
                    action TEXT NOT NULL DEFAULT 'block',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    created_by TEXT
                )
            """,
            f"""
                CREATE TABLE IF NOT EXISTS domain_categories (
                    slug TEXT PRIMARY KEY,
                    label TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
            """,
            f"""
                CREATE TABLE IF NOT EXISTS moderation_events (
                    id {devices_pk},
                    domain TEXT NOT NULL,
                    mac_address TEXT,
                    ip_address TEXT,
                    verdict TEXT NOT NULL,
                    rule_domain TEXT,
                    category TEXT,
                    source TEXT NOT NULL DEFAULT 'dns',
                    created_at TEXT NOT NULL
                )
            """,
            f"""
                CREATE TABLE IF NOT EXISTS admin_credentials (
                    username TEXT PRIMARY KEY,
                    password_hash TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
            """,
        ]

        for statement in statements:
            execute(conn, statement)

        # Legacy databases created before these columns existed.
        _ensure_column(conn, "network_events", "ip_address", "TEXT")
        _ensure_column(conn, "network_events", "event_id", "TEXT")

        execute(
            conn,
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_network_events_event_id
            ON network_events(event_id)
            WHERE event_id IS NOT NULL
            """,
        )
        execute(
            conn,
            """
            CREATE INDEX IF NOT EXISTS idx_network_events_mac_id
            ON network_events(mac_address, id)
            """,
        )
        execute(
            conn,
            """
            CREATE INDEX IF NOT EXISTS idx_network_events_ip_id
            ON network_events(ip_address, id)
            """,
        )

        existing = execute(
            conn, "SELECT id FROM agent_status WHERE id = 1"
        ).fetchone()
        if not existing:
            execute(conn, "INSERT INTO agent_status (id) VALUES (1)")


# ==========================================
# DETECTION STATE HELPERS
# ==========================================

def _parse_timestamp(value):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _age_seconds(value):
    parsed = _parse_timestamp(value)
    if parsed is None:
        return None
    return (datetime.now(timezone.utc) - parsed).total_seconds()


def read_agent_status():
    """Return the last heartbeat with a derived, honest operational state."""
    with db() as conn:
        row = execute(conn, "SELECT * FROM agent_status WHERE id = 1").fetchone()

    if not row:
        return {
            "state": "not_available",
            "configured": bool(NETWORK_AGENT_TOKEN),
            "last_seen_at": None,
            "agent_version": None,
            "detection_source": None,
            "hotspot_state": "unknown",
            "client_count": None,
            "last_error": None,
            "age_seconds": None,
        }

    data = dict(row)
    age = _age_seconds(data.get("last_seen_at"))

    if not NETWORK_AGENT_TOKEN:
        state = "not_configured"
    elif age is None:
        state = "not_available"
    elif age > AGENT_STALE_SECONDS:
        state = "stale"
    else:
        state = "online"

    data["state"] = state
    data["configured"] = bool(NETWORK_AGENT_TOKEN)
    data["age_seconds"] = None if age is None else round(age, 1)
    data["hotspot_state"] = data.get("hotspot_state") or "unknown"
    return data


def detection_summary():
    """Describe whether automatic detection can currently work."""
    agent = read_agent_status()

    if agent["state"] == "not_configured":
        return {
            "available": False,
            "reason": "The Network Agent API is not configured on this server.",
            "hotspot": "unknown",
        }
    if agent["state"] in ("not_available", "stale"):
        return {
            "available": False,
            "reason": "The Network Agent is not reporting. Manual entry is available.",
            "hotspot": agent["hotspot_state"],
        }
    if agent["hotspot_state"] != "on":
        return {
            "available": False,
            "reason": "The Windows hotspot is not running. Manual entry is available.",
            "hotspot": agent["hotspot_state"],
        }
    return {"available": True, "reason": "", "hotspot": "on"}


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


def _is_latest_for_mac(conn, row):
    """True if this event is still the newest observation for its MAC."""
    newer = execute(conn, """
        SELECT id FROM network_events
        WHERE mac_address = ? AND id > ?
        ORDER BY id DESC LIMIT 1
    """, (row["mac_address"], row["id"])).fetchone()
    return newer is None


def find_detected_device(client_ip):
    """Return the most recent 'connected' event for this client IP.

    Detection is a best-effort enhancement. It only works when the Network Agent
    has observed this client's MAC address behind the same IP that reached Flask.
    A missing or stale result must never block manual registration.
    """
    if not valid_ip(client_ip):
        return None

    with db() as conn:
        candidates = execute(conn, """
            SELECT id, mac_address, hostname, ip_address, event, received_at
            FROM network_events
            WHERE event = 'connected' AND ip_address = ?
            ORDER BY id DESC
        """, (client_ip,)).fetchall()

        agent_online = False
        status = execute(
            conn, "SELECT last_seen_at FROM agent_status WHERE id = 1"
        ).fetchone()
        if status and status["last_seen_at"]:
            age = _age_seconds(status["last_seen_at"])
            agent_online = age is not None and age <= AGENT_STALE_SECONDS

        for row in candidates:
            if not _is_latest_for_mac(conn, row):
                # A disconnected or a newer connected event (IP change) wins.
                continue

            if agent_online:
                return dict(row)

            # Agent gone quiet: only accept a very recent event so we do not
            # hand out a MAC that may have already left the network.
            age = _age_seconds(row["received_at"])
            if age is not None and age <= DETECT_FRESH_SECONDS:
                return dict(row)

    return None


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
    client_ip = get_client_ip()
    detected = find_detected_device(client_ip)
    detected_mac = normalize_mac(detected["mac_address"]) if detected else ""
    detection = detection_summary()

    if request.method == "POST":
        name = request.form.get("visitor_name", "").strip()
        device = request.form.get("device_name", "").strip()
        submitted_mac = normalize_mac(request.form.get("mac_address", ""))

        # Re-check on POST: the request IP is the only trustworthy identity.
        detected = find_detected_device(get_client_ip())
        detected_mac = normalize_mac(detected["mac_address"]) if detected else ""

        if not name or not device:
            flash("All fields are required.", "error")
        elif len(name) > 80 or len(device) > 80:
            flash("Name and device fields must be 80 characters or fewer.", "error")
        elif not valid_mac(submitted_mac):
            flash("Enter a valid MAC address (for example AA:BB:CC:11:22:33).", "error")
        elif detected_mac and submitted_mac != detected_mac:
            flash("The detected device does not match this connection. Refresh and try again.", "error")
        else:
            # Use the MAC the agent observed when we have one; otherwise the
            # validated manual entry stands. Automatic detection is optional.
            registration_mac = detected_mac or submitted_mac

            with db() as conn:
                duplicate = execute(
                    conn,
                    """
                    SELECT id, status FROM devices
                    WHERE mac_address = ? AND status != 'Rejected'
                    """,
                    (registration_mac,)
                ).fetchone()

                if duplicate:
                    if duplicate["status"] == "Pending":
                        flash("This device already has a pending request.", "error")
                    else:
                        flash("This device is already registered.", "error")
                else:
                    execute(conn, """
                        INSERT INTO devices
                        (visitor_name, device_name, mac_address, status, created_at)
                        VALUES (?, ?, ?, 'Pending', ?)
                    """, (
                        name,
                        device,
                        registration_mac,
                        datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
                    ))
                    flash("Registration submitted. Your request is now Pending.", "success")
                    return redirect(url_for("check_status", mac=registration_mac))

        # Reload detection state after a failed POST so the form stays usable.
        detection = detection_summary()

    return render_template(
        "register.html",
        detected_mac=detected_mac,
        detection=detection
    )


@app.get("/api/detect-device")
def api_detect_device():
    client_ip = get_client_ip()
    detected = find_detected_device(client_ip)
    detection = detection_summary()

    if not detected:
        return jsonify({
            "detected": False,
            "ip_address": client_ip,
            "detection": detection
        })

    return jsonify({
        "detected": True,
        "mac_address": normalize_mac(detected["mac_address"]),
        "hostname": detected.get("hostname") or "",
        "ip_address": client_ip,
        "detection": detection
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
        client = get_client_ip()

        if login_limiter.is_locked(client):
            wait = login_limiter.retry_after(client)
            flash(
                f"Too many failed attempts. Try again in {wait // 60 + 1} minute(s).",
                "error"
            )
            return render_template("login.html"), 429

        username = request.form.get("username", "")
        password = request.form.get("password", "")

        stored_hash = _stored_password_hash(username)
        authenticated = (
            hmac.compare_digest(username, ADMIN_USER or "")
            and security.verify_password(
                password,
                plain=ADMIN_PASSWORD,
                hashed=stored_hash or ADMIN_PASSWORD_HASH,
            )
        )

        if authenticated:
            login_limiter.reset(client)
            session.clear()
            session["admin"] = True
            session.permanent = True

            # Upgrade a plaintext deployment to a hash on first successful login.
            if security.needs_rehash(ADMIN_PASSWORD, stored_hash):
                _store_password_hash(ADMIN_USER, security.hash_password(password))
                logger.info("Admin password upgraded to a hash in the database.")

            return redirect(url_for("dashboard"))

        locked = login_limiter.register_failure(client)
        flash(
            "Incorrect username or password."
            + (" Further attempts from this address are now locked." if locked else ""),
            "error"
        )

    return render_template("login.html")


@app.route("/admin/logout")
def admin_logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("home"))


# ==========================================
# ADMIN CREDENTIAL STORAGE
# ==========================================

def _stored_password_hash(username):
    if not username:
        return None
    try:
        with db() as conn:
            row = execute(
                conn,
                "SELECT password_hash FROM admin_credentials WHERE username = ?",
                (username,),
            ).fetchone()
        return row["password_hash"] if row else None
    except Exception:
        logger.exception("Could not read stored admin credentials")
        return None


def _store_password_hash(username, password_hash):
    stamp = datetime.now(timezone.utc).isoformat()
    try:
        with db() as conn:
            existing = execute(
                conn,
                "SELECT username FROM admin_credentials WHERE username = ?",
                (username,),
            ).fetchone()
            if existing:
                execute(conn, """
                    UPDATE admin_credentials
                    SET password_hash = ?, updated_at = ?
                    WHERE username = ?
                """, (password_hash, stamp, username))
            else:
                execute(conn, """
                    INSERT INTO admin_credentials
                    (username, password_hash, created_at, updated_at)
                    VALUES (?, ?, ?, ?)
                """, (username, password_hash, stamp, stamp))
    except Exception:
        logger.exception("Could not store admin password hash")


def _seed_moderation_defaults():
    """Create the default moderation categories once."""
    try:
        with db() as conn:
            moderation.seed_categories(conn, execute)
    except Exception:
        logger.exception("Could not seed moderation categories")


def _humanise_seconds(seconds):
    if seconds is None:
        return "unknown"
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds}s"
    minutes, sec = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m {sec}s"
    hours, minute = divmod(minutes, 60)
    if hours < 24:
        return f"{hours}h {minute}m"
    days, hour = divmod(hours, 24)
    return f"{days}d {hour}h"


def _device_stats(conn):
    stats = {"total": 0}
    for status in ("pending", "approved", "rejected", "blocked"):
        row = execute(
            conn,
            "SELECT COUNT(*) AS count FROM devices WHERE status = ?",
            (status.capitalize(),),
        ).fetchone()
        stats[status] = row["count"]
        stats["total"] += row["count"]

    row = execute(
        conn,
        "SELECT COUNT(DISTINCT mac_address) AS count FROM network_events WHERE event = 'connected'",
    ).fetchone()
    stats["connected"] = row["count"]
    return stats


def latest_events_per_mac(conn):
    """Latest event per MAC address, newest first.

    Avoids window functions so the query runs on any SQLite build.
    """
    return execute(conn, """
        SELECT e.id, e.mac_address, e.hostname, e.ip_address, e.event,
               e.occurred_at, e.received_at
        FROM network_events e
        JOIN (
            SELECT mac_address, MAX(id) AS max_id
            FROM network_events
            GROUP BY mac_address
        ) latest
          ON latest.mac_address = e.mac_address
         AND latest.max_id = e.id
        ORDER BY e.id DESC
    """).fetchall()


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

        latest_events = latest_events_per_mac(conn)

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
        recent_events=recent_events,
        agent=read_agent_status(),
        detection=detection_summary()
    )


# ==========================================
# ADMIN PAGES
# ==========================================

@app.route("/admin/registry")
@admin_required
def device_registry():
    with db() as conn:
        overview = device_overview(conn)
        stats = _device_stats(conn)

    return render_template(
        "registry.html",
        devices=overview,
        stats=stats,
        agent=read_agent_status()
    )


@app.route("/admin/device/<mac>")
@admin_required
def device_detail(mac):
    mac = normalize_mac(mac)

    with db() as conn:
        device = execute(
            conn,
            "SELECT * FROM devices WHERE mac_address = ? ORDER BY id DESC LIMIT 1",
            (mac,),
        ).fetchone()

        if not device:
            flash("Device not found.", "error")
            return redirect(url_for("device_registry"))

        events = execute(conn, """
            SELECT event, hostname, ip_address, occurred_at, received_at
            FROM network_events WHERE mac_address = ?
            ORDER BY id DESC LIMIT 50
        """, (mac,)).fetchall()

        policy = execute(
            conn,
            "SELECT * FROM bandwidth_policies WHERE mac_address = ?",
            (mac,),
        ).fetchone()

        activity = execute(conn, """
            SELECT domain, verdict, category, created_at
            FROM moderation_events
            WHERE mac_address = ?
            ORDER BY id DESC LIMIT 20
        """, (mac,)).fetchall()

    latest = events[0] if events else None
    is_connected = bool(
        latest and latest["event"] == "connected"
        and (_age_seconds(latest["received_at"]) or 9e9) <= AGENT_STALE_SECONDS * 6
    )

    return render_template(
        "device_detail.html",
        device=dict(device),
        events=[dict(e) for e in events],
        policy=dict(policy) if policy else None,
        activity=[dict(a) for a in activity],
        is_connected=is_connected,
        latest_ip=latest["ip_address"] if latest else None,
        latest_hostname=latest["hostname"] if latest else None,
        agent=read_agent_status(),
        capabilities=win.capability_report()
    )


@app.route("/admin/monitoring")
@admin_required
def network_monitoring():
    with db() as conn:
        latest_events = latest_events_per_mac(conn)
        live_devices = [dict(r) for r in latest_events if r["event"] == "connected"]
        history = execute(conn, """
            SELECT mac_address, hostname, ip_address, event, occurred_at, received_at
            FROM network_events
            ORDER BY id DESC LIMIT 100
        """).fetchall()

        counts = execute(conn, """
            SELECT event, COUNT(*) AS count FROM network_events GROUP BY event
        """).fetchall()

    with db() as conn:
        total_macs = execute(
            conn, "SELECT COUNT(DISTINCT mac_address) AS c FROM network_events"
        ).fetchone()["c"]

    event_counts = {row["event"]: row["count"] for row in counts}

    return render_template(
        "network_monitoring.html",
        live_devices=live_devices,
        history=[dict(r) for r in history],
        connected_count=len(live_devices),
        total_macs=total_macs,
        connect_count=event_counts.get("connected", 0),
        disconnect_count=event_counts.get("disconnected", 0),
        agent=read_agent_status(),
        detection=detection_summary()
    )


@app.route("/admin/traffic")
@admin_required
def traffic_engineering():
    with db() as conn:
        policies = traffic.list_policies(conn, execute)
        summary = traffic.summary(conn, execute)

    return render_template(
        "traffic.html",
        policies=policies,
        summary=summary,
        capabilities=win.capability_report()
    )


@app.route("/admin/moderation")
@admin_required
def content_moderation():
    with db() as conn:
        rules = moderation.list_rules(conn, execute)
        categories = execute(
            conn,
            "SELECT * FROM domain_categories ORDER BY label ASC"
        ).fetchall()
        summary = moderation.summary(conn, execute)

    dns = app.config.get("DNS_PROXY_STATE")

    return render_template(
        "content_moderation.html",
        rules=rules,
        categories=[dict(c) for c in categories],
        summary=summary,
        dns_state=dns
    )


@app.route("/admin/system")
@admin_required
def system_monitoring():
    def _probe():
        with db() as conn:
            execute(conn, "SELECT 1").fetchone()

    metrics = system_metrics.collect(db_check=_probe, force=True)
    health = system_metrics.summarise(metrics)

    with db() as conn:
        counts = {
            "devices": execute(conn, "SELECT COUNT(*) AS c FROM devices").fetchone()["c"],
            "events": execute(conn, "SELECT COUNT(*) AS c FROM network_events").fetchone()["c"],
            "policies": execute(conn, "SELECT COUNT(*) AS c FROM bandwidth_policies").fetchone()["c"],
            "moderation": execute(conn, "SELECT COUNT(*) AS c FROM moderation_events").fetchone()["c"],
        }

    return render_template(
        "system_monitoring.html",
        metrics=metrics,
        health=health,
        counts=counts,
        db_type="PostgreSQL" if DATABASE_URL else "SQLite",
        db_path=DATABASE_URL or app.config.get("DB_PATH_DISPLAY", "mall_wifi.db"),
        agent=read_agent_status(),
        secret_source=security.secret_key_source(),
        uptime_display=_humanise_seconds(metrics["application_uptime_seconds"]),
        system_uptime_display=_humanise_seconds(metrics["system_uptime_seconds"])
    )


@app.post("/admin/device/<int:device_id>/<action>")
@admin_required
def update_device(device_id, action):
    if action not in ("approve", "reject", "block", "unblock", "delete"):
        flash("Invalid action.", "error")
        return redirect(url_for("device_registry"))

    device = None
    with db() as conn:
        device = execute(
            conn,
            "SELECT id, mac_address, device_name, status FROM devices WHERE id=?",
            (device_id,)
        ).fetchone()

    if not device:
        flash("Device record not found.", "error")
        return redirect(url_for("device_registry"))

    mac = device["mac_address"]

    if action == "delete":
        # Drop dependent rows first so the registry stays consistent.
        with db() as conn:
            execute(conn, "DELETE FROM bandwidth_policies WHERE mac_address=?", (mac,))
            execute(conn, "DELETE FROM devices WHERE id=?", (device_id,))
        win.remove_throttle(mac)
        win.remove_block(mac)
        flash("Device record deleted.", "success")
        return redirect(url_for("device_registry"))

    if action in ("approve", "reject"):
        new_status = "Approved" if action == "approve" else "Rejected"
    elif action == "block":
        new_status = "Blocked"
    else:
        new_status = "Approved"

    with db() as conn:
        execute(conn, """
            UPDATE devices SET status=?, reviewed_at=? WHERE id=?
        """, (
            new_status,
            datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M"),
            device_id
        ))

    # Blocking applies a firewall rule when Windows allows it; otherwise the
    # status change is stored only and the UI reports that honestly.
    if action == "block":
        _apply_block_for_mac(mac)
        flash(f"Device {device['device_name']} marked as blocked.", "success")
    elif action == "unblock":
        ok, message = win.remove_block(mac)
        if not ok:
            flash(f"Windows block removal failed: {message}", "error")
        flash(f"Device {device['device_name']} unblocked.", "success")
    else:
        flash(f"Device registration {new_status.lower()}.", "success")

    return redirect(request.referrer or url_for("device_registry"))


def _apply_block_for_mac(mac):
    """Best-effort firewall block; records why when Windows refuses it."""
    with db() as conn:
        row = execute(conn, """
            SELECT ip_address FROM network_events
            WHERE mac_address=? AND event='connected' AND ip_address IS NOT NULL
            ORDER BY id DESC LIMIT 1
        """, (mac,)).fetchone()

    ip = row["ip_address"] if row else None
    ok, message = win.apply_block(mac, ip)
    if not ok:
        flash(f"Block stored in the database only: {message}", "error")


# ==========================================
# DEVICE REGISTRY
# ==========================================

def device_overview(conn):
    """Devices joined with their latest observation and policy state."""
    rows = execute(conn, "SELECT * FROM devices ORDER BY id DESC").fetchall()

    overview = []
    for row in rows:
        device = dict(row)
        mac = device["mac_address"]

        latest = execute(conn, """
            SELECT hostname, ip_address, event, received_at
            FROM network_events
            WHERE mac_address = ?
            ORDER BY id DESC LIMIT 1
        """, (mac,)).fetchone()

        if latest:
            device["ip_address"] = latest["ip_address"]
            device["hostname"] = latest["hostname"]
            device["last_seen_at"] = latest["received_at"]
            device["is_connected"] = (
                _age_seconds(latest["received_at"]) is not None
                and _age_seconds(latest["received_at"]) <= AGENT_STALE_SECONDS * 6
                and latest["event"] == "connected"
            )
        else:
            device["ip_address"] = None
            device["hostname"] = None
            device["last_seen_at"] = None
            device["is_connected"] = False

        policy = execute(
            conn,
            "SELECT enabled, limit_kbps, last_result FROM bandwidth_policies WHERE mac_address=?",
            (mac,),
        ).fetchone()
        device["policy"] = dict(policy) if policy else None

        overview.append(device)

    return overview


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
        latest_events = latest_events_per_mac(conn)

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
        "recent_events": [dict(row) for row in recent_events],
        "agent": read_agent_status(),
        "detection": detection_summary()
    })


# ==========================================
# NETWORK AGENT API
# ==========================================

def _agent_authorized():
    if not NETWORK_AGENT_TOKEN:
        return False
    auth_header = request.headers.get("Authorization", "")
    return hmac.compare_digest(auth_header, f"Bearer {NETWORK_AGENT_TOKEN}")


def _record_agent_heartbeat(data):
    """Persist the agent's self-reported state; never raises to the caller."""
    now = datetime.now(timezone.utc).isoformat()
    hotspot = data.get("hotspot_state")
    if hotspot not in ("on", "off", "unavailable", "unknown"):
        hotspot = "unknown"

    client_count = data.get("client_count")
    if not isinstance(client_count, int) or isinstance(client_count, bool):
        client_count = None

    status_text = str(data.get("status") or "")[:120]

    with db() as conn:
        execute(conn, """
            UPDATE agent_status
            SET last_seen_at = ?, agent_version = ?, detection_source = ?,
                hotspot_state = ?, client_count = ?,
                last_error = ?, updated_at = ?
            WHERE id = 1
        """, (
            now,
            str(data.get("agent_version") or "")[:40] or None,
            str(data.get("detection_source") or "")[:120] or None,
            hotspot,
            client_count,
            status_text or None,
            now
        ))


@app.post("/api/agent/heartbeat")
def agent_heartbeat():
    if not NETWORK_AGENT_TOKEN:
        return jsonify({"error": "Network Agent API is not configured."}), 503
    if not _agent_authorized():
        return jsonify({"error": "Unauthorized."}), 401

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON payload."}), 400

    _record_agent_heartbeat(data)

    return jsonify({"success": True, "agent_version": AGENT_VERSION})


@app.get("/api/agent/status")
@admin_required
def api_agent_status():
    return jsonify(read_agent_status())


@app.post("/api/network-events")
def receive_network_event():
    if not NETWORK_AGENT_TOKEN:
        return jsonify({"error": "Network Agent API is not configured."}), 503
    if not _agent_authorized():
        return jsonify({"error": "Unauthorized."}), 401

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON payload."}), 400

    event = data.get("event")
    mac = data.get("mac_address")
    hostname = data.get("hostname", "")
    ip_address = data.get("ip_address", "")
    timestamp = data.get("timestamp")
    event_id = data.get("event_id")

    # Agent state piggybacks on the event POST so heartbeats keep flowing even
    # when there are no clients to report. Failure here must not fail the event.
    try:
        _record_agent_heartbeat(data)
    except Exception:
        logger.exception("Failed to record agent heartbeat")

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
    if event_id is not None:
        if not isinstance(event_id, str) or not event_id.strip():
            return jsonify({"error": "Invalid event_id."}), 400
        if len(event_id) > 128:
            return jsonify({"error": "event_id is too long."}), 400
        event_id = event_id.strip()
    else:
        event_id = None

    try:
        occurred_at = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        if occurred_at.tzinfo is None:
            raise ValueError("Timezone is required.")
        occurred_at = occurred_at.astimezone(timezone.utc).isoformat()
    except (ValueError, AttributeError):
        return jsonify({"error": "Invalid timestamp."}), 400

    received_at = datetime.now(timezone.utc).isoformat()

    with db() as conn:
        if event_id:
            # Retried deliveries must not duplicate events.
            existing = execute(
                conn,
                "SELECT id FROM network_events WHERE event_id = ?",
                (event_id,)
            ).fetchone()
            if existing:
                return jsonify({
                    "success": True,
                    "duplicate": True,
                    "message": "Event already recorded."
                }), 200

        # Only skip an event that would just restate the *current* observation.
        # A client that left and rejoined inside one poll interval still
        # produces a legitimate connected event, so the newest row must also
        # be recent for us to call the event redundant.
        latest = execute(conn, """
            SELECT event, received_at FROM network_events
            WHERE mac_address = ?
            ORDER BY id DESC LIMIT 1
        """, (mac,)).fetchone()

        if latest and latest["event"] == event:
            age = _age_seconds(latest["received_at"])
            if age is not None and age < POLL_DEDUP_SECONDS:
                return jsonify({
                    "success": True,
                    "redundant": True,
                    "message": "Event state unchanged."
                }), 200

        try:
            execute(conn, """
                INSERT INTO network_events
                (event_id, mac_address, hostname, ip_address, event, occurred_at, received_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                event_id, mac, hostname, ip_address or None,
                event, occurred_at, received_at
            ))
        except Exception:
            # Unique index race: a concurrent retry already stored this event.
            logger.exception("Failed to insert network event")
            return jsonify({"error": "Could not record event."}), 500

    return jsonify({
        "success": True,
        "message": "Network event recorded."
    }), 201


# ==========================================
# INITIALIZATION
# ==========================================

# Agent endpoints authenticate with a shared bearer token rather than a session
# cookie, so browser-based CSRF does not apply to them. Every other
# state-changing endpoint keeps its token.
csrftoken.exempt(agent_heartbeat)
csrftoken.exempt(receive_network_event)

init_db()
_seed_moderation_defaults()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
