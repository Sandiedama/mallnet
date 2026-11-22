
import os
import re
import sqlite3
from datetime import datetime
from functools import wraps

import psycopg
from psycopg.rows import dict_row
from dotenv import load_dotenv
from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, session, jsonify
)

# Load environment variables from .env
load_dotenv()

app = Flask(
    __name__,
    static_folder="public",
    static_url_path=""
)

IS_PRODUCTION = (
    os.environ.get("VERCEL") == "1"
    or os.environ.get("FLASK_ENV") == "production"
)

DATABASE_URL = os.environ.get("DATABASE_URL")
SECRET_KEY = os.environ.get("SECRET_KEY")

ADMIN_USER = os.environ.get("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "mallwifi123")

if IS_PRODUCTION:
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL is required.")

    if not SECRET_KEY:
        raise RuntimeError("SECRET_KEY is required.")

    if not os.environ.get("ADMIN_USERNAME"):
        raise RuntimeError("ADMIN_USERNAME is required.")

    if not os.environ.get("ADMIN_PASSWORD"):
        raise RuntimeError("ADMIN_PASSWORD is required.")

else:
    SECRET_KEY = SECRET_KEY or "local-development-secret"

app.secret_key = SECRET_KEY

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=IS_PRODUCTION,
)


# DATABASE CONNECTION

def db():
    if DATABASE_URL:
        url = DATABASE_URL.replace(
            "postgres://",
            "postgresql://",
            1
        )

        return psycopg.connect(
            url,
            row_factory=dict_row
        )

    conn = sqlite3.connect(
        os.path.join(
            os.path.dirname(__file__),
            "mall_wifi.db"
        )
    )

    conn.row_factory = sqlite3.Row
    return conn


def execute(conn, query, params=()):
    if DATABASE_URL:
        query = query.replace("?", "%s")

    return conn.execute(query, params)


# DATABASE INITIALIZATION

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


# VALIDATION

def valid_mac(mac):
    return bool(re.fullmatch(
        r'(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}',
        mac.strip()
    ))


# ADMIN AUTHENTICATION

def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("admin"):
            return redirect(url_for("admin_login"))

        return fn(*args, **kwargs)

    return wrapper


# HOME

@app.route("/")
def home():
    return render_template("index.html")


# DEVICE REGISTRATION

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get(
            "visitor_name", ""
        ).strip()

        device = request.form.get(
            "device_name", ""
        ).strip()

        mac = request.form.get(
            "mac_address", ""
        ).strip().upper().replace("-", ":")

        if not name or not device or not mac:
            flash("All fields are required.", "error")

        elif len(name) > 80 or len(device) > 80:
            flash(
                "Name and device fields must be 80 characters or fewer.",
                "error"
            )

        elif not valid_mac(mac):
            flash("Enter a valid MAC address.", "error")

        else:
            with db() as conn:
                duplicate = execute(
                    conn,
                    """
                    SELECT id FROM devices
                    WHERE mac_address = ?
                    AND status != 'Rejected'
                    """,
                    (mac,)
                ).fetchone()

                if duplicate:
                    flash(
                        "This MAC address already has an active registration request.",
                        "error"
                    )
                else:
                    execute(
                        conn,
                        """
                        INSERT INTO devices (
                            visitor_name,
                            device_name,
                            mac_address,
                            status,
                            created_at
                        )
                        VALUES (?, ?, ?, 'Pending', ?)
                        """,
                        (
                            name,
                            device,
                            mac,
                            datetime.now().strftime(
                                "%Y-%m-%d %H:%M"
                            )
                        )
                    )

                    flash(
                        "Registration submitted. Your request is now Pending.",
                        "success"
                    )

                    return redirect(
                        url_for("check_status", mac=mac)
                    )

    return render_template("register.html")


# CHECK REGISTRATION STATUS

@app.route("/status", methods=["GET", "POST"])
def check_status():
    mac = request.values.get(
        "mac", ""
    ).strip().upper().replace("-", ":")

    result = None

    if mac:
        with db() as conn:
            result = execute(
                conn,
                """
                SELECT
                    visitor_name,
                    device_name,
                    mac_address,
                    status,
                    created_at,
                    reviewed_at
                FROM devices
                WHERE mac_address = ?
                ORDER BY id DESC
                LIMIT 1
                """,
                (mac,)
            ).fetchone()

    return render_template(
        "status.html",
        result=result,
        mac=mac
    )


# ADMIN LOGIN

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        if (
            username == ADMIN_USER
            and password == ADMIN_PASSWORD
        ):
            session.clear()
            session["admin"] = True

            return redirect(url_for("dashboard"))

        flash(
            "Incorrect username or password.",
            "error"
        )

    return render_template("login.html")


# ADMIN LOGOUT

@app.route("/admin/logout")
def admin_logout():
    session.clear()

    flash(
        "You have been logged out.",
        "success"
    )

    return redirect(url_for("home"))


# ADMIN DASHBOARD

@app.route("/admin")
@admin_required
def dashboard():
    with db() as conn:
        rows = execute(
            conn,
            "SELECT * FROM devices ORDER BY id DESC"
        ).fetchall()

        stats = {}

        for status in (
            "total",
            "pending",
            "approved",
            "rejected"
        ):
            if status == "total":
                row = execute(
                    conn,
                    "SELECT COUNT(*) AS count FROM devices"
                ).fetchone()
            else:
                row = execute(
                    conn,
                    """
                    SELECT COUNT(*) AS count
                    FROM devices
                    WHERE status = ?
                    """,
                    (status.capitalize(),)
                ).fetchone()

            stats[status] = row["count"]

    return render_template(
        "dashboard.html",
        devices=rows,
        stats=stats
    )


# UPDATE DEVICE

@app.post("/admin/device/<int:device_id>/<action>")
@admin_required
def update_device(device_id, action):
    if action not in (
        "approve",
        "reject",
        "delete"
    ):
        flash("Invalid action.", "error")
        return redirect(url_for("dashboard"))

    with db() as conn:
        exists = execute(
            conn,
            "SELECT id FROM devices WHERE id = ?",
            (device_id,)
        ).fetchone()

        if not exists:
            flash(
                "Device record not found.",
                "error"
            )

        elif action == "delete":
            execute(
                conn,
                "DELETE FROM devices WHERE id = ?",
                (device_id,)
            )

            flash(
                "Device record deleted.",
                "success"
            )

        else:
            status = (
                "Approved"
                if action == "approve"
                else "Rejected"
            )

            execute(
                conn,
                """
                UPDATE devices
                SET status = ?, reviewed_at = ?
                WHERE id = ?
                """,
                (
                    status,
                    datetime.now().strftime(
                        "%Y-%m-%d %H:%M"
                    ),
                    device_id
                )
            )

            flash(
                f"Device registration {status.lower()}.",
                "success"
            )

    return redirect(url_for("dashboard"))


# DEVICES API

@app.route("/api/devices")
@admin_required
def api_devices():
    with db() as conn:
        rows = execute(
            conn,
            "SELECT * FROM devices ORDER BY id DESC"
        ).fetchall()

    return jsonify([
        dict(row) for row in rows
    ])


# INITIALIZE DATABASE

init_db()


if __name__ == "__main__":
    app.run(
        debug=os.environ.get("FLASK_DEBUG") == "1"
    )
