from flask import Flask, render_template, request, redirect, url_for, flash, session, jsonify
import sqlite3, re, os
from datetime import datetime
from functools import wraps

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-demo-secret")
DB_PATH = os.path.join(os.path.dirname(__file__), "mall_wifi.db")
ADMIN_USER = "admin"
ADMIN_PASSWORD = "mallwifi123"  # Change before any real deployment.

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as conn:
        conn.execute("""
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

def valid_mac(mac):
    return bool(re.fullmatch(r'(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}', mac.strip()))

def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("admin"):
            return redirect(url_for("admin_login"))
        return fn(*args, **kwargs)
    return wrapper

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("visitor_name", "").strip()
        device = request.form.get("device_name", "").strip()
        mac = request.form.get("mac_address", "").strip().upper().replace("-", ":")
        if not name or not device or not mac:
            flash("All fields are required.", "error")
        elif len(name) > 80 or len(device) > 80:
            flash("Name and device fields must be 80 characters or fewer.", "error")
        elif not valid_mac(mac):
            flash("Enter a valid MAC address, for example AA:BB:CC:11:22:33.", "error")
        else:
            with db() as conn:
                duplicate = conn.execute(
                    "SELECT id FROM devices WHERE mac_address = ? AND status != 'Rejected'",
                    (mac,)
                ).fetchone()
                if duplicate:
                    flash("This MAC address already has an active registration request.", "error")
                else:
                    conn.execute(
                        "INSERT INTO devices (visitor_name, device_name, mac_address, status, created_at) VALUES (?, ?, ?, 'Pending', ?)",
                        (name, device, mac, datetime.now().strftime("%Y-%m-%d %H:%M"))
                    )
                    flash("Registration submitted. Your request is now Pending.", "success")
                    return redirect(url_for("check_status", mac=mac))
    return render_template("register.html")

@app.route("/status", methods=["GET", "POST"])
def check_status():
    mac = request.values.get("mac", "").strip().upper().replace("-", ":")
    result = None
    if mac:
        with db() as conn:
            result = conn.execute(
                "SELECT visitor_name, device_name, mac_address, status, created_at, reviewed_at FROM devices WHERE mac_address = ? ORDER BY id DESC LIMIT 1",
                (mac,)
            ).fetchone()
    return render_template("status.html", result=result, mac=mac)

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if username == ADMIN_USER and password == ADMIN_PASSWORD:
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
        rows = conn.execute("SELECT * FROM devices ORDER BY id DESC").fetchall()
        stats = {
            "total": conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0],
            "pending": conn.execute("SELECT COUNT(*) FROM devices WHERE status='Pending'").fetchone()[0],
            "approved": conn.execute("SELECT COUNT(*) FROM devices WHERE status='Approved'").fetchone()[0],
            "rejected": conn.execute("SELECT COUNT(*) FROM devices WHERE status='Rejected'").fetchone()[0],
        }
    return render_template("dashboard.html", devices=rows, stats=stats)

@app.post("/admin/device/<int:device_id>/<action>")
@admin_required
def update_device(device_id, action):
    if action not in ("approve", "reject", "delete"):
        flash("Invalid action.", "error")
        return redirect(url_for("dashboard"))
    with db() as conn:
        exists = conn.execute("SELECT id FROM devices WHERE id=?", (device_id,)).fetchone()
        if not exists:
            flash("Device record not found.", "error")
        elif action == "delete":
            conn.execute("DELETE FROM devices WHERE id=?", (device_id,))
            flash("Device record deleted.", "success")
        else:
            status = "Approved" if action == "approve" else "Rejected"
            conn.execute(
                "UPDATE devices SET status=?, reviewed_at=? WHERE id=?",
                (status, datetime.now().strftime("%Y-%m-%d %H:%M"), device_id)
            )
            flash(f"Device registration {status.lower()}.", "success")
    return redirect(url_for("dashboard"))

@app.route("/api/devices")
@admin_required
def api_devices():
    with db() as conn:
        rows = conn.execute("SELECT * FROM devices ORDER BY id DESC").fetchall()
    return jsonify([dict(row) for row in rows])

if __name__ == "__main__":
    init_db()
    app.run(debug=True)
