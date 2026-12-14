"""MallNet test suite.

Runs against a temporary SQLite database. Never touches the configured
DATABASE_URL, so a Neon/Postgres deployment cannot be modified by tests.
"""

import os
import sys
import tempfile
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

# Import app with DATABASE_URL forced empty *before* the module loads.
os.environ.pop("DATABASE_URL", None)
os.environ.setdefault("NETWORK_AGENT_TOKEN", "test-agent-token")
os.environ.setdefault("SECRET_KEY", "test-secret")

import app as mallnet  # noqa: E402


@pytest.fixture()
def client(tmp_path, monkeypatch):
    db_file = tmp_path / "test_mallnet.db"

    monkeypatch.setattr(mallnet, "DB_PATH", str(db_file))
    monkeypatch.setattr(mallnet, "DATABASE_URL", "")
    monkeypatch.setattr(mallnet, "NETWORK_AGENT_TOKEN", "test-agent-token")
    monkeypatch.setattr(mallnet, "ADMIN_USER", "admin")
    monkeypatch.setattr(mallnet, "ADMIN_PASSWORD", "test-password")

    mallnet.init_db()

    mallnet.app.config.update(TESTING=True, SECRET_KEY="test-secret")
    with mallnet.app.test_client() as test_client:
        yield test_client


@pytest.fixture()
def auth_client(client):
    response = client.post(
        "/admin/login",
        data={"username": "admin", "password": "test-password"},
        follow_redirects=False,
    )
    assert response.status_code == 302
    return client


def post_event(client, **overrides):
    payload = {
        "event": "connected",
        "mac_address": "AA:BB:CC:11:22:33",
        "hostname": "test-phone",
        "ip_address": "192.168.137.10",
        "timestamp": "2026-12-07T10:00:00+00:00",
        "event_id": "evt-1",
    }
    payload.update(overrides)
    return client.post(
        "/api/network-events",
        json=payload,
        headers={"Authorization": "Bearer test-agent-token"},
    )


# ==========================================
# DATABASE INITIALISATION
# ==========================================

def test_init_db_creates_tables(client):
    import sqlite3

    conn = sqlite3.connect(mallnet.DB_PATH)
    tables = {
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )
    }
    conn.close()

    assert "devices" in tables
    assert "network_events" in tables
    assert "agent_status" in tables


def test_init_db_is_idempotent(client):
    mallnet.init_db()
    mallnet.init_db()

    import sqlite3

    conn = sqlite3.connect(mallnet.DB_PATH)
    count = conn.execute("SELECT COUNT(*) FROM agent_status").fetchone()[0]
    conn.close()

    assert count == 1


def test_migration_preserves_existing_rows(client):
    import sqlite3

    conn = sqlite3.connect(mallnet.DB_PATH)
    conn.execute(
        "INSERT INTO devices (visitor_name, device_name, mac_address, status, created_at)"
        " VALUES ('Legacy', 'Old Phone', '11:22:33:44:55:66', 'Approved', '2026-01-01 00:00')"
    )
    conn.commit()
    conn.close()

    mallnet.init_db()

    conn = sqlite3.connect(mallnet.DB_PATH)
    conn.row_factory = sqlite3.Row
    row = conn.execute(
        "SELECT * FROM devices WHERE mac_address='11:22:33:44:55:66'"
    ).fetchone()
    conn.close()

    assert row is not None
    assert row["visitor_name"] == "Legacy"


# ==========================================
# MANUAL REGISTRATION
# ==========================================

def test_manual_registration_without_agent(client):
    """Detection unavailable must not block manual registration."""
    response = client.post(
        "/register",
        data={
            "visitor_name": "Alice",
            "device_name": "iPhone",
            "mac_address": "aa-bb-cc-11-22-33",
        },
        follow_redirects=True,
    )

    assert response.status_code == 200
    assert b"Pending" in response.data

    import sqlite3

    conn = sqlite3.connect(mallnet.DB_PATH)
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT * FROM devices").fetchone()
    conn.close()

    assert row["mac_address"] == "AA:BB:CC:11:22:33"
    assert row["status"] == "Pending"


def test_invalid_mac_is_rejected(client):
    response = client.post(
        "/register",
        data={
            "visitor_name": "Bob",
            "device_name": "Laptop",
            "mac_address": "not-a-mac",
        },
        follow_redirects=True,
    )

    assert b"valid MAC address" in response.data


def test_duplicate_pending_is_rejected(client):
    data = {
        "visitor_name": "Alice",
        "device_name": "iPhone",
        "mac_address": "AA:BB:CC:11:22:33",
    }
    client.post("/register", data=data, follow_redirects=True)
    response = client.post("/register", data=data, follow_redirects=True)

    assert b"already has a pending request" in response.data


def test_register_requires_name_and_device(client):
    response = client.post(
        "/register",
        data={"visitor_name": "", "device_name": "", "mac_address": "AA:BB:CC:11:22:33"},
        follow_redirects=True,
    )

    assert b"All fields are required" in response.data


def test_long_fields_are_rejected(client):
    response = client.post(
        "/register",
        data={
            "visitor_name": "x" * 81,
            "device_name": "iPhone",
            "mac_address": "AA:BB:CC:11:22:33",
        },
        follow_redirects=True,
    )

    assert b"80 characters or fewer" in response.data


# ==========================================
# APPROVAL AND MANAGEMENT
# ==========================================

def test_approve_flow(auth_client):
    client = auth_client
    client.post(
        "/register",
        data={
            "visitor_name": "Alice",
            "device_name": "iPhone",
            "mac_address": "AA:BB:CC:11:22:33",
        },
        follow_redirects=True,
    )

    import sqlite3

    conn = sqlite3.connect(mallnet.DB_PATH)
    device_id = conn.execute("SELECT id FROM devices").fetchone()[0]
    conn.close()

    response = client.post(
        f"/admin/device/{device_id}/approve", follow_redirects=True
    )
    assert b"approved" in response.data

    conn = sqlite3.connect(mallnet.DB_PATH)
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone()
    conn.close()

    assert row["status"] == "Approved"
    assert row["reviewed_at"] is not None


def test_reject_flow(auth_client):
    client = auth_client
    client.post(
        "/register",
        data={
            "visitor_name": "Alice",
            "device_name": "iPhone",
            "mac_address": "AA:BB:CC:11:22:33",
        },
        follow_redirects=True,
    )

    import sqlite3

    conn = sqlite3.connect(mallnet.DB_PATH)
    device_id = conn.execute("SELECT id FROM devices").fetchone()[0]
    conn.close()

    response = client.post(
        f"/admin/device/{device_id}/reject", follow_redirects=True
    )
    assert b"rejected" in response.data


def test_delete_flow(auth_client):
    client = auth_client
    client.post(
        "/register",
        data={
            "visitor_name": "Alice",
            "device_name": "iPhone",
            "mac_address": "AA:BB:CC:11:22:33",
        },
        follow_redirects=True,
    )

    import sqlite3

    conn = sqlite3.connect(mallnet.DB_PATH)
    device_id = conn.execute("SELECT id FROM devices").fetchone()[0]
    conn.close()

    response = client.post(
        f"/admin/device/{device_id}/delete", follow_redirects=True
    )
    assert b"deleted" in response.data

    conn = sqlite3.connect(mallnet.DB_PATH)
    remaining = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
    conn.close()

    assert remaining == 0


def test_invalid_action_is_rejected(auth_client):
    response = auth_client.post(
        "/admin/device/1/nuke", follow_redirects=True
    )
    assert b"Invalid action" in response.data


def test_admin_requires_login(client):
    response = client.get("/admin", follow_redirects=False)
    assert response.status_code == 302
    assert "/admin/login" in response.headers["Location"]


# ==========================================
# AGENT AUTHENTICATION
# ==========================================

def test_event_requires_token(client):
    payload = {
        "event": "connected",
        "mac_address": "AA:BB:CC:11:22:33",
        "hostname": "",
        "ip_address": "",
        "timestamp": "2026-12-07T10:00:00+00:00",
    }

    assert client.post("/api/network-events", json=payload).status_code == 401

    bad = client.post(
        "/api/network-events",
        json=payload,
        headers={"Authorization": "Bearer wrong-token"},
    )
    assert bad.status_code == 401


def test_event_requires_configured_token(client, monkeypatch):
    monkeypatch.setattr(mallnet, "NETWORK_AGENT_TOKEN", "")

    response = post_event(client)
    assert response.status_code == 503


def test_heartbeat_requires_token(client):
    assert client.post("/api/agent/heartbeat", json={}).status_code == 401


# ==========================================
# EVENT PROCESSING
# ==========================================

def test_connected_event_recorded(client):
    response = post_event(client)

    assert response.status_code == 201
    assert response.get_json()["success"] is True


def test_duplicate_event_id_is_idempotent(client):
    first = post_event(client)
    second = post_event(client)

    assert first.status_code == 201
    assert second.status_code == 200
    assert second.get_json()["duplicate"] is True

    import sqlite3

    conn = sqlite3.connect(mallnet.DB_PATH)
    count = conn.execute("SELECT COUNT(*) FROM network_events").fetchone()[0]
    conn.close()

    assert count == 1


def test_disconnected_event_after_connected(client):
    post_event(client)

    response = post_event(
        client,
        event="disconnected",
        event_id="evt-2",
    )

    assert response.status_code == 201

    import sqlite3

    conn = sqlite3.connect(mallnet.DB_PATH)
    events = [r[0] for r in conn.execute("SELECT event FROM network_events ORDER BY id")]
    conn.close()

    assert events == ["connected", "disconnected"]


def test_repeated_state_event_is_redundant(client):
    post_event(client)
    response = post_event(client, event_id="evt-different")

    assert response.status_code == 200
    assert response.get_json()["redundant"] is True


def test_missing_ip_and_hostname_are_accepted(client):
    response = post_event(client, hostname="", ip_address="")

    assert response.status_code == 201

    import sqlite3

    conn = sqlite3.connect(mallnet.DB_PATH)
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT * FROM network_events").fetchone()
    conn.close()

    assert row["hostname"] == ""
    assert row["ip_address"] is None


def test_invalid_event_type_rejected(client):
    assert post_event(client, event="pwned").status_code == 400


def test_invalid_mac_rejected(client):
    assert post_event(client, mac_address="zz:zz:zz:zz:zz:zz").status_code == 400


def test_invalid_ip_rejected(client):
    assert post_event(client, ip_address="999.1.1.1").status_code == 400


def test_naive_timestamp_rejected(client):
    assert post_event(client, timestamp="2026-12-07T10:00:00").status_code == 400


def test_multi_party_payload_is_not_an_object(client):
    response = client.post(
        "/api/network-events",
        json=[1, 2, 3],
        headers={"Authorization": "Bearer test-agent-token"},
    )
    assert response.status_code == 400


# ==========================================
# DETECTION BEHAVIOUR
# ==========================================

def test_no_clients_means_no_detection(client):
    response = client.get("/api/detect-device")
    data = response.get_json()

    assert data["detected"] is False


def test_detection_requires_matching_ip(client):
    post_event(client, ip_address="192.168.137.10")

    # Flask's test client reports 127.0.0.1, which must not match.
    data = client.get("/api/detect-device").get_json()
    assert data["detected"] is False


def test_heartbeat_reports_hotspot_state(client):
    response = client.post(
        "/api/agent/heartbeat",
        json={
            "agent_version": "0.7",
            "hotspot_state": "on",
            "client_count": 2,
            "detection_source": "test",
        },
        headers={"Authorization": "Bearer test-agent-token"},
    )
    assert response.status_code == 200

    status = mallnet.read_agent_status()
    assert status["state"] == "online"
    assert status["hotspot_state"] == "on"
    assert status["client_count"] == 2


def test_hotspot_off_means_detection_unavailable(client):
    client.post(
        "/api/agent/heartbeat",
        json={"hotspot_state": "off", "client_count": 0},
        headers={"Authorization": "Bearer test-agent-token"},
    )

    summary = mallnet.detection_summary()
    assert summary["available"] is False
    assert "hotspot" in summary["reason"].lower()


def test_agent_not_configured_state(client, monkeypatch):
    monkeypatch.setattr(mallnet, "NETWORK_AGENT_TOKEN", "")
    status = mallnet.read_agent_status()
    assert status["state"] == "not_configured"


# ==========================================
# BACKEND-OUTAGE BEHAVIOUR
# ==========================================

def test_agent_queue_survives_backend_outage(monkeypatch):
    """The agent must queue events and retry after the backend returns."""
    sys.path.insert(0, str(PROJECT_ROOT / "network-agent"))
    import agent as network_agent

    sent = []

    def failing_send(event):
        return False

    monkeypatch.setattr(network_agent, "send_event", failing_send)
    network_agent.pending_events.clear()

    network_agent.report(
        {"event": "connected", "mac_address": "AA:BB:CC:11:22:33", "ip_address": ""}
    )
    assert len(network_agent.pending_events) == 1

    # Backend returns.
    def working_send(event):
        sent.append(event)
        return True

    monkeypatch.setattr(network_agent, "send_event", working_send)
    network_agent.retry_pending_events()

    assert len(network_agent.pending_events) == 0
    assert len(sent) == 1


def test_agent_queue_is_bounded(monkeypatch):
    sys.path.insert(0, str(PROJECT_ROOT / "network-agent"))
    import agent as network_agent

    monkeypatch.setattr(network_agent, "send_event", lambda event: False)
    monkeypatch.setattr(network_agent, "MAX_PENDING_EVENTS", 5)
    network_agent.pending_events.clear()

    for index in range(10):
        network_agent.report(
            {
                "event": "connected",
                "mac_address": f"AA:BB:CC:11:22:{index:02X}",
                "ip_address": "",
            }
        )

    assert len(network_agent.pending_events) == 5


def test_agent_drops_expired_events(monkeypatch):
    sys.path.insert(0, str(PROJECT_ROOT / "network-agent"))
    import agent as network_agent
    import time

    monkeypatch.setattr(network_agent, "send_event", lambda event: False)
    network_agent.pending_events.clear()
    network_agent.queue_event(
        {
            "event": "connected",
            "mac_address": "AA:BB:CC:11:22:33",
            "ip_address": "",
            "_queued_at": time.time() - (network_agent.MAX_EVENT_AGE_SECONDS + 100),
        }
    )

    network_agent.retry_pending_events()
    assert len(network_agent.pending_events) == 0


def test_agent_normalises_macs(monkeypatch):
    sys.path.insert(0, str(PROJECT_ROOT / "network-agent"))
    import agent as network_agent

    assert network_agent.normalise_mac("aa-bb-cc-11-22-33") == "AA:BB:CC:11:22:33"
    assert network_agent.normalise_mac("") == ""
    assert network_agent.normalise_mac("not-a-mac") == ""
