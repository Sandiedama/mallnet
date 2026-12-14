MALLNET - WI-FI MAC REGISTRATION AND NETWORK MONITORING

A Flask dashboard for registering visitor devices and monitoring clients
connected to a Windows Mobile Hotspot. Runs entirely on one Windows laptop.

REQUIREMENTS
- Windows 10/11 with the Windows Mobile Hotspot feature.
- Python 3.11+ (3.12 or 3.15 used during development).
- No router, RADIUS, or enterprise access point required.

INSTALLATION (WINDOWS)
1. Open the folder in VS Code.
2. Terminal > New Terminal, then:
     py -m venv .venv
     .venv\Scripts\activate
     python -m pip install -r requirements.txt
3. Copy .env.example to .env and edit it:
     SECRET_KEY          - a long random string
     ADMIN_USERNAME      - admin account name
     ADMIN_PASSWORD      - admin password (never the demo value in production)
     NETWORK_AGENT_TOKEN - shared secret for the agent; same value in .env and agent
   Leave DATABASE_URL blank to use local SQLite. See "PostgreSQL" below.
4. Run the server:
     python app.py
5. Open http://127.0.0.1:5000

The first start creates mall_wifi.db and runs schema migrations automatically.
Missing columns and tables are added; existing rows are preserved.

RUNNING THE NETWORK AGENT
Start the Network Agent on the same laptop, in a second terminal:
    cd network-agent
    python agent.py

The agent polls the Windows Mobile Hotspot every 3 seconds and reports
connect / disconnect events to Flask. It also sends a heartbeat every 10
seconds so the dashboard can show whether the agent and hotspot are healthy.

The agent detects two things:
  - MAC addresses of clients attached to the hotspot (Windows Tethering API).
  - MAC-to-IP mapping for those clients (Windows neighbour table).

The IP address and hostname are best-effort. When either is missing the event is
still recorded; the dashboard simply shows the MAC address alone.

AUTOMATIC DETECTION VS MANUAL ENTRY
Automatic MAC detection is an enhancement, not a requirement. If the agent is
not running, or the hotspot is off, the registration page unlocks the MAC
address field and visitors type it manually. Manual registration always works.

On the dashboard the detection panel reads:
  - AUTO DETECTION: Available  - agent online and hotspot on
  - AUTO DETECTION: Not available - reason shown, manual entry available

ADMIN
Open /admin and sign in with the credentials from .env.
  - Device registry: approve, reject, or delete registration requests.
  - Live connected devices and recent network events (5 second refresh).
  - Agent / hotspot / detection status panel.

APPROVAL IS NOT ENFORCEMENT
Approving a device records a decision in the database. It does not currently
permit or block Wi-Fi access on Windows. Traffic Engineering and Content
Moderation are planned phases and are not implemented yet; nothing in the UI
should be read as an enforced network policy.

TESTING
    pytest tests/

The suite runs against a temporary SQLite database and never touches the
configured DATABASE_URL. 35 tests cover registration, approval, agent
authentication, event processing, detection behaviour, and outage recovery.

POSTGRESQL (OPTIONAL)
Setting DATABASE_URL switches from SQLite to PostgreSQL/Neon. To keep using the
Neon instance created earlier, uncomment the line at the bottom of .env. Both
paths are supported; SQLite is the primary local target.

SCOPE NOTES
- This is a prototype. Before any public deployment: enable HTTPS, add CSRF
  protection, use strong admin credentials, and review the privacy notice.
- Approval decisions are stored data only. Real enforcement needs integration
  with the mall's Wi-Fi controller or network access-control system.
