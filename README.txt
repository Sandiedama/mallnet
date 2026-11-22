MALLNET - MAC ADDRESS REGISTRATION PROTOTYPE

REQUIREMENTS
- Python 3.9+
- Internet connection only if you want the optional Google Fonts to load.

RUN ON WINDOWS (VS CODE)
1. Extract this ZIP.
2. Open the extracted mall_wifi_mac_registration folder in VS Code.
3. Open Terminal > New Terminal.
4. Run: py -m venv .venv
5. Run: .venv\Scripts\activate
6. Run: py -m pip install -r requirements.txt
7. Run: py app.py
8. Open this address in your browser: http://127.0.0.1:5000

ADMIN DEMO LOGIN
Username: admin
Password: mallwifi123
Open /admin or click Admin in the navigation.

TEST FLOW
1. Open Register Device.
2. Submit a visitor name, device name, and MAC address such as AA:BB:CC:11:22:33.
3. Open Admin and log in.
4. Approve or reject the pending record.
5. Open Check Status and search the same MAC address.
6. Test Delete from the admin dashboard.

IMPORTANT TECHNICAL SCOPE
This is a working web prototype: visitor submissions are stored in SQLite and shared with the admin dashboard.
A standard browser cannot read a device's Wi-Fi MAC address automatically. Visitors enter it manually.
The prototype records approval decisions but does not physically permit/block Wi-Fi connections. Real enforcement requires integration with the mall's Wi-Fi controller / network access-control system.
Before public deployment, change the demo password and secret key, add HTTPS, CSRF protection, stronger authentication, privacy notice/consent, and production server configuration.
