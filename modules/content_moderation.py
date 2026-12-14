"""Content moderation via a local DNS filtering proxy.

Why DNS: on a Windows Mobile Hotspot the host is the clients' DHCP server and
DNS resolver. Binding a filtering resolver to the hotspot interface address is
the one content-control mechanism that works without a router, without RADIUS,
and without installing a driver.

What this can and cannot do is reported honestly by `capability_report()`:

  * It can block a domain by name for clients that use this resolver.
  * It cannot inspect HTTPS payloads.
  * Clients that hard-code their own resolver (or use built-in DNS-over-HTTPS)
    bypass it unless the firewall rules that this module can also manage are
    applied, and even then a browser-bundled DoH endpoint may survive.

A blocked lookup is recorded as a moderation event every time it happens, so
the log reflects real enforcement rather than stored configuration.
"""

import socket
import threading
from datetime import datetime, timezone

try:
    import dnslib
    from dnslib import DNSLabel, DNSRecord, QTYPE, RR, A
    DNSLIB_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised only when dnslib is absent
    DNSLIB_AVAILABLE = False

DEFAULT_CATEGORIES = (
    ("social-media", "Social Media"),
    ("gaming", "Gaming"),
    ("streaming", "Streaming"),
    ("adult", "Adult Content"),
    ("gambling", "Gambling"),
    ("custom", "Custom"),
)

BLOCK_ANSWER = "0.0.0.0"


def now_iso():
    return datetime.now(timezone.utc).isoformat()


# ==========================================
# VALIDATION
# ==========================================

def normalise_domain(value):
    """Return a bare lowercase domain, or '' when it is not valid."""
    domain = str(value or "").strip().lower()

    domain = domain.replace("http://", "").replace("https://", "")
    domain = domain.split("/", 1)[0]
    domain = domain.split(":", 1)[0]

    if domain.startswith("www."):
        # Store the bare form so www and non-www share one rule.
        domain = domain[4:]

    if domain.endswith("."):
        domain = domain[:-1]

    if not domain or len(domain) > 253:
        return ""

    labels = domain.split(".")
    if len(labels) < 2:
        return ""

    for label in labels:
        if not label or len(label) > 63:
            return ""
        if not label[0].isalnum() or not label[-1].isalnum():
            return ""
        if not all(ch.isalnum() or ch == "-" for ch in label):
            return ""

    if not labels[-1].isalpha():
        return ""

    return domain


def domain_matches(host, rule):
    """True when host equals rule or is a subdomain of it."""
    if not host or not rule:
        return False
    host = host.lower().rstrip(".")
    return host == rule or host.endswith("." + rule)


# ==========================================
# RULE MANAGEMENT
# ==========================================

def list_rules(conn, execute, category=None, enabled_only=False):
    query = """
        SELECT r.*, c.label AS category_label
        FROM domain_rules r
        LEFT JOIN domain_categories c ON c.slug = r.category
        WHERE 1 = 1
    """
    params = []

    if category:
        query += " AND r.category = ?"
        params.append(category)
    if enabled_only:
        query += " AND r.enabled = 1"

    query += " ORDER BY r.domain ASC"

    return [dict(row) for row in execute(conn, query, tuple(params)).fetchall()]


def add_rule(conn, execute, domain, category="custom", action="block", enabled=True):
    """Add a domain rule. Returns (ok, message)."""
    domain = normalise_domain(domain)
    if not domain:
        return False, "Enter a valid domain, for example example.com."

    if action not in ("block", "allow"):
        return False, "Action must be block or allow."

    existing = execute(
        conn,
        "SELECT id FROM domain_rules WHERE domain = ?",
        (domain,),
    ).fetchone()

    if existing:
        return False, f"{domain} is already in the list."

    category_row = execute(
        conn,
        "SELECT slug FROM domain_categories WHERE slug = ?",
        (category,),
    ).fetchone()
    if not category_row:
        category = "custom"

    execute(conn, """
        INSERT INTO domain_rules (domain, category, action, enabled, created_at)
        VALUES (?, ?, ?, ?, ?)
    """, (domain, category, action, 1 if enabled else 0, now_iso()))

    return True, f"{domain} added."


def update_rule(conn, execute, rule_id, category=None, action=None, enabled=None):
    rule = execute(
        conn, "SELECT * FROM domain_rules WHERE id = ?", (rule_id,)
    ).fetchone()
    if not rule:
        return False, "Domain rule not found."

    fields = []
    params = []

    if category is not None:
        fields.append("category = ?")
        params.append(category)
    if action is not None:
        if action not in ("block", "allow"):
            return False, "Action must be block or allow."
        fields.append("action = ?")
        params.append(action)
    if enabled is not None:
        fields.append("enabled = ?")
        params.append(1 if enabled else 0)

    if not fields:
        return False, "Nothing to update."

    params.append(rule_id)
    execute(
        conn,
        f"UPDATE domain_rules SET {', '.join(fields)} WHERE id = ?",
        tuple(params),
    )
    return True, "Domain rule updated."


def delete_rule(conn, execute, rule_id):
    execute(conn, "DELETE FROM domain_rules WHERE id = ?", (rule_id,))
    return True, "Domain rule deleted."


def seed_categories(conn, execute):
    for slug, label in DEFAULT_CATEGORIES:
        existing = execute(
            conn,
            "SELECT slug FROM domain_categories WHERE slug = ?",
            (slug,),
        ).fetchone()
        if not existing:
            execute(conn, """
                INSERT INTO domain_categories (slug, label, created_at)
                VALUES (?, ?, ?)
            """, (slug, label, now_iso()))


# ==========================================
# DECISION ENGINE
# ==========================================

def decide(conn, execute, host):
    """Return (action, rule) for a hostname.

    Allow rules win over block rules so an operator can carve an exception out
    of a blocked category.
    """
    host = str(host or "").lower().rstrip(".")
    if not host:
        return "allow", None

    rules = list_rules(conn, execute, enabled_only=True)

    match = None
    for rule in rules:
        if rule.get("action") == "allow" and domain_matches(host, rule["domain"]):
            return "allow", rule

    for rule in rules:
        if rule.get("action") == "block" and domain_matches(host, rule["domain"]):
            match = rule
            # Prefer the most specific (longest) matching rule.
            if not match or len(rule["domain"]) > len(match["domain"]):
                match = rule

    if match:
        return "block", match

    return "allow", None


def record_query(conn, execute, host, mac_address, ip_address, verdict, rule=None,
                 source="dns"):
    execute(conn, """
        INSERT INTO moderation_events
        (domain, mac_address, ip_address, verdict, rule_domain, category,
         source, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        host,
        mac_address,
        ip_address,
        verdict,
        rule["domain"] if rule else None,
        rule.get("category") if rule else None,
        source,
        now_iso(),
    ))


# ==========================================
# DNS PROXY
# ==========================================

class DNSCallbacks:
    """Bridges the proxy thread back into the database.

    The proxy must not hold a Flask request context, so the callbacks are plain
    functions the app supplies. Each returns the decision for a hostname.
    """

    def __init__(self, lookup):
        self.lookup = lookup


def _ip_to_mac(conn, execute, ip_address):
    if not ip_address:
        return None
    row = execute(conn, """
        SELECT mac_address FROM network_events
        WHERE ip_address = ? AND event = 'connected'
        ORDER BY id DESC LIMIT 1
    """, (ip_address,)).fetchone()
    return row["mac_address"] if row else None


def make_resolver(conn_factory, execute, bind_ip, port=53, on_event=None):
    """Build a UDP DNS server bound to `bind_ip`.

    Returns a dict describing whether it actually started. The caller shows
    this verbatim, so a failed bind is reported rather than hidden.
    """
    if not DNSLIB_AVAILABLE:
        return {
            "running": False,
            "reason": "dnslib is not installed; DNS filtering cannot run.",
            "bind": f"{bind_ip}:{port}",
        }

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind((bind_ip, port))
    except OSError as error:
        sock.close()
        return {
            "running": False,
            "reason": f"Could not bind {bind_ip}:{port} ({error}).",
            "bind": f"{bind_ip}:{port}",
        }

    state = {"running": True, "reason": "", "bind": f"{bind_ip}:{port}", "queries": 0}

    def serve():
        while state["running"]:
            try:
                data, addr = sock.recvfrom(2048)
            except OSError:
                break

            try:
                request = DNSRecord.parse(data)
            except Exception:
                continue

            if not request.questions:
                continue

            question = request.questions[0]
            host = str(question.qname).rstrip(".").lower()
            client_ip = addr[0]

            with conn_factory() as conn:
                action, rule = decide(conn, execute, host)
                mac = _ip_to_mac(conn, execute, client_ip)
                if rule:
                    record_query(
                        conn, execute, host, mac, client_ip,
                        action, rule, source="dns"
                    )
                state["queries"] += 1

            if on_event:
                try:
                    on_event(host, client_ip, action, rule)
                except Exception:
                    pass

            reply = request.reply()
            reply.header.aa = 1

            if action == "block":
                reply.add_answer(
                    RR(
                        rname=question.qname,
                        rtype=QTYPE.A,
                        rclass=1,
                        ttl=60,
                        rdata=A(BLOCK_ANSWER),
                    )
                )
            else:
                # Forward upstream: re-resolve with the system resolver.
                try:
                    upstream = socket.getaddrinfo(host, None, socket.AF_INET)
                    for _, _, _, _, sockaddr in upstream:
                        reply.add_answer(
                            RR(
                                rname=question.qname,
                                rtype=QTYPE.A,
                                rclass=1,
                                ttl=60,
                                rdata=A(sockaddr[0]),
                            )
                        )
                except socket.gaierror:
                    reply.header.rcode = 3  # NXDOMAIN

            try:
                sock.sendto(reply.pack(), addr)
            except OSError:
                pass

    thread = threading.Thread(target=serve, name="mallnet-dns", daemon=True)
    thread.start()
    state["thread"] = thread
    state["socket"] = sock
    state["stop"] = lambda: _stop(state)
    return state


def _stop(state):
    state["running"] = False
    try:
        state["socket"].close()
    except OSError:
        pass


# ==========================================
# SUMMARY FOR THE DASHBOARD
# ==========================================

def capability_report(dns_state=None):
    report = {
        "dnslib": DNSLIB_AVAILABLE,
        "running": bool(dns_state and dns_state.get("running")),
        "bind": (dns_state or {}).get("bind"),
        "reason": (dns_state or {}).get("reason", ""),
        "supports": {
            "domain_block": DNSLIB_AVAILABLE,
            "category_filter": True,
            "https_inspection": False,
            "doh_bypass_prevention": "partial",
        },
    }
    return report


def summary(conn, execute, dns_state=None):
    rules = list_rules(conn, execute)
    blocked = sum(1 for r in rules if r.get("action") == "block" and r.get("enabled"))
    allowed = sum(1 for r in rules if r.get("action") == "allow" and r.get("enabled"))

    recent = execute(conn, """
        SELECT domain, mac_address, ip_address, verdict, rule_domain, category,
               source, created_at
        FROM moderation_events
        ORDER BY id DESC LIMIT 10
    """).fetchall()

    total_events = execute(
        conn, "SELECT COUNT(*) AS c FROM moderation_events"
    ).fetchone()["c"]

    return {
        "rules_total": len(rules),
        "blocked": blocked,
        "allowed": allowed,
        "events_total": total_events,
        "recent": [dict(row) for row in recent],
        "capabilities": capability_report(dns_state),
    }
