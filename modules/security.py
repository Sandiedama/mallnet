"""Security helpers for MallNet.

Password hashing, login rate limiting, CSRF integration, and security headers.
Kept separate from the Flask app so the logic is testable in isolation.
"""

import hmac
import os
import time
from collections import deque

from werkzeug.security import check_password_hash, generate_password_hash

# ==========================================
# PASSWORD HASHING
# ==========================================

def hash_password(password):
    """Return a Werkzeug password hash (pbkdf2 by default)."""
    return generate_password_hash(password)


def verify_password(password, plain=None, hashed=None):
    """Verify a password against either a hash or a legacy plaintext value.

    A stored hash always wins. Plaintext comparison exists only so existing
    .env deployments keep working until the admin migrates to a hash.
    """
    if not password:
        return False

    if hashed:
        try:
            return check_password_hash(hashed, password)
        except (ValueError, TypeError):
            return False

    if plain:
        return hmac.compare_digest(password, plain)

    return False


def needs_rehash(plain, hashed):
    """True when a deployment is still using a plaintext password."""
    return bool(plain) and not bool(hashed)


# ==========================================
# LOGIN RATE LIMITING
# ==========================================

class RateLimiter:
    """Sliding-window limiter held in memory.

    Per-process only: a restart clears it. That is acceptable for a
    single-host deployment and avoids a Redis dependency.
    """

    def __init__(self, max_attempts=5, window_seconds=600, lockout_seconds=900):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.lockout_seconds = lockout_seconds
        self._attempts = {}
        self._locked = {}

    def _prune(self, key, now):
        window = self._attempts.get(key)
        if not window:
            return deque()

        cutoff = now - self.window_seconds
        while window and window[0] < cutoff:
            window.popleft()

        if not window:
            self._attempts.pop(key, None)
            return deque()

        return window

    def is_locked(self, key):
        now = time.time()
        locked_until = self._locked.get(key)
        if locked_until is None:
            return False
        if locked_until <= now:
            self._locked.pop(key, None)
            return False
        return True

    def retry_after(self, key):
        """Seconds remaining in an active lockout, else 0."""
        now = time.time()
        locked_until = self._locked.get(key)
        if locked_until and locked_until > now:
            return int(locked_until - now)
        return 0

    def register_failure(self, key):
        """Record a failed attempt. Returns True if this triggered a lockout."""
        now = time.time()
        window = self._prune(key, now)
        window.append(now)
        self._attempts[key] = window

        if len(window) >= self.max_attempts:
            self._locked[key] = now + self.lockout_seconds
            self._attempts.pop(key, None)
            return True
        return False

    def reset(self, key):
        self._attempts.pop(key, None)
        self._locked.pop(key, None)

    def remaining(self, key):
        now = time.time()
        window = self._prune(key, now)
        return max(0, self.max_attempts - len(window))


# ==========================================
# SECURITY HEADERS
# ==========================================

def apply_security_headers(response, is_production=False):
    """Attach conservative security headers to every response."""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    response.headers.setdefault(
        "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
    )

    if is_production:
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )

    return response


def secret_key_source():
    """Report whether the app is using a real secret. Never returns the value."""
    value = os.environ.get("SECRET_KEY")
    if not value:
        return "development-default"
    if value == "local-development-secret":
        return "development-default"
    return "configured"
