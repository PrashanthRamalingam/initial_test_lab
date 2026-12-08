"""Administrator accounts and login sessions."""

import hashlib
import hmac
import json
import os
import secrets
import threading
import time

ITERATIONS = 310_000
SESSION_SECONDS = 8 * 3600
IDLE_SECONDS = 30 * 60
MAX_FAILURES = 5
LOCK_SECONDS = 60


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
    return {"salt": salt.hex(), "hash": digest.hex(), "iterations": ITERATIONS}


def verify_password(password, record):
    try:
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(record["salt"]), int(record["iterations"])
        )
        return hmac.compare_digest(digest.hex(), record["hash"])
    except (KeyError, ValueError):
        return False


def password_problem(password):
    if len(password) < 10:
        return "password must be at least 10 characters"
    return ""


class Auth:
    def __init__(self, data_dir):
        self.path = os.path.join(data_dir, "users.json")
        self.lock = threading.Lock()
        self.sessions = {}
        self.failures = {}
        try:
            with open(self.path) as fh:
                self.users = json.load(fh)
        except (OSError, ValueError):
            self.users = {}

    def _save(self):
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump(self.users, fh, indent=2)
        os.replace(tmp, self.path)

    def set_password(self, user, password):
        with self.lock:
            self.users[user] = hash_password(password)
            self._save()
            for token in [t for t, s in self.sessions.items() if s["user"] == user]:
                del self.sessions[token]

    def ensure_admin(self):
        """Create the first admin with a random password; return it once."""
        if self.users:
            return None
        password = secrets.token_urlsafe(12)
        self.set_password("admin", password)
        return password

    def login(self, user, password, client):
        now = time.time()
        with self.lock:
            count, until = self.failures.get(client, (0, 0))
            if until > now:
                return None, "too many failed logins; wait %d seconds" % int(until - now + 1)
            record = self.users.get(user)
        # Always do the hash work so a missing user takes as long as a wrong password.
        ok = verify_password(password, record or hash_password("x", b"0" * 16)) and record is not None
        with self.lock:
            if not ok:
                count += 1
                self.failures[client] = (0, now + LOCK_SECONDS) if count >= MAX_FAILURES else (count, 0)
                return None, "wrong user name or password"
            self.failures.pop(client, None)
            token = secrets.token_urlsafe(32)
            self.sessions[token] = {
                "user": user, "csrf": secrets.token_urlsafe(24),
                "expires": now + SESSION_SECONDS, "seen": now,
            }
            return token, ""

    def session(self, token):
        now = time.time()
        with self.lock:
            sess = self.sessions.get(token or "")
            if not sess:
                return None
            if sess["expires"] < now or now - sess["seen"] > IDLE_SECONDS:
                del self.sessions[token]
                return None
            sess["seen"] = now
            return sess

    def logout(self, token):
        with self.lock:
            self.sessions.pop(token or "", None)

    def check(self, user, password):
        with self.lock:
            record = self.users.get(user)
        return bool(record) and verify_password(password, record)
