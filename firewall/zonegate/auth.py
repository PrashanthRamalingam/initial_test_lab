"""Administrator accounts and login sessions."""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import threading
import time
from urllib.parse import quote

ITERATIONS = 310_000
SESSION_SECONDS = 8 * 3600
IDLE_SECONDS = 30 * 60
MAX_FAILURES = 5
LOCK_SECONDS = 60
ROLES = ("admin", "readonly")
USER_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,30}$")


def totp_code(secret_b32, counter):
    """RFC 6238 six-digit code for one 30-second step."""
    key = base64.b32decode(secret_b32)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    return "%06d" % ((struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1000000)


def totp_match(secret_b32, code, now=None):
    """Return the matching time step (allowing one step of clock drift) or None."""
    code = str(code or "").strip().replace(" ", "")
    if not re.match(r"^\d{6}$", code):
        return None
    step = int((now or time.time()) // 30)
    for counter in (step, step - 1, step + 1):
        if hmac.compare_digest(totp_code(secret_b32, counter), code):
            return counter
    return None


def totp_uri(user, secret_b32, issuer="Firewall"):
    return "otpauth://totp/%s:%s?secret=%s&issuer=%s" % (quote(issuer), quote(user), secret_b32, quote(issuer))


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
        for record in self.users.values():
            record.setdefault("role", "admin")
            record.setdefault("totp", "")
            record.setdefault("totp_last", 0)

    def _save(self):
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump(self.users, fh, indent=2)
        os.replace(tmp, self.path)

    def _drop_sessions(self, user):
        for token in [t for t, s in self.sessions.items() if s["user"] == user]:
            del self.sessions[token]

    def set_password(self, user, password, role=None):
        """Set a password; creates the account (as an admin by default) if new."""
        with self.lock:
            record = self.users.get(user, {"role": "admin", "totp": "", "totp_last": 0})
            record.update(hash_password(password))
            if role:
                record["role"] = role
            self.users[user] = record
            self._save()
            self._drop_sessions(user)

    # -- account management ---------------------------------------------------
    def list(self):
        with self.lock:
            return [{"name": n, "role": r["role"], "two_factor": bool(r["totp"])} for n, r in sorted(self.users.items())]

    def _admins(self):
        return [n for n, r in self.users.items() if r["role"] == "admin"]

    def create(self, name, password, role):
        if not USER_RE.match(name):
            return "user name: lower-case letters, digits, '.', '_' or '-', starting with a letter"
        if role not in ROLES:
            return "role must be admin or readonly"
        if password_problem(password):
            return password_problem(password)
        with self.lock:
            if name in self.users:
                return "that user already exists"
        self.set_password(name, password, role)
        return ""

    def update(self, name, role=None, password=None, reset_two_factor=False):
        with self.lock:
            record = self.users.get(name)
            if not record:
                return "no such user"
            if role and role != record["role"]:
                if role not in ROLES:
                    return "role must be admin or readonly"
                if record["role"] == "admin" and self._admins() == [name]:
                    return "the last administrator cannot be made read-only"
            if password and password_problem(password):
                return password_problem(password)
            if role:
                record["role"] = role
            if reset_two_factor:
                record["totp"] = ""
            self._save()
            self._drop_sessions(name)
        if password:
            self.set_password(name, password)
        return ""

    def delete(self, name, acting_user):
        with self.lock:
            if name not in self.users:
                return "no such user"
            if name == acting_user:
                return "you cannot delete your own account"
            if self.users[name]["role"] == "admin" and self._admins() == [name]:
                return "the last administrator cannot be deleted"
            del self.users[name]
            self._save()
            self._drop_sessions(name)
        return ""

    # -- two-factor -----------------------------------------------------------
    def totp_begin(self, token):
        """Start enrolment: remember a new secret on the session until confirmed."""
        with self.lock:
            sess = self.sessions.get(token)
            if not sess:
                return None
            sess["pending_totp"] = base64.b32encode(secrets.token_bytes(20)).decode()
            return sess["pending_totp"]

    def totp_enable(self, token, code):
        with self.lock:
            sess = self.sessions.get(token)
            secret = sess.get("pending_totp") if sess else None
            if not secret:
                return "start two-factor set-up first"
            counter = totp_match(secret, code)
            if counter is None:
                return "that code is not right; check the time on both devices and try again"
            record = self.users[sess["user"]]
            record["totp"], record["totp_last"] = secret, counter
            del sess["pending_totp"]
            self._save()
        return ""

    def totp_disable(self, user):
        with self.lock:
            self.users[user]["totp"] = ""
            self._save()

    def ensure_admin(self):
        """Create the first admin with a random password; return it once."""
        if self.users:
            return None
        password = secrets.token_urlsafe(12)
        self.set_password("admin", password)
        return password

    def login(self, user, password, client, code=""):
        """Return (token, problem, need_code)."""
        now = time.time()
        with self.lock:
            count, until = self.failures.get(client, (0, 0))
            if until > now:
                return None, "too many failed logins; wait %d seconds" % int(until - now + 1), False
            record = self.users.get(user)
        # Always do the hash work so a missing user takes as long as a wrong password.
        ok = verify_password(password, record or hash_password("x", b"0" * 16)) and record is not None
        with self.lock:
            def failed(message, need_code=False):
                failures = count + 1
                self.failures[client] = (0, now + LOCK_SECONDS) if failures >= MAX_FAILURES else (failures, 0)
                return None, message, need_code

            if not ok:
                return failed("wrong user name or password")
            record = self.users[user]
            if record["totp"]:
                if not str(code or "").strip():
                    return None, "enter the code from your authenticator app", True
                counter = totp_match(record["totp"], code, now)
                # A code is good once: replaying a sniffed code must fail.
                if counter is None or counter <= record.get("totp_last", 0):
                    return failed("that code is not right", True)
                record["totp_last"] = counter
                self._save()
            self.failures.pop(client, None)
            token = secrets.token_urlsafe(32)
            self.sessions[token] = {
                "user": user, "role": record["role"], "csrf": secrets.token_urlsafe(24),
                "expires": now + SESSION_SECONDS, "seen": now,
            }
            return token, "", False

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
