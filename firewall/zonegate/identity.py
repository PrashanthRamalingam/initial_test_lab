"""Who is behind an address.

Three sources, strongest first:
  * fixed addresses listed on a user,
  * the address of a VPN user with the same name,
  * a sign-in at the firewall's sign-in page, valid for a set number of hours.

Rules that name users or groups match kernel sets of addresses.  Fixed and
VPN addresses are written into the ruleset; sign-ins are added to the live
sets at once and carried over whenever the ruleset is reloaded."""

import json
import os
import threading
import time

from . import model
from .auth import hash_password, password_problem, verify_password

MAX_FAILURES = 5
LOCK_SECONDS = 300


class Identity:
    def __init__(self, data_dir, add_element=None, del_element=None):
        self._p_users = os.path.join(data_dir, "portal-users.json")
        self._p_sessions = os.path.join(data_dir, "portal-sessions.json")
        self.add_element = add_element
        self.del_element = del_element
        self.lock = threading.Lock()
        self.failures = {}
        self.passwords = self._read(self._p_users)
        self.active = self._read(self._p_sessions)

    @staticmethod
    def _read(path):
        try:
            with open(path) as fh:
                data = json.load(fh)
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    @staticmethod
    def _write(path, data):
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump(data, fh)
        os.replace(tmp, path)

    # -- passwords ----------------------------------------------------------
    def set_password(self, cfg, name, password):
        if not any(u["name"] == name for u in cfg["users"]):
            return "no such user (apply the change that adds the user first)"
        problem = password_problem(password)
        if problem:
            return problem
        with self.lock:
            self.passwords[name] = hash_password(password)
            self._write(self._p_users, self.passwords)
        return ""

    def has_password(self, name):
        return name in self.passwords

    # -- sign-in ------------------------------------------------------------
    def _prune(self, cfg):
        now = time.time()
        valid = {u["name"] for u in cfg["users"] if u["enabled"]}
        gone = [ip for ip, s in self.active.items() if s["expires"] <= now or s["user"] not in valid]
        for ip in gone:
            del self.active[ip]
        return bool(gone)

    def login(self, cfg, name, password, ip):
        """Returns "" on success, else the reason shown to the person."""
        name = str(name).strip().lower()
        now = time.time()
        with self.lock:
            count, until = self.failures.get(ip, (0, 0))
            if until > now:
                return "Too many attempts. Try again in a few minutes."
            portal = cfg["identity"]["portal"]
            user = next((u for u in cfg["users"] if u["name"] == name and u["enabled"]), None)
            stored = self.passwords.get(name)
            # Always do the expensive check so timing does not reveal which names exist.
            good = verify_password(password, stored or hash_password("placeholder-not-a-password"))
            if not (portal["enabled"] and user and stored and good):
                count += 1
                self.failures[ip] = (0, now + LOCK_SECONDS) if count >= MAX_FAILURES else (count, 0)
                return "Wrong name or password."
            self.failures.pop(ip, None)
            seconds = portal["hours"] * 3600
            self._prune(cfg)
            previous = self.active.get(ip)
            if previous and previous["user"] != name:
                self._remove_from_sets(cfg, ip, previous["user"])
            self.active[ip] = {"user": name, "expires": int(now + seconds)}
            self._write(self._p_sessions, self.active)
        if self.add_element:
            for principal in model.user_principals(cfg, name):
                self.add_element(model.set_name("u", principal), ip, seconds)
        return ""

    def _remove_from_sets(self, cfg, ip, name):
        if self.del_element:
            for principal in model.user_principals(cfg, name) or [name]:
                self.del_element(model.set_name("u", principal), ip)

    def logout(self, cfg, ip):
        with self.lock:
            session = self.active.pop(ip, None)
            if session:
                self._write(self._p_sessions, self.active)
                self._remove_from_sets(cfg, ip, session["user"])
        return bool(session)

    def sessions(self, cfg):
        with self.lock:
            if self._prune(cfg):
                self._write(self._p_sessions, self.active)
            return [{"ip": ip, "user": s["user"], "expires": s["expires"]} for ip, s in sorted(self.active.items())]

    def who(self, cfg, ip):
        """The user behind an address, or ""."""
        for user in cfg["users"]:
            if user["enabled"] and ip in user["addresses"]:
                return user["name"]
        if cfg["vpn"]["enabled"]:
            for peer in cfg["vpn"]["peers"]:
                if peer["enabled"] and peer["address"] == ip:
                    return peer["name"].lower()
        session = self.active.get(ip)
        if session and session["expires"] > time.time():
            return session["user"]
        return ""

    def carry(self, cfg):
        """Signed-in addresses per kernel set, for a ruleset reload."""
        out = {}
        now = time.time()
        for item in self.sessions(cfg):
            for principal in model.user_principals(cfg, item["user"]):
                out.setdefault(model.set_name("u", principal), []).append((item["ip"], item["expires"] - now))
        return out
