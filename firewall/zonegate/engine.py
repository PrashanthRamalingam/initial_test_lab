"""Commit engine: candidate/running configuration, versions, rollback.

Nothing reaches the kernel until a commit.  A commit validates the candidate,
compiles it, asks nftables to check it, then swaps the whole table in one
transaction.  A commit can be made provisional: unless it is confirmed within
a time limit, the previous configuration is put back automatically, so a
rule that cuts off management access heals itself.
"""

import difflib
import json
import os
import shutil
import subprocess
import threading
import time

from . import model
from .compiler import TABLE, compile_ruleset
from .services import NoServices, ServiceError


class NftBackend:
    """Talks to the kernel through the nft command."""

    dry_run = False

    def __init__(self, nft="nft"):
        self.nft = shutil.which(nft) or nft

    def _run(self, args, text=None):
        try:
            proc = subprocess.run(
                [self.nft] + args, input=text, capture_output=True, text=True, timeout=30
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return False, str(exc)
        return proc.returncode == 0, (proc.stderr or proc.stdout).strip()

    def check(self, text):
        return self._run(["-c", "-f", "-"], text)

    def apply(self, text):
        ok, msg = self._run(["-f", "-"], text)
        if ok:
            try:
                with open("/proc/sys/net/ipv4/ip_forward", "w") as fh:
                    fh.write("1\n")
            except OSError as exc:
                return False, "rules loaded but IP forwarding could not be enabled: %s" % exc
        return ok, msg

    def can_queue(self):
        """Does this kernel's nftables support handing packets to a program?"""
        probe = ("table inet zg_probe {\n chain c { type filter hook forward priority 10; policy accept;\n"
                 "  queue flags bypass to 80\n }\n}\n")
        return self._run(["-c", "-f", "-"], probe)[0]

    def counters(self):
        try:
            proc = subprocess.run(
                [self.nft, "-j", "list", "table", "inet", TABLE],
                capture_output=True, text=True, timeout=15,
            )
            data = json.loads(proc.stdout) if proc.returncode == 0 else {}
        except (OSError, ValueError, subprocess.TimeoutExpired):
            return {}
        out = {}
        for item in data.get("nftables", []):
            rule = item.get("rule")
            if not rule or not rule.get("comment"):
                continue
            for expr in rule.get("expr", []):
                counter = expr.get("counter") if isinstance(expr, dict) else None
                if isinstance(counter, dict):
                    slot = out.setdefault(rule["comment"], {"packets": 0, "bytes": 0})
                    slot["packets"] += counter.get("packets", 0)
                    slot["bytes"] += counter.get("bytes", 0)
        return out

    def flush(self):
        return self._run(["delete", "table", "inet", TABLE])

    def set_elements(self, name):
        """[(address, seconds_left)] for the timed elements of a set."""
        try:
            proc = subprocess.run([self.nft, "-j", "list", "set", "inet", TABLE, name],
                                  capture_output=True, text=True, timeout=15)
            data = json.loads(proc.stdout) if proc.returncode == 0 else {}
        except (OSError, ValueError, subprocess.TimeoutExpired):
            return []
        out = []
        for item in data.get("nftables", []):
            for elem in (item.get("set") or {}).get("elem", []):
                inner = elem.get("elem") if isinstance(elem, dict) else None
                if isinstance(inner, dict) and isinstance(inner.get("val"), str) and inner.get("expires"):
                    out.append((inner["val"], int(inner["expires"])))
        return out

    def add_element(self, name, address, seconds):
        return self._run(["add", "element", "inet", TABLE, name, "{ %s timeout %ds }" % (address, int(seconds))])

    def del_element(self, name, address):
        return self._run(["delete", "element", "inet", TABLE, name, "{ %s }" % address])


class DryRunBackend:
    """Accepts every ruleset and touches nothing.  For demos and development."""

    dry_run = True

    def __init__(self):
        self.applied = ""

    def check(self, text):
        return True, ""

    def can_queue(self):
        return True

    def apply(self, text):
        self.applied = text
        return True, ""

    def counters(self):
        return {}

    def set_elements(self, name):
        return []

    def add_element(self, name, address, seconds):
        return True, ""

    def del_element(self, name, address):
        return True, ""

    def flush(self):
        self.applied = ""
        return True, ""


def _write_json(path, data):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh, indent=2)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _read_json(path, default=None):
    try:
        with open(path) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


class CommitError(Exception):
    def __init__(self, message, errors=None):
        super().__init__(message)
        self.errors = errors or []


class Engine:
    def __init__(self, data_dir, backend, mgmt_port=8443, services=None, store=None, identity=None,
                 portal_port=8444, inspect_hook=True):
        self.data_dir = data_dir
        self.backend = backend
        self.mgmt_port = mgmt_port
        self.identity = identity
        self.portal_port = portal_port
        # False when the operator hands traffic to the inspection engine with
        # a rule of their own (for kernels whose nftables cannot queue).
        self.inspect_hook = inspect_hook
        self.services = services or NoServices()
        self.store = store
        self.lock = threading.RLock()
        self.started = time.time()
        os.makedirs(os.path.join(data_dir, "versions"), mode=0o700, exist_ok=True)
        self._p_running = os.path.join(data_dir, "running.json")
        self._p_candidate = os.path.join(data_dir, "candidate.json")
        self._p_audit = os.path.join(data_dir, "audit.log")
        running = _read_json(self._p_running)
        self.running = model.normalize(running if running else model.default_config())
        candidate = _read_json(self._p_candidate)
        self.candidate = model.normalize(candidate) if candidate else model.clone(self.running)
        self.provisional = None  # {'previous', 'deadline', 'timer', 'meta'}
        self.last_error = ""

    # -- bookkeeping --------------------------------------------------------
    def audit(self, user, action, detail=""):
        line = json.dumps({"time": int(time.time()), "user": user, "action": action, "detail": detail})
        try:
            fd = os.open(self._p_audit, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a") as fh:
                fh.write(line + "\n")
        except OSError:
            pass

    def pending(self):
        with self.lock:
            return self.candidate != self.running

    def compile(self, cfg):
        # Addresses learned while running must survive the reload: sign-ins
        # come from the identity store, application addresses from the kernel.
        carry = {}
        for name in model.rule_apps(cfg):
            found = self.backend.set_elements(model.set_name("a", name))
            if found:
                carry[model.set_name("a", name)] = found
        if self.identity is not None:
            carry.update(self.identity.carry(cfg))
        return compile_ruleset(cfg, self.mgmt_port, self.store, carry, self.portal_port,
                               self.services.ips.queues if self.inspect_hook else None)

    # -- candidate ----------------------------------------------------------
    def set_candidate(self, cfg, user="system"):
        cfg = model.normalize(cfg)
        with self.lock:
            self.candidate = cfg
            _write_json(self._p_candidate, cfg)
        return model.validate(cfg)

    def revert(self, user="system"):
        with self.lock:
            self.candidate = model.clone(self.running)
            _write_json(self._p_candidate, self.candidate)
        self.audit(user, "revert")

    def validate(self):
        with self.lock:
            return model.validate(self.candidate)

    # -- diff ---------------------------------------------------------------
    def diff(self):
        with self.lock:
            old, new = self.running, self.candidate
            changes = []
            labels = {
                "zones": "Zone", "addresses": "Address", "address_groups": "Address group",
                "services": "Service", "security_rules": "Security rule", "nat_rules": "NAT rule",
                "applications": "Application", "users": "User", "schedules": "Schedule",
            }
            for key, label, ident in (("interfaces", "Interface", "name"), ("routes", "Route", "destination")):
                a = {r[ident]: r for r in old["network"][key]}
                b = {r[ident]: r for r in new["network"][key]}
                for name in b:
                    if name not in a:
                        changes.append({"kind": "added", "what": label, "name": name})
                    elif a[name] != b[name]:
                        changes.append({"kind": "changed", "what": label, "name": name})
                changes += [{"kind": "removed", "what": label, "name": n} for n in a if n not in b]
            for key, label in (("dhcp", "DHCP settings"), ("dns", "DNS settings"),
                               ("blocklist", "IP blocklist"), ("vpn", "VPN settings"),
                               ("ips", "Intrusion prevention"), ("identity", "User sign-in page")):
                if old[key] != new[key]:
                    changes.append({"kind": "changed", "what": label, "name": ""})
            for key, label in labels.items():
                a = {r["name"]: r for r in old[key]}
                b = {r["name"]: r for r in new[key]}
                for name in b:
                    if name not in a:
                        changes.append({"kind": "added", "what": label, "name": name})
                    elif a[name] != b[name]:
                        changes.append({"kind": "changed", "what": label, "name": name})
                for name in a:
                    if name not in b:
                        changes.append({"kind": "removed", "what": label, "name": name})
                if key.endswith("_rules"):
                    common_a = [n for n in a if n in b]
                    common_b = [n for n in b if n in a]
                    if common_a != common_b:
                        changes.append({"kind": "reordered", "what": label + " order", "name": ""})
            if old["system"] != new["system"]:
                changes.append({"kind": "changed", "what": "System settings", "name": ""})
            errors, _ = model.validate(new)
            nft_diff = ""
            if not errors:
                try:
                    a_text = self.compile(old)[0].splitlines()
                    b_text = self.compile(new)[0].splitlines()
                    nft_diff = "\n".join(
                        difflib.unified_diff(a_text, b_text, "running", "candidate", lineterm="", n=1)
                    )
                except model.ConfigError:
                    nft_diff = ""
            return {"changes": changes, "nft": nft_diff}

    # -- commit -------------------------------------------------------------
    def _apply(self, cfg):
        text, notes = self.compile(cfg)
        ok, msg = self.backend.check(text)
        if not ok:
            if "chain inspect" in text and not self.backend.can_queue():
                raise CommitError("this machine's kernel cannot hand traffic to the inspection engine "
                                  "(nftables queue support is missing), so intrusion prevention cannot be turned on")
            raise CommitError("nftables rejected the ruleset: %s" % msg)
        try:
            self.services.check(cfg)
        except ServiceError as exc:
            raise CommitError(str(exc))
        ok, msg = self.backend.apply(text)
        if not ok:
            raise CommitError("could not load the ruleset: %s" % msg)
        try:
            self.services.apply(cfg)
        except ServiceError as exc:
            raise CommitError(str(exc))
        return notes

    def refresh(self):
        """Re-apply the running configuration, e.g. after block lists updated."""
        with self.lock:
            try:
                self._apply(self.running)
                return True
            except CommitError as exc:
                self.last_error = "could not reload after a list update: %s" % exc
                return False

    def boot(self):
        """Load the saved running configuration into the kernel at start-up."""
        with self.lock:
            errors, _ = model.validate(self.running)
            if errors:
                self.last_error = "saved configuration is invalid; nothing was loaded"
                return False
            try:
                self._apply(self.running)
            except CommitError as exc:
                self.last_error = str(exc)
                return False
            return True

    def commit(self, user="system", comment="", confirm_seconds=0):
        with self.lock:
            if self.provisional:
                raise CommitError("a trial change is waiting to be confirmed")
            new = model.clone(self.candidate)
            errors, warnings = model.validate(new)
            if errors:
                raise CommitError("the configuration has errors", errors)
            previous = self.running
            try:
                notes = self._apply(new)
            except CommitError:
                # A half-applied change (rules in, a service refused): go back.
                try:
                    self._apply(previous)
                except CommitError:
                    pass
                raise
            self.running = new
            self.last_error = ""
            meta = {"time": int(time.time()), "user": user, "comment": str(comment)[:200]}
            confirm_seconds = max(0, min(int(confirm_seconds or 0), 3600))
            if confirm_seconds:
                timer = threading.Timer(confirm_seconds, self._expire)
                timer.daemon = True
                self.provisional = {
                    "previous": previous,
                    "deadline": time.time() + confirm_seconds,
                    "timer": timer,
                    "meta": meta,
                }
                timer.start()
                self.audit(user, "commit-provisional", comment)
            else:
                self._persist(meta)
                self.audit(user, "commit", comment)
            return {"warnings": warnings, "notes": notes, "provisional": bool(confirm_seconds)}

    def _persist(self, meta):
        _write_json(self._p_running, self.running)
        vdir = os.path.join(self.data_dir, "versions")
        ids = [int(f[:-5]) for f in os.listdir(vdir) if f.endswith(".json") and f[:-5].isdigit()]
        vid = (max(ids) + 1) if ids else 1
        _write_json(os.path.join(vdir, "%06d.json" % vid), {"id": vid, "meta": meta, "config": self.running})
        for old in sorted(ids)[:-99]:  # keep the latest 100
            try:
                os.remove(os.path.join(vdir, "%06d.json" % old))
            except OSError:
                pass

    def confirm(self, user="system"):
        with self.lock:
            if not self.provisional:
                raise CommitError("there is no trial change to confirm")
            self.provisional["timer"].cancel()
            meta = self.provisional["meta"]
            self.provisional = None
            self._persist(meta)
            self.audit(user, "commit-confirmed", meta.get("comment", ""))

    def _expire(self):
        with self.lock:
            if not self.provisional:
                return
            previous = self.provisional["previous"]
            self.provisional = None
            try:
                self._apply(previous)
                self.running = previous
                self.last_error = "The last change was not confirmed in time and was rolled back."
            except CommitError as exc:
                self.last_error = "Automatic rollback failed: %s" % exc
            self.audit("system", "commit-rolled-back", self.last_error)

    # -- versions -----------------------------------------------------------
    def versions(self):
        vdir = os.path.join(self.data_dir, "versions")
        out = []
        for name in sorted(os.listdir(vdir), reverse=True):
            data = _read_json(os.path.join(vdir, name))
            if data:
                out.append({"id": data["id"], **data.get("meta", {})})
        return out

    def load_version(self, vid, user="system"):
        path = os.path.join(self.data_dir, "versions", "%06d.json" % int(vid))
        data = _read_json(path)
        if not data:
            raise CommitError("no such version")
        self.set_candidate(data["config"], user)
        self.audit(user, "load-version", str(vid))

    def status(self):
        with self.lock:
            errors, warnings = model.validate(self.candidate)
            prov = self.provisional
            return {
                "hostname": self.running["system"]["hostname"],
                "dry_run": self.backend.dry_run,
                "pending": self.candidate != self.running,
                "errors": errors,
                "warnings": warnings,
                "provisional_seconds_left": max(0, int(prov["deadline"] - time.time())) if prov else None,
                "last_error": self.last_error,
                "uptime": int(time.time() - self.started),
            }
